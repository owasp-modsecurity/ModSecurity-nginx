/*
 * ModSecurity connector for nginx, http://www.modsecurity.org/
 * Copyright (c) 2015 Trustwave Holdings, Inc. (http://www.trustwave.com/)
 *
 * You may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * If any of the files related to licensing are missing or if you have any
 * other questions related to licensing please contact Trustwave Holdings, Inc.
 * directly using the email address security@modsecurity.org.
 *
 */

#include <ngx_config.h>

#ifndef MODSECURITY_DDEBUG
#define MODSECURITY_DDEBUG 0
#endif
#include "ddebug.h"

#include "ngx_http_modsecurity_common.h"

static ngx_http_output_body_filter_pt ngx_http_next_body_filter;

/* XXX: check behaviour on few body filters installed */
ngx_int_t
ngx_http_modsecurity_body_filter_init(void)
{
    ngx_http_next_body_filter = ngx_http_top_body_filter;
    ngx_http_top_body_filter = ngx_http_modsecurity_body_filter;

    return NGX_OK;
}

/*
 * Ends the response after an intervention in the body filter, or after a
 * phase that failed. status is a ngx_http_modsecurity_process_intervention()
 * result, or NGX_HTTP_INTERNAL_SERVER_ERROR for a failed phase.
 */
static ngx_int_t
ngx_http_modsecurity_body_intervention(ngx_http_request_t *r,
    ngx_http_modsecurity_ctx_t *ctx, ngx_int_t status)
{
    ctx->intervention_triggered = 1;

    /*
     * The response headers are normally out by now: ngx_http_header_filter()
     * sets r->header_sent before the first body buffer reaches us. Filters
     * that hold the headers back until they have the whole body (xslt,
     * image_filter) run before this module, so they send the headers
     * through our header filter before their output reaches this one.
     * Only a header filter that runs after ours could still be holding
     * them back; then the response can be replaced, as for a phase-3
     * intervention.
     */
    if (status > 0 && !r->header_sent) {
        if (ctx->intervention_redirect) {
            return ngx_http_modsecurity_finalize_redirect(r, status);
        }
        return ngx_http_filter_finalize_request(r,
            &ngx_http_modsecurity_module, status);
    }

    /*
     * The headers are out, so the status cannot change any more:
     * ngx_http_filter_finalize_request() would send a second status line
     * and nginx would log "header already sent". NGX_ERROR stops the
     * response: ngx_http_output_filter() sets c->error for it, and the
     * request is then terminated and the connection closed whatever the
     * request is finalized with.
     *
     * With proxy_cache, though, the upstream module keeps reading the
     * upstream response after a downstream error and caches it once it
     * is complete. Clearing u->cacheable makes it stop at once and drop
     * the partly written cache file. This only matters when the
     * intervention comes while the upstream response is still being read
     * (SecResponseBodyLimitAction Reject); phase 4 runs on the last
     * buffer, which nginx passes on only after the response was read and
     * cached. proxy_store is left alone: clearing u->store would leave
     * its temporary file behind.
     */
    if (r->upstream) {
        r->upstream->cacheable = 0;
    }

    return NGX_ERROR;
}


ngx_int_t
ngx_http_modsecurity_body_filter(ngx_http_request_t *r, ngx_chain_t *in)
{
    ngx_chain_t *chain = in;
    ngx_http_modsecurity_ctx_t *ctx = NULL;
#if defined(MODSECURITY_SANITY_CHECKS) && (MODSECURITY_SANITY_CHECKS)
    ngx_http_modsecurity_conf_t *mcf;
    ngx_list_part_t *part = &r->headers_out.headers.part;
    ngx_table_elt_t *data = part->elts;
    ngx_uint_t i = 0;
#endif

    if (in == NULL) {
        return ngx_http_next_body_filter(r, in);
    }

    ctx = ngx_http_modsecurity_get_module_ctx(r);

    dd("body filter, recovering ctx: %p", ctx);

    if (ctx == NULL) {
        return ngx_http_next_body_filter(r, in);
    }

    if (ctx->intervention_triggered || ctx->response_body_processed) {
        return ngx_http_next_body_filter(r, in);
    }

#if defined(MODSECURITY_SANITY_CHECKS) && (MODSECURITY_SANITY_CHECKS)
    mcf = ngx_http_get_module_loc_conf(r, ngx_http_modsecurity_module);
    if (mcf != NULL && mcf->sanity_checks_enabled != NGX_CONF_UNSET)
    {
#if 0
        dd("dumping stored ctx headers");
        for (i = 0; i < ctx->sanity_headers_out->nelts; i++)
        {
            ngx_http_modsecurity_header_t *vals = ctx->sanity_headers_out->elts;
            ngx_str_t *s2 = &vals[i].name, *s3 = &vals[i].value;
            dd(" dump[%d]: name = '%.*s', value = '%.*s'", (int)i,
                (int)s2->len, (char*)s2->data,
                (int)s3->len, (char*)s3->data);
        }
#endif
        /*
         * Identify if there is a header that was not inspected by ModSecurity.
         */
        int worth_to_fail = 0;

        for (i = 0; ; i++)
        {
            int found = 0;
            ngx_uint_t j = 0;
            ngx_table_elt_t *s1;
            ngx_http_modsecurity_header_t *vals;

            if (i >= part->nelts)
            {
                if (part->next == NULL) {
                    break;
                }

                part = part->next;
                data = part->elts;
                i = 0;
            }

            vals = ctx->sanity_headers_out->elts;
            s1 = &data[i];

            /*
             * A deleted header (hash 0) is not sent, and the header filter
             * does not give it to the library either.
             */
            if (s1->hash == 0) {
                continue;
            }

            /*
             * Headers that were inspected by ModSecurity.
             */
            while (j < ctx->sanity_headers_out->nelts)
            {
                ngx_str_t *s2 = &vals[j].name;
                ngx_str_t *s3 = &vals[j].value;

                if (s1->key.len == s2->len && ngx_strncmp(s1->key.data, s2->data, s1->key.len) == 0)
                {
                    if (s1->value.len == s3->len && ngx_strncmp(s1->value.data, s3->data, s1->value.len) == 0)
                    {
                        found = 1;
                        break;
                    }
                }
                j++;
            }
            if (!found) {
                dd("header: `%.*s' with value: `%.*s' was not inspected by ModSecurity",
                    (int) s1->key.len,
                    (const char *) s1->key.data,
                    (int) s1->value.len,
                    (const char *) s1->value.data);
                worth_to_fail++;
            }
        }

        if (worth_to_fail)
        {
            dd("%d header(s) were not inspected by ModSecurity, so exiting", worth_to_fail);
            return ngx_http_filter_finalize_request(r,
                &ngx_http_modsecurity_module, NGX_HTTP_INTERNAL_SERVER_ERROR);
        }
    }
#endif

    int is_request_processed = 0;
    for (; chain != NULL; chain = chain->next)
    {
        u_char *data = chain->buf->pos;
        int ret;

        /*
         * msc_append_response_body() returns 0 both on a genuine failure
         * and, indistinguishably, on SecResponseBodyLimitAction
         * ProcessPartial's by-design truncation at SecResponseBodyLimit
         * (its docstring: "@retval false Operation failed, process partial
         * demanded"). The truncated content is still evaluated, so this
         * must not fail the request closed. See the matching comment on
         * msc_request_body_from_file() in ngx_http_modsecurity_access.c.
         */
        msc_append_response_body(ctx->modsec_transaction, data,
            chain->buf->last - data);

        ret = ngx_http_modsecurity_process_intervention(ctx->modsec_transaction, r, 0);
        if (ret != 0) {
            return ngx_http_modsecurity_body_intervention(r, ctx, ret);
        }

/* XXX: chain->buf->last_buf || chain->buf->last_in_chain */
        is_request_processed = chain->buf->last_buf;

        if (is_request_processed) {
            ngx_pool_t *old_pool;

            int processed;

            old_pool = ngx_http_modsecurity_pcre_malloc_init(r->pool);
            processed = msc_process_response_body(ctx->modsec_transaction);
            ngx_http_modsecurity_pcre_malloc_done(old_pool);
            ctx->response_body_processed = 1;

/* XXX: I don't get how body from modsec being transferred to nginx's buffer.  If so - after adjusting of nginx's
   XXX: body we can proceed to adjust body size (content-length).  see xslt_body_filter() for example */
            /*
             * An intervention the rules asked for comes first, even if the
             * phase also reported a failure.
             */
            ret = ngx_http_modsecurity_process_intervention(ctx->modsec_transaction, r, 0);
            if (ret != 0) {
                return ngx_http_modsecurity_body_intervention(r, ctx, ret);
            }

            if (processed != 1) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                    "ModSecurity: response body phase processing failed");
                return ngx_http_modsecurity_body_intervention(r, ctx,
                    NGX_HTTP_INTERNAL_SERVER_ERROR);
            }

            /*
             * msc_process_response_body() is a one-shot finalize: nothing
             * after last_buf can be inspected any more, so stop here. The
             * full chain is still forwarded below regardless.
             */
            break;
        }
    }
    if (!is_request_processed)
    {
        dd("buffer was not fully loaded! ctx: %p", ctx);
    }

/* XXX: xflt_filter() -- return NGX_OK here */
    return ngx_http_next_body_filter(r, in);
}
