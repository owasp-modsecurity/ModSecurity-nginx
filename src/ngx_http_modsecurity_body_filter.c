/*
 * ModSecurity connector for nginx, http://www.modsecurity.org/
 * Copyright (c) 2015 Trustwave Holdings, Inc. (http://www.trustwave.com/)
 * Copyright (c) 2026 OWASP Foundation (http://www.owasp.org/)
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
 * Drop the data of the buffers in a chain that must not reach the client,
 * and let the pending part of the page sent before them go out.
 */
static ngx_int_t
ngx_http_modsecurity_drop_body(ngx_http_request_t *r, ngx_chain_t *in)
{
    ngx_chain_t  *cl;

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "ModSecurity: dropping response body data");

    for (cl = in; cl; cl = cl->next) {
        cl->buf->pos = cl->buf->last;
        cl->buf->file_pos = cl->buf->file_last;
    }

    /*
     * Once the page has been sent, there is nothing to flush: a NULL
     * chain would then reach the write filter with nothing in it, as
     * the postpone filter, which would swallow it, runs before this one.
     */
    if (r->connection->buffered) {
        return ngx_http_next_body_filter(r, NULL);
    }

    return NGX_OK;
}

/*
 * This was the end of a 412 page that the not_modified filter sent in place
 * of the response, through ngx_http_filter_finalize_request(), while the
 * content handler still waits in ngx_http_send_header().  If the page could
 * not be written at once, that call returns NGX_AGAIN, and the handler goes
 * on with the body of the replaced response, which the body filter drops.
 * Set r->header_only, as for HEAD, so that the handler stops there instead,
 * without reading the file or the cached response.
 *
 * Only for the handlers that the header filter trusts to stop on
 * r->header_only after a phase 3 intervention: the content phase handlers
 * of nginx (no r->content_handler) and a cache hit.  Only once the next
 * filters have taken the whole page: the gzip filter would skip the rest of
 * it, but it does not compress a 412.
 */
static void
ngx_http_modsecurity_header_only_after_page(ngx_http_request_t *r)
{
    if (r->filter_finalize
        && r->headers_out.status == NGX_HTTP_PRECONDITION_FAILED
        && (r->content_handler == NULL || ngx_http_modsecurity_cache_hit(r)))
    {
        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "ModSecurity: replaced response ended, header only");

        r->header_only = 1;
    }
}

ngx_int_t
ngx_http_modsecurity_body_filter(ngx_http_request_t *r, ngx_chain_t *in)
{
    ngx_int_t rc;
    ngx_chain_t *cl, *chain = in;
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

    if (ctx->response_replaced) {
        /*
         * The header filter has replaced this response with an error page
         * or a redirect page: drop its body, and let the pending part of
         * the page be sent.
         */
        return ngx_http_modsecurity_drop_body(r, in);
    }

    if (ctx->intervention_triggered) {
        /*
         * The page that answers the intervention is not inspected.  Once
         * it has ended, the data that comes after it is past the end of the
         * response: an error page with "=200", served by the static handler,
         * can be replaced with a 412 page in the same way as the response
         * below (response_body_processed).  Drop it.
         */
        if (ctx->intervention_page_sent) {
            return ngx_http_modsecurity_drop_body(r, in);
        }

        /*
         * In nginx only the main request sets last_buf (image_filter aside),
         * at the end of the response; a subrequest ends with last_in_chain.
         */
        for (cl = in; cl; cl = cl->next) {
            if (cl->buf->last_buf) {
                ctx->intervention_page_sent = 1;
                break;
            }
        }

        rc = ngx_http_next_body_filter(r, in);

        if (ctx->intervention_page_sent) {
            ngx_http_modsecurity_header_only_after_page(r);
        }

        return rc;
    }

    if (ctx->response_body_processed) {
        /*
         * The response body phase has run: the response has ended, and
         * data that comes after it cannot be inspected any more.
         * nginx sends such data when a header filter that runs before this
         * one has replaced the response with a page of its own (the
         * not_modified filter answers a failed If-Match or
         * If-Unmodified-Since with a 412), the page could not be written at
         * once, and the content handler goes on with the body of the
         * replaced response.  Drop it, as for response_replaced.
         */
        return ngx_http_modsecurity_drop_body(r, in);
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
            /* the log handler must not run the response body phase */
            ctx->response_body_processed = 1;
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

        if (!ctx->response_body_encoded) {
            msc_append_response_body(ctx->modsec_transaction, data, chain->buf->last - data);
            ret = ngx_http_modsecurity_process_intervention(ctx->modsec_transaction, r, 0);
            if (ret > 0) {
                ctx->intervention_triggered = 1;
                return ngx_http_filter_finalize_request(r,
                    &ngx_http_modsecurity_module, ret);
            }
        }

/* XXX: chain->buf->last_buf || chain->buf->last_in_chain */
        is_request_processed = chain->buf->last_buf;

        if (is_request_processed) {
            ngx_pool_t *old_pool;

            old_pool = ngx_http_modsecurity_pcre_malloc_init(r->pool);
            msc_process_response_body(ctx->modsec_transaction);
            ngx_http_modsecurity_pcre_malloc_done(old_pool);
            ctx->response_body_processed = 1;

/* XXX: I don't get how body from modsec being transferred to nginx's buffer.  If so - after adjusting of nginx's
   XXX: body we can proceed to adjust body size (content-length).  see xslt_body_filter() for example */
            ret = ngx_http_modsecurity_process_intervention(ctx->modsec_transaction, r, 0);
            if (ret > 0) {
                ctx->intervention_triggered = 1;
                return ret;
            }
            else if (ret < 0) {
                return ngx_http_filter_finalize_request(r,
                    &ngx_http_modsecurity_module, NGX_HTTP_INTERNAL_SERVER_ERROR);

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
    rc = ngx_http_next_body_filter(r, in);

    if (is_request_processed) {
        ngx_http_modsecurity_header_only_after_page(r);
    }

    return rc;
}
