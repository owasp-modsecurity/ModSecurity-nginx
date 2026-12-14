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

#define NGX_HTTP_MODSECURITY_FILE_READ_SIZE  65536

void
ngx_http_modsecurity_request_read(ngx_http_request_t *r)
{
    ngx_http_modsecurity_ctx_t *ctx;

    ctx = ngx_http_modsecurity_get_module_ctx(r);

    if (ctx == NULL) {
        ngx_log_error(NGX_LOG_ALERT, r->connection->log, 0,
                      "ModSecurity: no context in the request body "
                      "post handler");
        ngx_http_finalize_request(r, NGX_HTTP_INTERNAL_SERVER_ERROR);
        return;
    }

    if (ctx->waiting_more_body)
    {
        ctx->waiting_more_body = 0;
        r->write_event_handler = ngx_http_core_run_phases;
        ngx_http_core_run_phases(r);
    }
}


/*
 * With "satisfy any" the access phase checker takes a 401 or 403 (and,
 * since nginx 1.31.0, a 407) returned by a handler as one vote only and
 * serves the request if another access module (allow, auth_basic,
 * auth_request) admits the client.  An intervention is final, so under
 * "satisfy any" finalize the request here instead of returning its status
 * to the checker; auth_delay does not apply to a 401 or 407 from a rule
 * there.  Under "satisfy all" return the status: the checker finalizes the
 * request with it, after auth_delay for a 401 or 407.
 */
static ngx_int_t
ngx_http_modsecurity_access_intervention(ngx_http_request_t *r,
    ngx_int_t status)
{
    ngx_http_core_loc_conf_t  *clcf;

    clcf = ngx_http_get_module_loc_conf(r, ngx_http_core_module);

    if (clcf->satisfy == NGX_HTTP_SATISFY_ALL) {
        return status;
    }

    ngx_http_finalize_request(r, status);

    return NGX_DONE;
}


/*
 * Pass the part of the request body that nginx saved to a temporary file to
 * the library.  The file is read through the descriptor nginx holds: opening
 * it again by name can fail (no free descriptors, or the file was already
 * unlinked), and the body would then pass uninspected.
 *
 * Returns NGX_OK, NGX_DONE when the library takes no more of the body or
 * the file was closed after the response header was sent, NGX_ERROR or the
 * status of an intervention.
 */
static ngx_int_t
ngx_http_modsecurity_append_request_body_file(ngx_http_request_t *r,
    ngx_http_modsecurity_ctx_t *ctx, ngx_buf_t *b)
{
    off_t       offset;
    size_t      size;
    u_char     *data;
    ssize_t     n;
    ngx_int_t   rc;

    if (b->file->fd == NGX_INVALID_FILE) {
        /*
         * Closed by ngx_http_upstream_send_response() once the response
         * header is sent, e.g. this is a post_action after a location
         * without ModSecurity: nothing could be enforced any more.  Closed
         * before that, the body must not pass uninspected.
         */
        if (r->header_sent) {
            ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                          "ModSecurity: request body file \"%V\" already "
                          "closed, not inspected", &b->file->name);
            return NGX_DONE;
        }

        ngx_log_error(NGX_LOG_ALERT, r->connection->log, 0,
                      "ModSecurity: request body file \"%V\" closed before "
                      "the response", &b->file->name);
        return NGX_ERROR;
    }

    data = ngx_palloc(r->pool, NGX_HTTP_MODSECURITY_FILE_READ_SIZE);
    if (data == NULL) {
        return NGX_ERROR;
    }

    rc = NGX_OK;

    for (offset = b->file_pos; offset < b->file_last; offset += n) {
        size = (size_t) ngx_min(b->file_last - offset,
                                NGX_HTTP_MODSECURITY_FILE_READ_SIZE);

        n = ngx_read_file(b->file, data, size, offset);

        if (n == NGX_ERROR) {
            rc = NGX_ERROR;
            break;
        }

        if ((size_t) n != size) {
            ngx_log_error(NGX_LOG_ALERT, r->connection->log, 0,
                          ngx_read_file_n " read only %z of %uz from \"%V\"",
                          n, size, &b->file->name);
            rc = NGX_ERROR;
            break;
        }

        /*
         * Over SecRequestBodyLimit, the library keeps the part within the
         * limit and returns 0 under SecRequestBodyLimitAction ProcessPartial:
         * stop reading, here and in the caller.  Under Reject it raises the
         * 403 intervention checked below, but only when the rule engine is
         * On.  Otherwise (Reject in DetectionOnly, or no action set) it
         * discards the chunk and returns 1, and the file is read to its end
         * (as the in-memory buffers are all passed); a later, smaller chunk
         * that still fits is kept, so the library can see the body with a
         * gap.  The limit is the library's: it has to handle that.
         */
        if (msc_append_request_body(ctx->modsec_transaction, data, n) != 1) {
            rc = NGX_DONE;
            break;
        }

        /*
         * ModSecurity may perform stream inspection on this buffer,
         * it may ask for a intervention in consequence of that.
         */
        rc = ngx_http_modsecurity_process_intervention(ctx->modsec_transaction, r, 0);
        if (rc > 0) {
            break;
        }

        rc = NGX_OK;
    }

    ngx_pfree(r->pool, data);

    return rc;
}


/*
 * End the request with a 500 that no rule asked for.  Mark the transaction
 * the way an intervention does, so that neither a later run of this handler
 * nor the header and body filters process it; the log phase still runs.  The
 * header filter is where the library learns the status of the response, so
 * record the 500 for the audit log here, as
 * ngx_http_modsecurity_process_intervention() does for an intervention.
 * Once the response header is sent no 500 can follow: NGX_ERROR closes the
 * request instead, and the sent status stands.
 */
static ngx_int_t
ngx_http_modsecurity_internal_error(ngx_http_request_t *r,
    ngx_http_modsecurity_ctx_t *ctx)
{
    ctx->intervention_triggered = 1;

    if (r->header_sent) {
        return NGX_ERROR;
    }

    msc_update_status_code(ctx->modsec_transaction,
                           NGX_HTTP_INTERNAL_SERVER_ERROR);

    return NGX_HTTP_INTERNAL_SERVER_ERROR;
}


/*
 * msc_process_connection(), msc_process_uri() and
 * msc_process_request_headers() return 1 when they processed the phase and
 * 0 when they failed; no other value is defined.  Anything but 1 means the
 * request was not inspected, so it must not be served.  A rule of the phase
 * may have matched before the failure: enforce its intervention, with its
 * message, status and Location, on an error page too, as that is not served
 * either.  Otherwise end the request with a 500, see
 * ngx_http_modsecurity_internal_error().  Either way mark the transaction
 * the way an intervention does.  The access phase checker finalizes a 500
 * or NGX_ERROR under "satisfy any" as well: it takes only a 401, 403 or 407
 * as a vote.
 */
static ngx_int_t
ngx_http_modsecurity_request_phase_failed(ngx_http_request_t *r,
    ngx_http_modsecurity_ctx_t *ctx, const char *phase, int ret)
{
    int  status;

    if (ret == 0) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "ModSecurity: %s phase processing failed", phase);

    } else {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "ModSecurity: %s phase processing returned "
                      "an unexpected result: %d", phase, ret);
    }

    ctx->intervention_triggered = 1;

    status = ngx_http_modsecurity_process_intervention(ctx->modsec_transaction,
                                                       r, 1);
    if (status > 0) {
        return ngx_http_modsecurity_access_intervention(r, status);
    }

    return ngx_http_modsecurity_internal_error(r, ctx);
}


/*
 * Runs the request phases, 1 and 2, of the transaction.  It is entered
 * again after an NGX_DONE, from the phase it returned it in: when the
 * request body arrives, ngx_http_modsecurity_request_read() resumes the
 * phase handlers there.  "fallback" says which handler started the
 * transaction: 0 for the access phase handler, 1 for the precontent phase
 * fallback; a transaction the fallback started is marked so, that the
 * fallback goes on with it when it is entered again.
 */
static ngx_int_t
ngx_http_modsecurity_request_phases(ngx_http_request_t *r,
    ngx_uint_t fallback)
{

    ngx_pool_t                   *old_pool;
    ngx_http_modsecurity_ctx_t   *ctx;
    ngx_http_modsecurity_conf_t  *mcf;

    mcf = ngx_http_get_module_loc_conf(r, ngx_http_modsecurity_module);
    if (mcf == NULL || mcf->enable != 1) {
        dd("ModSecurity not enabled... returning");
        return NGX_DECLINED;
    }

    /*
    if (r->method != NGX_HTTP_GET &&
        r->method != NGX_HTTP_POST && r->method != NGX_HTTP_HEAD) {
        dd("ModSecurity is not ready to deal with anything different from " \
            "POST, GET or HEAD");
        return NGX_DECLINED;
    }
    */

    dd("catching a new _access_ phase handler");

    ctx = ngx_http_modsecurity_get_module_ctx(r);

    dd("recovering ctx: %p", ctx);

    if (ctx == NULL)
    {
        int ret = 0;

        ngx_connection_t *connection = r->connection;
        /**
         * FIXME: We may want to use struct sockaddr instead of addr_text.
         *
         */
        ngx_str_t addr_text = connection->addr_text;

        ctx = ngx_http_modsecurity_create_ctx(r);

        dd("ctx was NULL, creating new context: %p", ctx);

        if (ctx == NULL) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "ModSecurity: failed to set up the transaction");
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }

        if (fallback) {
            ctx->access_fallback = 1;
        }

        /**
         * FIXME: Check if it is possible to hook on nginx on a earlier phase.
         *
         * At this point we are doing an late connection process. Maybe
         * we have to hook into NGX_HTTP_FIND_CONFIG_PHASE, it seems to be the
         * erliest phase that nginx allow us to attach those kind of hooks.
         *
         */
        int client_port = ngx_inet_get_port(connection->sockaddr);
        int server_port = ngx_inet_get_port(connection->local_sockaddr);

        const char *client_addr = ngx_str_to_char(addr_text, r->pool);
        if (client_addr == (char*)-1 || client_addr == NULL) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }

#if defined(MODSECURITY_CHECK_VERSION)
#if MODSECURITY_VERSION_NUM >= 30130100
        ngx_str_t hostname;
        hostname.len = 0;
        // first check if Nginx received a Host header and it's usable
        // (i.e. not empty)
        // if yes, we can use that
        if (r->headers_in.server.len > 0) {
            hostname.len = r->headers_in.server.len;
            hostname.data = r->headers_in.server.data;
        }
        else {
            // otherwise we try to use the server config, namely the
            // server_name $SERVER_NAME
            // directive
            // for eg. in default config, server_name is "_"
            // possible all requests without a Host header will be
            // handled by this server block
            ngx_http_core_srv_conf_t  *cscf;
            cscf = ngx_http_get_module_srv_conf(r, ngx_http_core_module);
            if (cscf->server_name.len > 0) {
                hostname.len = cscf->server_name.len;
                hostname.data = cscf->server_name.data;
            }
        }
        if (hostname.len > 0) {
            const char *host_name = ngx_str_to_char(hostname, r->pool);
            if (host_name == (char*)-1 || host_name == NULL) {
                return NGX_HTTP_INTERNAL_SERVER_ERROR;
            }
            else {
                // set the hostname in the transaction
                // this function is only available in ModSecurity 3.0.13 and later
                msc_set_request_hostname(ctx->modsec_transaction, (const unsigned char *)host_name);
            }
        }
#endif
#endif

        ngx_str_t s;
        u_char addr[NGX_SOCKADDR_STRLEN];
        s.len = NGX_SOCKADDR_STRLEN;
        s.data = addr;
        if (ngx_connection_local_sockaddr(r->connection, &s, 0) != NGX_OK) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }

        const char *server_addr = ngx_str_to_char(s, r->pool);
        if (server_addr == (char*)-1 || server_addr == NULL) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }

        old_pool = ngx_http_modsecurity_pcre_malloc_init(r->pool);
        ret = msc_process_connection(ctx->modsec_transaction,
            client_addr, client_port,
            server_addr, server_port);
        ngx_http_modsecurity_pcre_malloc_done(old_pool);
        if (ret != 1) {
            return ngx_http_modsecurity_request_phase_failed(r, ctx,
                                                             "connection",
                                                             ret);
        }
        /*
         * An intervention is enforced through
         * ngx_http_modsecurity_access_intervention(): under "satisfy any"
         * it finalizes the request here, under "satisfy all" the access
         * phase checker finalizes it with the returned status.
         */
        dd("Processing intervention with the connection information filled in");
        ret = ngx_http_modsecurity_process_intervention(ctx->modsec_transaction, r, 1);
        if (ret > 0) {
            ctx->intervention_triggered = 1;
            return ngx_http_modsecurity_access_intervention(r, ret);
        }

        const char *http_version;
        switch (r->http_version) {
            case NGX_HTTP_VERSION_9 :
                http_version = "0.9";
                break;
            case NGX_HTTP_VERSION_10 :
                http_version = "1.0";
                break;
            case NGX_HTTP_VERSION_11 :
                http_version = "1.1";
                break;
#if defined(nginx_version) && nginx_version >= 1009005
            case NGX_HTTP_VERSION_20 :
                http_version = "2.0";
                break;
#endif
            default :
                http_version = ngx_str_to_char(r->http_protocol, r->pool);
                if (http_version == (char*)-1) {
                    return NGX_HTTP_INTERNAL_SERVER_ERROR;
                }
                if ((http_version != NULL) && (strlen(http_version) > 5) && (!strncmp("HTTP/", http_version, 5))) {
                    http_version += 5;
                } else {
                    http_version = "1.0";
                }
                break;
        }

        const char *n_uri = ngx_str_to_char(r->unparsed_uri, r->pool);
        const char *n_method = ngx_str_to_char(r->method_name, r->pool);
        if (n_uri == (char*)-1 || n_method == (char*)-1) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }
        if (n_uri == NULL) {
            dd("uri is of length zero");
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }
        old_pool = ngx_http_modsecurity_pcre_malloc_init(r->pool);
        ret = msc_process_uri(ctx->modsec_transaction, n_uri, n_method,
                              http_version);
        ngx_http_modsecurity_pcre_malloc_done(old_pool);
        if (ret != 1) {
            return ngx_http_modsecurity_request_phase_failed(r, ctx, "URI",
                                                             ret);
        }

        dd("Processing intervention with the transaction information filled in (uri, method and version)");
        ret = ngx_http_modsecurity_process_intervention(ctx->modsec_transaction, r, 1);
        if (ret > 0) {
            ctx->intervention_triggered = 1;
            return ngx_http_modsecurity_access_intervention(r, ret);
        }

        /**
         * Since incoming request headers are already in place, lets send it to ModSecurity
         *
         */
        ngx_list_part_t *part = &r->headers_in.headers.part;
        ngx_table_elt_t *data = part->elts;
        ngx_uint_t i = 0;
        for (i = 0 ; /* void */ ; i++) {
            if (i >= part->nelts) {
                if (part->next == NULL) {
                    break;
                }

                part = part->next;
                data = part->elts;
                i = 0;
            }

            /**
             * By using u_char (utf8_t) I believe nginx is hoping to deal
             * with utf8 strings.
             * Casting those into to unsigned char * in order to pass
             * it to ModSecurity, it will handle with those later.
             *
             */

            dd("Adding request header: %.*s with value %.*s", (int)data[i].key.len, data[i].key.data, (int) data[i].value.len, data[i].value.data);
            if (msc_add_n_request_header(ctx->modsec_transaction,
                (const unsigned char *) data[i].key.data,
                data[i].key.len,
                (const unsigned char *) data[i].value.data,
                data[i].value.len) != 1)
            {
                ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                    "ModSecurity: failed to add request header \"%V\" "
                    "for inspection", &data[i].key);
            }
        }

        /**
         * Since ModSecurity already knew about all headers, i guess it is safe
         * to process this information.
         */

        old_pool = ngx_http_modsecurity_pcre_malloc_init(r->pool);
        ret = msc_process_request_headers(ctx->modsec_transaction);
        ngx_http_modsecurity_pcre_malloc_done(old_pool);
        if (ret != 1) {
            return ngx_http_modsecurity_request_phase_failed(r, ctx,
                                                             "request headers",
                                                             ret);
        }
        dd("Processing intervention with the request headers information filled in");
        ret = ngx_http_modsecurity_process_intervention(ctx->modsec_transaction, r, 1);
        if (r->error_page) {
            return NGX_DECLINED;
            }
        if (ret > 0) {
            ctx->intervention_triggered = 1;
            return ngx_http_modsecurity_access_intervention(r, ret);
        }
    }

#if 1

    /*
     * FIXME:
     * In order to perform some tests, let's accept everything.
     *
    if (r->method != NGX_HTTP_GET &&
        r->method != NGX_HTTP_POST && r->method != NGX_HTTP_HEAD) {
        dd("ModSecurity is not ready to deal with anything different from " \
            "POST, GET or HEAD");
        return NGX_DECLINED;
    }
    */

    if (ctx == NULL)
    {
        dd("ctx is null; Nothing we can do, returning an error.");
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    if (ctx->request_body_error) {
        /*
         * The saved request body could not be read on an earlier pass, and
         * nginx serves the request again (error_page 500): do not pass it on
         * with its body partly inspected.  This also applies to a custom
         * 500 page in a location with ModSecurity on, which is then
         * replaced by nginx's built-in one.  Checked before the flags below:
         * intervention_triggered is set too.
         */
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    if (ctx->request_body_processed) {
        // should we use r->internal or r->filter_finalize?
        return NGX_DECLINED;
    }

    if (ctx->intervention_triggered) {
        return NGX_DECLINED;
    }

    if (ctx->waiting_more_body == 1)
    {
        /*
         * While the body is awaited only the post handler resumes the phases,
         * and it clears this flag first.  Getting here with the flag set means
         * that nginx gave up reading the body and has redirected the request:
         * through error_page (400, 413, 500) or, after a client abort or
         * timeout, through post_action.  No more data will come and nobody
         * would resume the request: inspect what was read, and enforce the
         * verdict even on an error_page pass, since the redirect target may
         * hand the partial body to a backend.
         */
        dd("reading the request body has failed. / count: %d",
            r->main->count);

        ctx->waiting_more_body = 0;
        ctx->body_read_failed = 1;
    }

    if (ctx->body_requested == 0)
    {
        ngx_int_t rc = NGX_OK;

        ctx->body_requested = 1;

        dd("asking for the request body, if any. Count: %d",
            r->main->count);
        /**
         * TODO: Check if there is any benefit to use request_body_in_single_buf set to 1.
         *
         *       saw some module using this request_body_in_single_buf
         *       but not sure what exactly it does, same for the others options below.
         *
         * r->request_body_in_single_buf = 1;
         */
        r->request_body_in_single_buf = 1;
        r->request_body_in_persistent_file = 1;
        if (!r->request_body_in_file_only) {
            // If the above condition fails, then the flag below will have been
            // set correctly elsewhere. We need to set the flag here for other
            // conditions (client_body_in_file_only not used but
            // client_body_buffer_size is)
            r->request_body_in_clean_file = 1;
        }

        rc = ngx_http_read_client_request_body(r,
            ngx_http_modsecurity_request_read);
        if (rc == NGX_ERROR || rc >= NGX_HTTP_SPECIAL_RESPONSE) {
#if (nginx_version < 1002006) ||                                             \
    (nginx_version >= 1003000 && nginx_version < 1003009)
            r->main->count--;
#endif

            /*
             * The read can fail within this call as well (a part of the body
             * came with the headers, the next read brings a bad chunk): the
             * error_page pass must then enforce its verdict on what was read,
             * as after a failure while waiting for the body.
             */
            ctx->body_read_failed = 1;

            return rc;
        }

        /**
         * Give back the reference taken by ngx_http_read_client_request_body()
         * right here rather than in the post handler: nginx does not call the
         * post handler when it rejects the body while reading it (a malformed
         * or too large chunk, a short, long or too large HTTP/2 body), and the
         * access phase, unlike the content phase, does not finalize the
         * request on NGX_DONE. The request would then be finalized with a
         * reference nobody owns, and it, its connection and the transaction
         * would never be freed nor logged. This is the decrement that
         * ngx_http_finalize_request(r, NGX_DONE) makes for content handlers
         * (and ngx_http_mirror_module); calling it here instead would also
         * reset the handlers of a request whose body is being discarded.
         */
#if defined(nginx_version) && nginx_version >= 8011
        r->main->count--;
#endif

        if (rc == NGX_AGAIN)
        {
            dd("nginx is asking us to wait for more data.");

            ctx->waiting_more_body = 1;
            return NGX_DONE;
        }
    }

    if (ctx->waiting_more_body == 0)
    {
        int ret = 0;

        dd("request body is ready to be processed");

        r->write_event_handler = ngx_http_core_run_phases;

        ngx_chain_t *chain = r->request_body != NULL
                             ? r->request_body->bufs : NULL;

        /**
         * TODO: Speed up the analysis by sending chunk while they arrive.
         *
         * Notice that we are waiting for the full request body to
         * start to process it, it may not be necessary. We may send
         * the chunks to ModSecurity while nginx keep calling this
         * function.
         */

        /*
         * The body read failed after a part of it was written to the
         * temporary file (h468: the request goes on to an error_page or
         * post_action target): nginx adds the buffer in the file only once
         * the body is complete, so the part written is in no buffer.  Read
         * it first; the part after the last write is still in memory, in
         * bufs, and follows in the loop below.
         */
        if (r->request_body == NULL) {
            /*
             * ngx_http_read_client_request_body() returns NGX_OK without
             * allocating r->request_body while nginx is already discarding
             * the body (r->discard_body), e.g. when the error_page of a 413
             * raised on Content-Length is processed. Nothing to inspect.
             */
            dd("request body is being discarded, nothing to inspect.");

        } else if (r->request_body->temp_file != NULL
            && r->request_body->temp_file->file.fd != NGX_INVALID_FILE
            && r->request_body->temp_file->file.offset > 0
            && (chain == NULL || !chain->buf->in_file))
        {
            ngx_buf_t  b;
            off_t      written;

            ngx_memzero(&b, sizeof(ngx_buf_t));
            b.in_file = 1;
            b.file = &r->request_body->temp_file->file;
            written = r->request_body->temp_file->file.offset;
            b.file_last = written;

            ret = ngx_http_modsecurity_append_request_body_file(r, ctx, &b);

            /* ngx_read_file() advances it; a 3456 restart reads it again */
            r->request_body->temp_file->file.offset = written;

            if (ret == NGX_ERROR) {
                /* the 500 page is not inspected as a response */
                ctx->request_body_error = 1;
                return ngx_http_modsecurity_internal_error(r, ctx);
            }
            if (ret > 0) {
                ctx->intervention_triggered = 1;
                return ngx_http_modsecurity_access_intervention(r, ret);
            }
            if (ret == NGX_DONE) {
                /* ProcessPartial: the library takes no more of the body */
                chain = NULL;
            }
        }

        while (chain)
        {
            if (chain->buf->in_file) {
                /*
                 * This part of the request body was saved to a file: read
                 * it through the descriptor nginx holds.
                 */
                dd("request body inspection: file -- %s",
                    chain->buf->file->name.data);

                ret = ngx_http_modsecurity_append_request_body_file(r, ctx,
                    chain->buf);
                if (ret == NGX_ERROR) {
                    /* the 500 page is not inspected as a response */
                    ctx->request_body_error = 1;
                    return ngx_http_modsecurity_internal_error(r, ctx);
                }
                if (ret > 0) {
                    ctx->intervention_triggered = 1;
                    return ngx_http_modsecurity_access_intervention(r, ret);
                }
                if (ret == NGX_DONE) {
                    break;
                }

            } else {
                u_char *data = chain->buf->pos;

                dd("inspection request body in memory.");

                /* as for a file: ProcessPartial takes no more of the body */
                if (msc_append_request_body(ctx->modsec_transaction, data,
                        chain->buf->last - data) != 1)
                {
                    break;
                }
            }

            /*
             * Over SecRequestBodyLimit, SecRequestBodyLimitAction Reject
             * leaves a 403 pending in the transaction (rule engine On).
             * Take it here, also for the last buffer (usually the only one
             * when the body is in memory): phase 2 evaluates a rule before
             * it looks at a pending intervention, and that rule could
             * replace or clear it.
             */
            ret = ngx_http_modsecurity_process_intervention(ctx->modsec_transaction, r, 0);
            if (ret > 0) {
                ctx->intervention_triggered = 1;
                return ngx_http_modsecurity_access_intervention(r, ret);
            }

            if (chain->buf->last_buf) {
                break;
            }
            chain = chain->next;
        }

        /**
         * At this point, all the request body was sent to ModSecurity
         * and we want to make sure that all the request body inspection
         * happened; consequently we have to check if ModSecurity have
         * returned any kind of intervention.
         */

/* XXX: once more -- is body can be modified ?  content-length need to be adjusted ? */

        old_pool = ngx_http_modsecurity_pcre_malloc_init(r->pool);
        msc_process_request_body(ctx->modsec_transaction);
        ctx->request_body_processed = 1;
        ngx_http_modsecurity_pcre_malloc_done(old_pool);

        ret = ngx_http_modsecurity_process_intervention(ctx->modsec_transaction, r, 0);
        if (r->error_page && !ctx->body_read_failed) {
            return NGX_DECLINED;
            }
        if (ret > 0) {
            ctx->intervention_triggered = 1;
            return ngx_http_modsecurity_access_intervention(r, ret);
        }
    }

    dd("Nothing to add on the body inspection, reclaiming a NGX_DECLINED");
#endif
    return NGX_DECLINED;
}


ngx_int_t
ngx_http_modsecurity_access_handler(ngx_http_request_t *r)
{
    return ngx_http_modsecurity_request_phases(r, 0);
}


#if defined(nginx_version) && nginx_version >= 1013004

/*
 * Under "satisfy any" the access phase ends at the first access handler
 * that returns NGX_OK, so an access module whose handler runs before
 * ngx_http_modsecurity_access_handler(), such as one loaded with
 * "load_module" after this module, can grant access before ModSecurity has
 * seen the request.  Within a phase nginx runs the handlers in the reverse
 * order of their modules, and that order is not ours to choose, so this
 * handler, in the precontent phase, runs the request phases when the
 * access phase handler did not: "satisfy" does not apply to this phase,
 * and the limit_req and limit_conn handlers, in the preaccess phase, still
 * run before ModSecurity.
 *
 * Subrequests skip the access phase and are not inspected; neither are
 * they here.  A transaction the access phase handler started is left to
 * it.  This handler never returns NGX_OK, which would end the precontent
 * phase before try_files and mirror run.
 */
ngx_int_t
ngx_http_modsecurity_precontent_handler(ngx_http_request_t *r)
{
    ngx_http_modsecurity_ctx_t  *ctx;

    if (r != r->main) {
        return NGX_DECLINED;
    }

    ctx = ngx_http_modsecurity_get_module_ctx(r);

    if (ctx != NULL && !ctx->access_fallback) {
        return NGX_DECLINED;
    }

    if (ctx == NULL) {
        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "ModSecurity: the access phase ended before "
                       "its handler ran, inspecting the request in the "
                       "precontent phase");
    }

    return ngx_http_modsecurity_request_phases(r, 1);
}

#endif
