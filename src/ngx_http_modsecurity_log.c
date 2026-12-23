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


void
ngx_http_modsecurity_log(void *log, const void* data)
{
    const char *msg;
    if (log == NULL) {
        return;
    }
    msg = (const char *) data;

    ngx_log_error(NGX_LOG_INFO, (ngx_log_t *)log, 0, "%s", msg);
}


/*
 * The ID of the rule in the log message of an intervention.  The message is
 * text, and has parts of the request and the response in front of the ID (the
 * matched data) and after it (the decoded path in [uri "..."], macros in
 * [msg "..."]).  libModSecurity before 3.0.18 does not escape the quotes in
 * them: with more than one [id "..."] in the message, one may come from there,
 * and the result is empty.
 */
static ngx_str_t
ngx_http_modsecurity_rule_id(const char *log)
{
    ngx_str_t  id;
    u_char    *p;

    ngx_str_null(&id);

    if (log == NULL) {
        return id;
    }

    p = (u_char *) ngx_strstr(log, "[id \"");
    if (p == NULL) {
        return id;
    }

    p += sizeof("[id \"") - 1;

    if (ngx_strstr(p, "[id \"") != NULL) {
        return id;
    }

    id.data = p;

    while (*p >= '0' && *p <= '9') {
        p++;
    }

    if (p[0] == '"' && p[1] == ']') {
        id.len = p - id.data;
    }

    return id;
}


/*
 * Percent-encodes every byte of the text that is not ASCII, as well as quotes,
 * backslashes and control characters: JSON has to be valid UTF-8, which
 * ngx_escape_json() does not check.
 */
static ngx_int_t
ngx_http_modsecurity_ascii(ngx_pool_t *pool, ngx_str_t *text)
{
    u_char  *p;
    size_t   len;

    len = text->len + 2 * ngx_escape_uri(NULL, text->data, text->len,
                                         NGX_ESCAPE_REFRESH);
    p = ngx_pnalloc(pool, len);
    if (p == NULL) {
        return NGX_ERROR;
    }

    ngx_escape_uri(p, text->data, text->len, NGX_ESCAPE_REFRESH);

    text->data = p;
    text->len = len;

    return NGX_OK;
}


/*
 * Writes a line to modsecurity_phase4_log for an intervention of a phase 4
 * rule.  "status" is what ngx_http_modsecurity_process_intervention() returns
 * for it, or 0 if the intervention is only logged.  A line that cannot be
 * written is reported in the error log and has no effect on the response.
 *
 * The line has nothing of the response, the arguments of the request or the
 * message of the rule, which can have parts of both.
 */
void
ngx_http_modsecurity_phase4_event(ngx_http_request_t *r,
    ngx_http_modsecurity_ctx_t *ctx, const ModSecurityIntervention *intervention,
    ngx_int_t status)
{
    u_char      *line, *last, *args;
    size_t       len;
    ssize_t      n;
    ngx_str_t    id, method, uri;
    const char  *result;

    if (ctx->phase4_log == NULL) {
        return;
    }

    if (status < 0) {
        result = "aborted";

    } else if (status > 0 && !r->header_sent) {
        result = "replaced";

    } else {
        result = "logged";
    }

    if (status <= 0 || r->header_sent) {
        status = ctx->response_status;
    }

    id = ngx_http_modsecurity_rule_id(intervention->log);

    /* the path as the client sent it: an internal redirect changes r->uri */

    uri = r->unparsed_uri;

    args = ngx_strlchr(uri.data, uri.data + uri.len, '?');
    if (args != NULL) {
        uri.len = args - uri.data;
    }

    /*
     * nginx keeps a method it has rejected over HTTP/2 and HTTP/3, which can
     * have any byte, for the error_page of the 400
     */
    method = r->method_name;

    if (ngx_http_modsecurity_ascii(r->pool, &uri) != NGX_OK
        || ngx_http_modsecurity_ascii(r->pool, &method) != NGX_OK)
    {
        return;
    }

    len = sizeof("{\"time\":\"\",\"client\":\"\",\"method\":\"\",\"uri\":\"\","
                 "\"status\":,\"result\":\"replaced\",\"action\":\"redirect\","
                 "\"rule_status\":,\"rule_id\":\"\"}") - 1
          + ngx_cached_http_log_iso8601.len
          + r->connection->addr_text.len
          + method.len + ngx_escape_json(NULL, method.data, method.len)
          + uri.len + ngx_escape_json(NULL, uri.data, uri.len)
          + 2 * NGX_INT_T_LEN
          + id.len
          + NGX_LINEFEED_SIZE;

    line = ngx_pnalloc(r->pool, len);
    if (line == NULL) {
        return;
    }

    last = ngx_sprintf(line, "{\"time\":\"%V\",\"client\":\"%V\","
                       "\"method\":\"",
                       &ngx_cached_http_log_iso8601,
                       &r->connection->addr_text);

    last = (u_char *) ngx_escape_json(last, method.data, method.len);

    last = ngx_sprintf(last, "\",\"uri\":\"");

    last = (u_char *) ngx_escape_json(last, uri.data, uri.len);

    last = ngx_sprintf(last, "\",\"status\":%i,\"result\":\"%s\","
                       "\"action\":\"%s\",\"rule_status\":%d,"
                       "\"rule_id\":\"%V\"}",
                       status, result,
                       intervention->url != NULL ? "redirect" : "deny",
                       intervention->status, &id);

    ngx_linefeed(last);

    len = last - line;

    n = ngx_write_fd(ctx->phase4_log->fd, line, len);

    if (n != (ssize_t) len) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, n == -1 ? ngx_errno : 0,
                      "ModSecurity: " ngx_write_fd_n " to \"%V\" %s",
                      &ctx->phase4_log->name,
                      n == -1 ? "failed" : "was incomplete");
    }
}


/*
 * Runs the native logging phase (phase 5 rules and the audit log) of the
 * request's transaction. It is called from the NGINX LOG phase and, for an
 * intervention in the access phase, from
 * ngx_http_modsecurity_process_intervention() ("early logging").
 *
 * msc_process_logging() runs at most once per transaction, whether the first
 * attempt succeeded or not; later calls return the stored result. NGX_ERROR
 * means that the native logging phase did not report success. NGX_OK only
 * means that it returned 1: libModSecurity does not report whether an audit
 * log record was written. NGINX ignores the result of LOG phase handlers, so
 * a failure here never changes a response.
 */
ngx_int_t
ngx_http_modsecurity_log_handler(ngx_http_request_t *r)
{
    int                           ret;
    ngx_pool_t                   *old_pool;
    ngx_http_modsecurity_ctx_t   *ctx;

    dd("catching a new _log_ phase handler");

    /*
    if (r->method != NGX_HTTP_GET &&
        r->method != NGX_HTTP_POST && r->method != NGX_HTTP_HEAD) {
        dd("ModSecurity is not ready to deal with anything different from " \
            "POST, GET or HEAD");
        return NGX_OK;
    }
    */
    ctx = ngx_http_modsecurity_get_module_ctx(r);

    dd("recovering ctx: %p", ctx);

    if (ctx == NULL) {
        dd("ModSecurity not enabled or error occurred");
        return NGX_OK;
    }

    if (ctx->logged) {
        dd("already logged earlier");
        return ctx->native_logging_failed ? NGX_ERROR : NGX_OK;
    }

    /*
     * Claim the attempt before the native call, so that a call re-entering
     * from a libModSecurity callback cannot run the logging phase again. Until
     * msc_process_logging() returns 1 the attempt counts as failed.
     */
    ctx->logged = 1;
    ctx->native_logging_failed = 1;

    if (ctx->modsec_transaction == NULL) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "ModSecurity: no transaction to run the logging "
                      "phase for");
        return NGX_ERROR;
    }

    /*
     * The body filter runs the response body phase when it sees the last
     * buffer. A response which ends without one (the upstream closed the
     * connection prematurely, the client went away) never gets there,
     * although what was received so far has already been passed on to the
     * client. It is too late to block, but the data still has to be
     * inspected and logged.
     *
     * As before, there is no response body phase for a response which
     * nginx marks header only (HEAD, and a 204 or 304: over HTTP/1 only
     * one without a status line, e.g. one that nginx itself makes), for a
     * response replaced after a phase 1
     * intervention, for an upgraded connection (101: a clean close passes
     * the last buffer through the body filter, a timeout or an error does
     * not), nor when the request has sent no response at all
     * (r->header_sent: no_response_body is only recorded once a header
     * went out, e.g. not for "return 444").
     *
     * Header only and the 101 come from ctx->no_response_body, which the
     * header filter records after nginx's own header filters: a post_action
     * sets r->header_only and may change the status and r->upstream before
     * the log phase, so neither can be read here.
     *
     * A subrequest gets no ctx (ngx_http_modsecurity_get_module_ctx()),
     * also when logged with "log_subrequest on": r == r->main is only a
     * safeguard.
     *
     * After a post_action, r has the loc conf of the post_action location:
     * modsecurity_use_error_log is the one saved by the header filter.
     */
    if (r == r->main && ctx->processed && !ctx->response_body_processed
        && r->header_sent && !ctx->no_response_body
        && !ctx->intervention_triggered)
    {
        ModSecurityIntervention       intervention;

        dd("response body was not processed, calling "
           "msc_process_response_body for %p", ctx);

        old_pool = ngx_http_modsecurity_pcre_malloc_init(r->pool);
        msc_process_response_body(ctx->modsec_transaction);
        ngx_http_modsecurity_pcre_malloc_done(old_pool);
        ctx->response_body_processed = 1;

        /*
         * A pending intervention would stop the rules of the logging phase:
         * take it, and log it.  It cannot be applied, so it must not change
         * the status the transaction logs either, as
         * ngx_http_modsecurity_process_intervention() would.
         */
        ngx_memzero(&intervention, sizeof(ModSecurityIntervention));
        intervention.status = 200;

        if (msc_intervention(ctx->modsec_transaction, &intervention) > 0) {
            if (ctx->use_error_log) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "%s",
                              intervention.log ? intervention.log
                              : "(no log message was specified)");
            }

            ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                          "ModSecurity: the response body phase ran after "
                          "the response was sent, the intervention could "
                          "not be applied");

            ngx_http_modsecurity_phase4_event(r, ctx, &intervention, 0);
        }

        if (intervention.log != NULL) {
            free(intervention.log);
        }

        if (intervention.url != NULL) {
            free(intervention.url);
        }
    }

    dd("calling msc_process_logging for %p", ctx);
    old_pool = ngx_http_modsecurity_pcre_malloc_init(r->pool);
    ret = msc_process_logging(ctx->modsec_transaction);
    ngx_http_modsecurity_pcre_malloc_done(old_pool);

    /* 1 is success and 0 failure; anything else is outside the API contract */
    if (ret != 1) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "ModSecurity: the logging phase %s (%d)",
                      ret == 0 ? "failed" : "returned an unexpected result",
                      ret);
        return NGX_ERROR;
    }

    ctx->native_logging_failed = 0;

    return NGX_OK;
}
