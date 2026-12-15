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
ngx_http_modsecurity_log(void *data, const void* msg)
{
    ngx_http_modsecurity_msclog_t  *msclog = data;

    if (msclog == NULL || msclog->log == NULL) {
        return;
    }

    ngx_log_error(NGX_LOG_INFO, msclog->log, 0, "%s", (const char *) msg);
}


#if (NGX_THREADS) && (NGX_PCRE2)

/* logging tasks of this worker posted and not yet completed */
static ngx_uint_t          ngx_http_modsecurity_log_pending;
static time_t              ngx_http_modsecurity_log_inline_warned;

/* keeps a gracefully exiting worker alive while tasks are pending */
static ngx_event_t         ngx_http_modsecurity_log_drain;
static ngx_connection_t    ngx_http_modsecurity_log_drain_dumb;

/* serialises msc_process_logging() within the worker */
static ngx_thread_mutex_t  ngx_http_modsecurity_log_mutex;
static ngx_flag_t          ngx_http_modsecurity_log_mutex_created;


ngx_int_t
ngx_http_modsecurity_log_init_process(ngx_cycle_t *cycle)
{
    ngx_http_modsecurity_main_conf_t  *mmcf;

    mmcf = ngx_http_cycle_get_module_main_conf(cycle,
                                               ngx_http_modsecurity_module);

    if (mmcf == NULL || !mmcf->log_thread_pool_used) {
        return NGX_OK;
    }

    if (ngx_thread_mutex_create(&ngx_http_modsecurity_log_mutex, cycle->log)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    ngx_http_modsecurity_log_mutex_created = 1;

    return NGX_OK;
}


static ngx_flag_t
ngx_http_modsecurity_log_lock(ngx_log_t *log)
{
    if (!ngx_http_modsecurity_log_mutex_created) {
        return 0;
    }

    return ngx_thread_mutex_lock(&ngx_http_modsecurity_log_mutex, log)
           == NGX_OK;
}


static void
ngx_http_modsecurity_log_unlock(ngx_flag_t locked, ngx_log_t *log)
{
    if (locked) {
        (void) ngx_thread_mutex_unlock(&ngx_http_modsecurity_log_mutex, log);
    }
}

#endif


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
 *
 * It reads the request, so it runs on the event loop, before the logging
 * phase is run inline or handed to the log thread pool. It runs at most
 * once: response_body_processed is set before anything else can call it.
 */
static void
ngx_http_modsecurity_log_response_body(ngx_http_request_t *r,
    ngx_http_modsecurity_ctx_t *ctx)
{
    ngx_pool_t               *old_pool;
    ModSecurityIntervention   intervention;

    if (r != r->main || !ctx->processed || ctx->response_body_processed
        || !r->header_sent || ctx->no_response_body
        || ctx->intervention_triggered)
    {
        return;
    }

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
    }

    if (intervention.log != NULL) {
        free(intervention.log);
    }

    if (intervention.url != NULL) {
        free(intervention.url);
    }
}


static ngx_int_t
ngx_http_modsecurity_log_transaction(ngx_http_request_t *r,
    ngx_http_modsecurity_ctx_t *ctx)
{
    int          ret;
    ngx_pool_t  *old_pool;
#if (NGX_THREADS) && (NGX_PCRE2)
    ngx_flag_t   locked;
#endif

    if (ctx->logged) {
        dd("already logged earlier");
        return ctx->native_logging_failed ? NGX_ERROR : NGX_OK;
    }

    /*
     * Claim the attempt before the native call, so that a call re-entering
     * from a libModSecurity callback cannot run the logging phase again (nor
     * wait for the mutex this call holds). Until msc_process_logging()
     * returns 1 the attempt counts as failed.
     */
    ctx->logged = 1;
    ctx->native_logging_failed = 1;

    if (ctx->modsec_transaction == NULL) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "ModSecurity: no transaction to run the logging "
                      "phase for");
        return NGX_ERROR;
    }

    ngx_http_modsecurity_log_response_body(r, ctx);

#if (NGX_THREADS) && (NGX_PCRE2)
    locked = ngx_http_modsecurity_log_lock(r->connection->log);
#endif

    dd("calling msc_process_logging for %p", ctx);
    old_pool = ngx_http_modsecurity_pcre_malloc_init(r->pool);
    ret = msc_process_logging(ctx->modsec_transaction);
    ngx_http_modsecurity_pcre_malloc_done(old_pool);

#if (NGX_THREADS) && (NGX_PCRE2)
    ngx_http_modsecurity_log_unlock(locked, r->connection->log);
#endif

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


#if (NGX_THREADS) && (NGX_PCRE2)

static void
ngx_http_modsecurity_log_thread_handler(void *data, ngx_log_t *log)
{
    int                               ret;
    ngx_flag_t                        locked;
    ngx_http_modsecurity_log_task_t  *lt = data;

    /* the request and its connection log may be gone by now */
    lt->msclog.log = log;

    locked = ngx_http_modsecurity_log_lock(log);
    ret = msc_process_logging(lt->transaction);
    ngx_http_modsecurity_log_unlock(locked, log);

    /* the request context may be gone too: report the result only here */
    if (ret != 1) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "ModSecurity: the logging phase %s (%d)",
                      ret == 0 ? "failed" : "returned an unexpected result",
                      ret);
    }

    /* the completion handler does not run if the worker exits first */
    msc_transaction_cleanup(lt->transaction);
    lt->transaction = NULL;
}


static void
ngx_http_modsecurity_log_thread_event_handler(ngx_event_t *ev)
{
    ngx_http_modsecurity_log_task_t  *lt = ev->data;

    ngx_free(lt);

    ngx_http_modsecurity_log_pending--;

    if (ngx_http_modsecurity_log_pending == 0
        && ngx_http_modsecurity_log_drain.timer_set)
    {
        ngx_del_timer(&ngx_http_modsecurity_log_drain);
    }
}


static void
ngx_http_modsecurity_log_drain_handler(ngx_event_t *ev)
{
    if (ngx_http_modsecurity_log_pending) {
        ngx_add_timer(ev, 1000);
    }
}


static ngx_int_t
ngx_http_modsecurity_log_offload(ngx_http_request_t *r,
    ngx_http_modsecurity_ctx_t *ctx, ngx_http_modsecurity_conf_t *mcf)
{
    ngx_http_modsecurity_log_task_t  *lt;

    if (ngx_http_modsecurity_log_pending >= mcf->log_max_pending) {
        return NGX_DECLINED;
    }

    lt = ctx->log_task;

    lt->transaction = ctx->modsec_transaction;

    lt->task.ctx = lt;
    lt->task.handler = ngx_http_modsecurity_log_thread_handler;
    lt->task.event.data = lt;
    lt->task.event.handler = ngx_http_modsecurity_log_thread_event_handler;

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "ModSecurity: posting logging to the thread pool");

    /*
     * Claim the attempt here, on the event loop, before posting: the thread
     * must not write the context, which may be gone by the time it runs.
     * The attempt counts as failed, as the result never comes back here;
     * the thread logs a failure itself.
     */
    ctx->logged = 1;
    ctx->native_logging_failed = 1;

    ngx_http_modsecurity_log_response_body(r, ctx);

    if (ngx_thread_task_post(mcf->log_thread_pool, &lt->task) != NGX_OK) {
        /*
         * the logging phase was not attempted: release the claim for the
         * inline fallback, which does not run the response body phase again
         */
        ctx->logged = 0;
        ctx->native_logging_failed = 0;
        return NGX_ERROR;
    }

    /* the task now owns the transaction and itself */
    ctx->modsec_transaction = NULL;
    ctx->log_task = NULL;

    ngx_http_modsecurity_log_pending++;

    if (!ngx_http_modsecurity_log_drain.timer_set) {
        ngx_http_modsecurity_log_drain.handler =
                                        ngx_http_modsecurity_log_drain_handler;
        ngx_http_modsecurity_log_drain.log = ngx_cycle->log;
        ngx_http_modsecurity_log_drain.data =
                                        &ngx_http_modsecurity_log_drain_dumb;
        ngx_http_modsecurity_log_drain_dumb.fd = (ngx_socket_t) -1;
        ngx_add_timer(&ngx_http_modsecurity_log_drain, 1000);
    }

    return NGX_OK;
}

#endif


ngx_int_t
ngx_http_modsecurity_log_phase_handler(ngx_http_request_t *r)
{
    ngx_http_modsecurity_ctx_t   *ctx;
#if (NGX_THREADS) && (NGX_PCRE2)
    ngx_http_modsecurity_conf_t  *mcf;
#endif

    ctx = ngx_http_modsecurity_get_module_ctx(r);
    if (ctx == NULL) {
        return NGX_OK;
    }

#if (NGX_THREADS) && (NGX_PCRE2)
    mcf = ngx_http_get_module_loc_conf(r, ngx_http_modsecurity_module);

    if (!ctx->logged && ctx->modsec_transaction != NULL
        && mcf->log_thread_pool != NULL && ctx->log_task != NULL)
    {
        if (ngx_http_modsecurity_log_offload(r, ctx, mcf) == NGX_OK) {
            return NGX_OK;
        }

        if (ngx_time() - ngx_http_modsecurity_log_inline_warned >= 10) {
            ngx_http_modsecurity_log_inline_warned = ngx_time();

            ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                          "ModSecurity: could not post logging to thread "
                          "pool, %ui tasks pending, processing inline",
                          ngx_http_modsecurity_log_pending);
        }
    }
#endif

    return ngx_http_modsecurity_log_transaction(r, ctx);
}


/*
 * Runs the native logging phase (phase 5 rules and the audit log) of the
 * request's transaction, for an intervention in the access phase: it is
 * called from ngx_http_modsecurity_process_intervention() ("early logging").
 * The NGINX LOG phase runs ngx_http_modsecurity_log_phase_handler(), which
 * can hand the transaction to the log thread pool instead. Both run the
 * phase through ngx_http_modsecurity_log_transaction().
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

    return ngx_http_modsecurity_log_transaction(r, ctx);
}
