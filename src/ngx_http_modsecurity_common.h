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


#ifndef _NGX_HTTP_MODSECURITY_COMMON_H_INCLUDED_
#define _NGX_HTTP_MODSECURITY_COMMON_H_INCLUDED_

#include <nginx.h>
#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

#if (NGX_THREADS) && (NGX_PCRE2)
#include <ngx_thread_pool.h>
#endif

#include <modsecurity/modsecurity.h>
#include <modsecurity/transaction.h>


/* #define MSC_USE_RULES_SET 1 */

#if defined(MODSECURITY_CHECK_VERSION)
#if MODSECURITY_VERSION_NUM >= 304010
#define MSC_USE_RULES_SET 1
#endif
#endif

#if defined(MSC_USE_RULES_SET)
#include <modsecurity/rules_set.h>
#else
#include <modsecurity/rules.h>
#endif


/**
 * TAG_NUM:
 *
 * Alpha  - 001
 * Beta   - 002
 * Dev    - 010
 * Rc1    - 051
 * Rc2    - 052
 * ...    - ...
 * Release- 100
 *
 */

#define MODSECURITY_NGINX_MAJOR "1"
#define MODSECURITY_NGINX_MINOR "0"
#define MODSECURITY_NGINX_PATCHLEVEL "4"
#define MODSECURITY_NGINX_TAG ""
#define MODSECURITY_NGINX_TAG_NUM "100"

#define MODSECURITY_NGINX_VERSION MODSECURITY_NGINX_MAJOR "." \
    MODSECURITY_NGINX_MINOR "." MODSECURITY_NGINX_PATCHLEVEL \
    MODSECURITY_NGINX_TAG

#define MODSECURITY_NGINX_VERSION_NUM MODSECURITY_NGINX_MAJOR \
    MODSECURITY_NGINX_MINOR MODSECURITY_NGINX_PATCHLEVEL \
    MODSECURITY_NGINX_TAG_NUM

#define MODSECURITY_NGINX_WHOAMI "ModSecurity-nginx v" \
    MODSECURITY_NGINX_VERSION

typedef struct {
    ngx_str_t name;
    ngx_str_t value;
} ngx_http_modsecurity_header_t;


/*
 * Holder for the log destination given to libmodsecurity as the log callback
 * data.  The indirection allows the destination to be redirected to the
 * thread pool's log once the request -- and thus its connection log -- is
 * gone.
 */
typedef struct {
    ngx_log_t  *log;
} ngx_http_modsecurity_msclog_t;


#if (NGX_THREADS) && (NGX_PCRE2)

/*
 * Heap-allocated so that it can outlive the request: owned by the request's
 * context until the logging task is posted, by the task afterwards.
 */
typedef struct {
    ngx_thread_task_t               task;
    Transaction                    *transaction;
    ngx_http_modsecurity_msclog_t   msclog;
} ngx_http_modsecurity_log_task_t;

#endif


typedef struct {
    ngx_http_request_t *r;
    Transaction *modsec_transaction;
    ModSecurityIntervention *delayed_intervention;
    ngx_http_modsecurity_msclog_t msclog;
#if (NGX_THREADS) && (NGX_PCRE2)
    ngx_http_modsecurity_log_task_t *log_task;
#endif

#if defined(MODSECURITY_SANITY_CHECKS) && (MODSECURITY_SANITY_CHECKS)
    /*
     * Should be filled with the headers that were sent to ModSecurity.
     *
     * The idea is to compare this set of headers with the headers that were
     * sent to the client. This check was placed because we don't have control
     * over other modules, thus, we may partially inspect the headers.
     *
     */
    ngx_array_t *sanity_headers_out;
#endif

    unsigned waiting_more_body:1;
    unsigned body_requested:1;
    unsigned processed:1;
    /*
     * State of the native logging phase, msc_process_logging(), which
     * ngx_http_modsecurity_log_transaction() or the log thread pool runs at
     * most once per transaction:
     *
     *   logged  native_logging_failed
     *     0       0                    not attempted yet
     *     1       1                    attempt in progress, handed to the
     *                                  log thread pool, or it failed
     *     1       0                    attempt completed successfully
     *
     * "logged" is set before the native call, so neither a repeated call nor
     * a call re-entering from libModSecurity runs the logging phase again.
     * It is cleared only when posting the attempt to the log thread pool
     * fails, before any native call. An attempt only counts as successful
     * once msc_process_logging() has returned 1 on the event loop; the
     * result of an attempt in the thread pool is logged by the thread.
     */
    unsigned logged:1;
    unsigned native_logging_failed:1;
    unsigned intervention_triggered:1;
    unsigned request_body_processed:1;
    /*
     * Set by ngx_http_modsecurity_process_intervention() when the
     * intervention it applied was a redirect, i.e. it installed the
     * Location header. The header filter branches on this, not on
     * r->headers_out.location, which the response may carry anyway.
     */
    unsigned intervention_redirect:1;
    /*
     * msc_process_response_body() ran: the response-body phase is a one-shot
     * finalize, so later body filter invocations for the same transaction
     * (a subrequest sharing the pool, or nginx re-entering the filter chain
     * after a finalize) must not append to or re-process it.
     */
    unsigned response_body_processed:1;
} ngx_http_modsecurity_ctx_t;


typedef struct {
    void                      *pool;
    ModSecurity               *modsec;
    ngx_uint_t                 rules_inline;
    ngx_uint_t                 rules_file;
    ngx_uint_t                 rules_remote;
#if (NGX_THREADS) && (NGX_PCRE2)
    ngx_flag_t                 log_thread_pool_used;
#endif
} ngx_http_modsecurity_main_conf_t;


typedef struct {
    void                      *pool;
    /* RulesSet or Rules */
    void                      *rules_set;

    ngx_flag_t                 enable;
    ngx_flag_t                 use_error_log;
#if defined(MODSECURITY_SANITY_CHECKS) && (MODSECURITY_SANITY_CHECKS)
    ngx_flag_t                 sanity_checks_enabled;
#endif

    ngx_http_complex_value_t  *transaction_id;
#if (NGX_THREADS) && (NGX_PCRE2)
    ngx_thread_pool_t         *log_thread_pool;
    ngx_uint_t                 log_max_pending;
#endif
} ngx_http_modsecurity_conf_t;


typedef ngx_int_t (*ngx_http_modsecurity_resolv_header_pt)(ngx_http_request_t *r, ngx_str_t name, off_t offset);

typedef struct {
    ngx_str_t name;
    ngx_uint_t offset;
    ngx_http_modsecurity_resolv_header_pt resolver;
} ngx_http_modsecurity_header_out_t;


extern ngx_module_t ngx_http_modsecurity_module;

/* ngx_http_modsecurity_module.c */
int ngx_http_modsecurity_process_intervention (Transaction *transaction, ngx_http_request_t *r, ngx_int_t early_log);
ngx_http_modsecurity_ctx_t *ngx_http_modsecurity_create_ctx(ngx_http_request_t *r);
ngx_http_modsecurity_ctx_t *ngx_http_modsecurity_get_module_ctx(ngx_http_request_t *r);
char *ngx_str_to_char(ngx_str_t a, ngx_pool_t *p);
#if (NGX_PCRE2)
#define ngx_http_modsecurity_pcre_malloc_init(x) NULL
#define ngx_http_modsecurity_pcre_malloc_done(x) (void)x
#else
ngx_pool_t *ngx_http_modsecurity_pcre_malloc_init(ngx_pool_t *pool);
void ngx_http_modsecurity_pcre_malloc_done(ngx_pool_t *old_pool);
#endif

/* ngx_http_modsecurity_body_filter.c */
ngx_int_t ngx_http_modsecurity_body_filter_init(void);
ngx_int_t ngx_http_modsecurity_body_filter(ngx_http_request_t *r, ngx_chain_t *in);

/* ngx_http_modsecurity_header_filter.c */
ngx_int_t ngx_http_modsecurity_header_filter_init(void);
ngx_int_t ngx_http_modsecurity_header_filter(ngx_http_request_t *r);
#if defined(MODSECURITY_SANITY_CHECKS) && (MODSECURITY_SANITY_CHECKS)
int ngx_http_modsecurity_store_ctx_header(ngx_http_request_t *r, ngx_str_t *name, ngx_str_t *value);
#endif

/* ngx_http_modsecurity_log.c */
void ngx_http_modsecurity_log(void *data, const void* msg);
ngx_int_t ngx_http_modsecurity_log_handler(ngx_http_request_t *r);
ngx_int_t ngx_http_modsecurity_log_phase_handler(ngx_http_request_t *r);
#if (NGX_THREADS) && (NGX_PCRE2)
ngx_int_t ngx_http_modsecurity_log_init_process(ngx_cycle_t *cycle);
#endif

/* ngx_http_modsecurity_access.c */
ngx_int_t ngx_http_modsecurity_access_handler(ngx_http_request_t *r);

#endif /* _NGX_HTTP_MODSECURITY_COMMON_H_INCLUDED_ */
