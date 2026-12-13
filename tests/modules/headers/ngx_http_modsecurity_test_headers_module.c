/*
 * ModSecurity connector for nginx, http://www.modsecurity.org/
 * Copyright (c) 2026 OWASP Foundation (http://www.owasp.org/)
 *
 * You may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * If any of the files related to licensing are missing or if you have any
 * other questions related to licensing please contact OWASP.
 *
 */

/*
 * Test only: a header filter that sets the response length the way the
 * "headers-more" module does for "more_set_headers 'Content-Length: N'":
 * it sets headers_out.content_length_n and adds a Content-Length entry to
 * headers_out.headers that headers_out.content_length points to.  Loaded
 * with "load_module", it is initialised after the connector, so its filter
 * runs before the connector's.
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>


typedef struct {
    ngx_int_t  length;
} ngx_http_modsecurity_test_headers_conf_t;


static ngx_int_t ngx_http_modsecurity_test_headers_filter(
    ngx_http_request_t *r);
static void *ngx_http_modsecurity_test_headers_create_conf(ngx_conf_t *cf);
static char *ngx_http_modsecurity_test_headers_merge_conf(ngx_conf_t *cf,
    void *parent, void *child);
static ngx_int_t ngx_http_modsecurity_test_headers_init(ngx_conf_t *cf);


static ngx_http_output_header_filter_pt  ngx_http_next_header_filter;


static ngx_command_t  ngx_http_modsecurity_test_headers_commands[] = {

    { ngx_string("modsecurity_test_content_length"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_num_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_modsecurity_test_headers_conf_t, length),
      NULL },

      ngx_null_command
};


static ngx_http_module_t  ngx_http_modsecurity_test_headers_module_ctx = {
    NULL,                                  /* preconfiguration */
    ngx_http_modsecurity_test_headers_init, /* postconfiguration */

    NULL,                                  /* create main configuration */
    NULL,                                  /* init main configuration */

    NULL,                                  /* create server configuration */
    NULL,                                  /* merge server configuration */

    ngx_http_modsecurity_test_headers_create_conf, /* create location conf */
    ngx_http_modsecurity_test_headers_merge_conf   /* merge location conf */
};


ngx_module_t  ngx_http_modsecurity_test_headers_module = {
    NGX_MODULE_V1,
    &ngx_http_modsecurity_test_headers_module_ctx, /* module context */
    ngx_http_modsecurity_test_headers_commands,    /* module directives */
    NGX_HTTP_MODULE,                       /* module type */
    NULL,                                  /* init master */
    NULL,                                  /* init module */
    NULL,                                  /* init process */
    NULL,                                  /* init thread */
    NULL,                                  /* exit thread */
    NULL,                                  /* exit process */
    NULL,                                  /* exit master */
    NGX_MODULE_V1_PADDING
};


static ngx_int_t
ngx_http_modsecurity_test_headers_filter(ngx_http_request_t *r)
{
    u_char                                    *p;
    ngx_table_elt_t                           *h;
    ngx_http_modsecurity_test_headers_conf_t  *conf;

    conf = ngx_http_get_module_loc_conf(r,
                                        ngx_http_modsecurity_test_headers_module);

    if (r != r->main || conf->length == NGX_CONF_UNSET) {
        return ngx_http_next_header_filter(r);
    }

    p = ngx_pnalloc(r->pool, NGX_OFF_T_LEN);
    if (p == NULL) {
        return NGX_ERROR;
    }

    h = ngx_list_push(&r->headers_out.headers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    h->hash = 1;
    ngx_str_set(&h->key, "Content-Length");
    h->value.data = p;
    h->value.len = ngx_sprintf(p, "%i", conf->length) - p;

    r->headers_out.content_length_n = conf->length;
    r->headers_out.content_length = h;

    return ngx_http_next_header_filter(r);
}


static void *
ngx_http_modsecurity_test_headers_create_conf(ngx_conf_t *cf)
{
    ngx_http_modsecurity_test_headers_conf_t  *conf;

    conf = ngx_pcalloc(cf->pool,
                       sizeof(ngx_http_modsecurity_test_headers_conf_t));
    if (conf == NULL) {
        return NULL;
    }

    conf->length = NGX_CONF_UNSET;

    return conf;
}


static char *
ngx_http_modsecurity_test_headers_merge_conf(ngx_conf_t *cf, void *parent,
    void *child)
{
    ngx_http_modsecurity_test_headers_conf_t  *prev = parent;
    ngx_http_modsecurity_test_headers_conf_t  *conf = child;

    ngx_conf_merge_value(conf->length, prev->length, NGX_CONF_UNSET);

    return NGX_CONF_OK;
}


static ngx_int_t
ngx_http_modsecurity_test_headers_init(ngx_conf_t *cf)
{
    ngx_http_next_header_filter = ngx_http_top_header_filter;
    ngx_http_top_header_filter = ngx_http_modsecurity_test_headers_filter;

    return NGX_OK;
}
