"""Exercise the configuration factories with allocation failures.

The actual factory bodies are compiled with small NGINX and libModSecurity
doubles. Each failure is injected at the call the factory makes, and pool
destruction checks whether cleanup was registered for a live native object.
"""

from __future__ import annotations

from pathlib import Path
import os
import subprocess
import unittest

from runtime_harness import build_program, function_definition


MODULE = Path(__file__).resolve().parents[1] / "src" / "ngx_http_modsecurity_module.c"

PREAMBLE = r"""
#include <assert.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct ngx_pool_cleanup_s ngx_pool_cleanup_t;
struct ngx_pool_cleanup_s {
    void (*handler)(void *);
    void *data;
    ngx_pool_cleanup_t *next;
};
typedef struct {
    ngx_pool_cleanup_t *cleanup;
    void *allocations[2];
    unsigned allocation_count;
} ngx_pool_t;
typedef struct { ngx_pool_t *pool; } ngx_conf_t;
typedef struct { int unused; } ModSecurity;
typedef struct { int unused; } RulesSet;
typedef struct {
    ModSecurity *modsec;
    ngx_pool_t *pool;
} ngx_http_modsecurity_main_conf_t;
typedef struct {
    int enable;
    int enable_in_location;
    RulesSet *rules_set;
    ngx_pool_t *pool;
    void *transaction_id;
    int use_error_log;
    unsigned early_hints;
    int sanity_checks_enabled;
} ngx_http_modsecurity_conf_t;

#define NGX_CONF_ERROR ((char *) -1)
#define NGX_CONF_UNSET (-1)
#define NGX_CONF_UNSET_PTR ((void *) -1)
#define NGX_CONF_UNSET_UINT ((unsigned) -1)
#define MODSECURITY_NGINX_WHOAMI "test"
#define dd(...) ((void) 0)

enum { NO_FAILURE, FAIL_PCALLOC, FAIL_CLEANUP_ADD, FAIL_MSC_INIT,
       FAIL_CREATE_RULES };
static int fail_at;
static int pcalloc_calls, cleanup_add_calls, init_calls, rules_calls;
static int instance_cleanups, rules_cleanups, info_calls, log_calls;
static ModSecurity instance;
static RulesSet rules;

static void *ngx_pcalloc(ngx_pool_t *pool, size_t size)
{
    void *allocation;
    ++pcalloc_calls;
    if (fail_at == FAIL_PCALLOC) return NULL;
    allocation = calloc(1, size);
    assert(allocation != NULL && pool->allocation_count < 2);
    pool->allocations[pool->allocation_count++] = allocation;
    return allocation;
}

static ngx_pool_cleanup_t *ngx_pool_cleanup_add(ngx_pool_t *pool, size_t size)
{
    ngx_pool_cleanup_t *cleanup;
    (void) size;
    ++cleanup_add_calls;
    if (fail_at == FAIL_CLEANUP_ADD) return NULL;
    cleanup = calloc(1, sizeof(*cleanup));
    assert(cleanup != NULL);
    cleanup->next = pool->cleanup;
    pool->cleanup = cleanup;
    return cleanup;
}

static ModSecurity *msc_init(void)
{
    ++init_calls;
    return fail_at == FAIL_MSC_INIT ? NULL : &instance;
}

static RulesSet *msc_create_rules_set(void)
{
    ++rules_calls;
    return fail_at == FAIL_CREATE_RULES ? NULL : &rules;
}

static void ngx_http_modsecurity_log(void) {}

static void msc_set_connector_info(ModSecurity *modsec, const char *name)
{
    assert(modsec == &instance && strcmp(name, MODSECURITY_NGINX_WHOAMI) == 0);
    ++info_calls;
}

static void msc_set_log_cb(ModSecurity *modsec, void (*callback)(void))
{
    assert(modsec == &instance && callback == ngx_http_modsecurity_log);
    ++log_calls;
}

static void ngx_http_modsecurity_cleanup_instance(void *data)
{
    assert(((ngx_http_modsecurity_main_conf_t *) data)->modsec == &instance);
    ++instance_cleanups;
}

static void ngx_http_modsecurity_cleanup_rules(void *data)
{
    assert(((ngx_http_modsecurity_conf_t *) data)->rules_set == &rules);
    ++rules_cleanups;
}

static void destroy_pool(ngx_pool_t *pool)
{
    ngx_pool_cleanup_t *cleanup = pool->cleanup;
    unsigned i;
    while (cleanup != NULL) {
        ngx_pool_cleanup_t *next = cleanup->next;
        if (cleanup->handler != NULL) cleanup->handler(cleanup->data);
        free(cleanup);
        cleanup = next;
    }
    for (i = 0; i < pool->allocation_count; ++i) {
        free(pool->allocations[i]);
    }
}
"""

CHECKS = r"""
static void check_main(int failure)
{
    ngx_pool_t pool = {0};
    ngx_conf_t cf = {&pool};
    void *result;
    fail_at = failure;
    result = ngx_http_modsecurity_create_main_conf(&cf);
    assert((result != NULL) == (failure == NO_FAILURE));
    assert(pcalloc_calls == 1);
    assert(cleanup_add_calls == (failure != FAIL_PCALLOC));
    assert(init_calls == (failure == NO_FAILURE || failure == FAIL_MSC_INIT));
    assert(info_calls == (failure == NO_FAILURE));
    assert(log_calls == (failure == NO_FAILURE));
    destroy_pool(&pool);
    assert(instance_cleanups == (failure == NO_FAILURE));
    assert(rules_cleanups == 0);
}

static void check_location(int failure)
{
    ngx_pool_t pool = {0};
    ngx_conf_t cf = {&pool};
    void *result;
    fail_at = failure;
    result = ngx_http_modsecurity_create_conf(&cf);
    assert((result != NULL) == (failure == NO_FAILURE));
    if (result != NULL) {
        assert(((ngx_http_modsecurity_conf_t *) result)->enable_in_location == NGX_CONF_UNSET);
    }
    assert(pcalloc_calls == 1);
    assert(cleanup_add_calls == (failure != FAIL_PCALLOC));
    assert(rules_calls == (failure == NO_FAILURE || failure == FAIL_CREATE_RULES));
    destroy_pool(&pool);
    assert(rules_cleanups == (failure == NO_FAILURE));
    assert(instance_cleanups == 0);
}

int main(int argc, char **argv)
{
    int failure;
    if (argc != 3) return 2;
    failure = atoi(argv[2]);
    if (strcmp(argv[1], "main") == 0) {
        check_main(failure);
    } else if (strcmp(argv[1], "location") == 0) {
        check_location(failure);
    } else {
        return 2;
    }
    return 0;
}
"""


class ConfigFactoriesRuntimeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        source = MODULE.read_text(encoding="utf-8")
        factories = "\n".join(
            "static void *\n" + function_definition(source, name)
            for name in (
                "ngx_http_modsecurity_create_main_conf",
                "ngx_http_modsecurity_create_conf",
            )
        )
        flags = (
            ("-fsanitize=address,undefined", "-fno-omit-frame-pointer")
            if os.environ.get("CONFIG_FACTORIES_SANITIZE") == "1" else ()
        )
        cls.binary = build_program(cls, PREAMBLE + factories + CHECKS,
                                   "config_factories", flags)

    def test_success_and_failure_paths(self) -> None:
        for factory, failures in (
            ("main", (0, 1, 2, 3)),
            ("location", (0, 1, 2, 4)),
        ):
            for failure in failures:
                with self.subTest(factory=factory, failure=failure):
                    result = subprocess.run(
                        [str(self.binary), factory, str(failure)],
                        capture_output=True, text=True, timeout=30,
                        check=False,
                    )
                    self.assertEqual(result.returncode, 0,
                                     result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
