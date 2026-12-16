#!/usr/bin/perl

#
# ModSecurity, http://www.modsecurity.org/
# Copyright (c) 2015 Trustwave Holdings, Inc. (http://www.trustwave.com/)
#
# You may not use this file except in compliance with
# the License.  You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# If any of the files related to licensing are missing or if you have any
# other questions related to licensing please contact Trustwave Holdings, Inc.
# directly using the email address security@modsecurity.org.
#


# Regression test for a phase-4 RESPONSE_BODY "deny" action.
#
# By the time msc_process_response_body() detects a violation, response
# headers (status, Content-Length) have already been sent to the client --
# this connector does not delay headers until body inspection completes.
# ngx_http_modsecurity_body_filter() used to report that via
# ngx_http_filter_finalize_request(), which tries to send a *fresh* status
# line and headers regardless (via nginx's own ngx_http_clean_header()).
# Since headers were already flushed, this produced nginx's own "header
# already sent" [alert] and a corrupted response instead of a clean abort.
#
# The other cases cover the ways the body filter ends such a response:
#
# - through proxy_pass with proxy_cache the connection is closed at once;
#   the whole body has already been forwarded by then (see below);
# - SecResponseBodyLimitAction Reject over the limit ends the response
#   the same way; through proxy_cache it fires while the upstream response
#   is still being read, and there the upstream module used to keep
#   reading and cache the response that was rejected;
# - with xslt_stylesheet the xslt filter, which runs before this module,
#   holds the headers back until the transformed body is ready and then
#   sends both, so the rule sees the transformed body after the headers
#   went out and the response is ended the same way (skipped when nginx is
#   built without the xslt module);
# - a modsecurity_transaction_id with a variable is logged as it is.

###############################################################################

use warnings;
use strict;

use Test::More;
use Time::HiRes qw/time/;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy cache/);

my $has_xslt = $t->has_module('xslt');

my $xslt_location = $has_xslt ? <<'XSLT' : '';
        location /xslt/ {
            types { text/xml xml; }
            xslt_stylesheet %%TESTDIR%%/identity.xslt;
            alias %%TESTDIR%%/;
        }
XSLT

(my $conf = <<'CONF') =~ s/%%XSLT_LOCATION%%\n/$xslt_location/;

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path %%TESTDIR%%/cache keys_zone=one:1m;
    proxy_cache_path %%TESTDIR%%/cache-limit keys_zone=limit:1m;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        keepalive_timeout 30s;

        modsecurity on;
        modsecurity_rules_file %%TESTDIR%%/rules.conf;
        modsecurity_transaction_id "tid-$request_id";

        location / {
        }

        location /cached/ {
            proxy_pass http://127.0.0.1:8081/;
            proxy_cache one;
            proxy_cache_valid 200 1m;
        }

        location /limit/ {
            modsecurity_rules '
                SecResponseBodyLimit 1024
                SecResponseBodyLimitAction Reject
            ';
            alias %%TESTDIR%%/;
        }

        location /cached-limit/ {
            modsecurity_rules '
                SecResponseBodyLimit 1024
                SecResponseBodyLimitAction Reject
            ';
            proxy_pass http://127.0.0.1:8081/;
            proxy_cache limit;
            proxy_cache_valid 200 1m;
        }

%%XSLT_LOCATION%%
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            root %%TESTDIR%%;
        }
    }
}
CONF

$t->write_file_expand('nginx.conf', $conf);

$t->write_file('rules.conf', <<'RULES');
SecRuleEngine On
SecResponseBodyAccess On
SecResponseBodyMimeType text/plain text/xml
SecRule RESPONSE_BODY "@rx leakmarker" "id:103,phase:4,deny,status:403"
RULES

# The marker sits at the end of a large body, so the deny only fires once
# the whole response is buffered -- well after headers went out.
$t->write_file('leak.txt', ('x' x 8192) . "leakmarker\n");
$t->write_file('clean.txt', ('x' x 8192) . "\n");
# Large enough that the upstream response is still being read when the
# limit is hit.
$t->write_file('big.txt', ('y' x (1024 * 1024)) . "\n");

$t->write_file('leak.xml', '<?xml version="1.0"?>' . "\n"
    . '<doc>leakmarker</doc>' . "\n");
$t->write_file('identity.xslt', <<'XSL');
<?xml version="1.0"?>
<xsl:stylesheet version="1.0"
    xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
<xsl:output method="xml" media-type="text/xml"/>
<xsl:template match="@*|node()">
<xsl:copy><xsl:apply-templates select="@*|node()"/></xsl:copy>
</xsl:template>
</xsl:stylesheet>
XSL

mkdir($t->testdir() . '/cache');
mkdir($t->testdir() . '/cache-limit');

$t->run();
$t->plan(17);

###############################################################################

my $clean = http_get('/clean.txt');
like($clean, qr/^HTTP\/1\.[01] 200/, 'benign response body passes');

my $leak = http_get('/leak.txt');
# The body is small enough to arrive in a single buffer, so the deny fires
# before any of it is forwarded and the connection is dropped after the
# headers. (With a multi-buffer response the buffers preceding the one that
# carries last_buf are forwarded before phase 4 runs, so only the tail is
# withheld.)
unlike($leak // '', qr/leakmarker/,
    'leak marker body was not delivered to the client');

# proxy_cache, phase-4 deny. A keepalive HTTP/1.1 request, so that a
# request that is finished normally instead of terminated leaves the
# connection open and the client waiting (Test::Nginx gives up after 8
# seconds). For a proxied response the last buffer only comes once the
# whole upstream response was read and passed on, and the header filter
# keeps the upstream Content-Length, so the client gets the whole body,
# leak marker included, before phase 4 runs. This documents that
# limitation (master behaves the same); what the deny does here is close
# the connection at once instead of keeping it alive.
my $start = time();
my $cached = http(<<'REQ');
GET /cached/leak.txt HTTP/1.1
Host: localhost

REQ
my $elapsed = time() - $start;

like($cached // '', qr/^HTTP\/1\.1 200/, 'proxy_cache: response started');
like($cached // '', qr/^Content-Length: 8203\x0d$/mi,
    'proxy_cache: upstream Content-Length kept');
like($cached // '', qr/\x0d\x0a\x0d\x0ax{8192}leakmarker\n\z/,
    'proxy_cache: whole body delivered before phase 4 runs');
cmp_ok($elapsed, '<', 4, 'proxy_cache: connection closed at once');

# SecResponseBodyLimitAction Reject: the 8 KB body is over the 1 KB limit.
$start = time();
my $limit = http(<<'REQ');
GET /limit/clean.txt HTTP/1.1
Host: localhost

REQ
$elapsed = time() - $start;

unlike($limit // '', qr/x{8192}/,
    'response body limit: the body was not delivered');
cmp_ok($elapsed, '<', 4, 'response body limit: connection closed at once');

# The same through proxy_cache: the limit is hit while the 1 MB upstream
# response is still being read.
$start = time();
my $cached_limit = http(<<'REQ');
GET /cached-limit/big.txt HTTP/1.1
Host: localhost

REQ
$elapsed = time() - $start;

# With a 1 KB limit the intervention fires on the first buffer, before
# anything, headers included, is forwarded. The error log check below
# makes sure it is the limit that ended the response.
is($cached_limit // '', '',
    'response body limit, proxy_cache: nothing was delivered');
cmp_ok($elapsed, '<', 4,
    'response body limit, proxy_cache: connection closed at once');

# A cache entry would be written once the upstream response is complete;
# give the worker a moment, then check that the rejected one was not.
select undef, undef, undef, 0.5;
my @entries = glob($t->testdir() . '/cache-limit/*');
is(scalar @entries, 0,
    'response body limit, proxy_cache: the response was not cached');

SKIP: {
skip 'no xslt module', 1 unless $has_xslt;

unlike(http_get('/xslt/leak.xml') // '', qr/leakmarker/,
    'xslt: leak marker body was not delivered to the client');

}

my $d = $t->testdir();
my $errorlog = do {
    local $/ = undef;
    open my $fh, "<", "$d/error.log" or die "could not open: $!";
    <$fh>;
};
# Make sure the body was withheld *because the rule fired*, not because the
# worker died or the connection was refused for some unrelated reason.
like($errorlog, qr/\[id "103"\]/, 'phase-4 deny rule fired');
like($errorlog,
    qr/Response body limit is marked to reject.*GET \/cached-limit\/big\.txt/,
    'response body limit, proxy_cache: the limit ended the response');
unlike($errorlog, qr/header already sent/, 'no "header already sent" alert from the deny path');

# $request_id is 32 hex digits; the id must end there, without whatever
# followed the value in memory. This is not a regression guard: the pool
# memory after the value is usually zero, so the id without the NUL fix
# passes too.
like($errorlog, qr/\[unique_id "tid-[0-9a-f]{32}"\]/,
    'transaction id with a variable is logged as it is');
unlike($errorlog, qr/\[unique_id "tid-(?![0-9a-f]{32}")/,
    'no transaction id with trailing bytes');

###############################################################################
