#!/usr/bin/perl

#
# ModSecurity connector for nginx, http://www.modsecurity.org/
# Copyright (c) 2026 OWASP Foundation (http://www.owasp.org/)
#
# You may not use this file except in compliance with
# the License.  You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# If any of the files related to licensing are missing or if you have any
# other questions related to licensing please contact OWASP.
#


# Tests for ModSecurity module: the response body of a file sent with
# sendfile must be inspected also when it is sent by a subrequest (SSI), or by
# the main request after an auth_request subrequest.
#
# The bodies are small: the phase 4 deny comes after the last buffer, and
# only postpone_output keeps the response (headers included) from the client
# until then, so a denied request gets an empty reply.  A body larger than
# that reaches the client before the deny; this is how the body filter
# works, and these tests do not cover it.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http ssi auth_request proxy cache/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path %%TESTDIR%%/cache keys_zone=one:1m;

    log_format cache '$uri $upstream_cache_status';

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        sendfile on;

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecResponseBodyAccess On
            SecResponseBodyMimeType text/plain text/html
            SecRule RESPONSE_BODY "@contains BAD BODY" "id:11,phase:response,deny,log,status:403"
        ';

        location / {
            ssi on;
        }

        location /files/ {
        }

        # included by SSI from a location with ModSecurity off: the main
        # request's setting governs the response, also for a body in memory
        # (proxied), as before

        location /off/ {
            modsecurity off;
        }

        location /off-proxy/ {
            modsecurity off;
            proxy_pass http://127.0.0.1:8081/;
        }

        location /auth/ {
            auth_request /auth;
        }

        location = /auth {
            return 200;
        }

        # an auth response whose Content-Type is not inspected
        location /auth-json/ {
            auth_request /auth-json;
        }

        location = /auth-json {
            default_type application/json;
            return 200;
        }

        # fills the cache without ModSecurity; the same key is then served
        # from the cache file behind auth_request

        location /fill/ {
            modsecurity off;
            proxy_pass http://127.0.0.1:8081/;
            proxy_cache one;
            proxy_cache_key body;
            proxy_cache_valid 200 1h;
        }

        location /cached/ {
            auth_request /auth;
            proxy_pass http://127.0.0.1:8081/;
            proxy_cache one;
            proxy_cache_key body;
            proxy_cache_valid 200 1h;
            access_log %%TESTDIR%%/cache.log cache;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            default_type text/plain;
            return 200 "BAD BODY";
        }
    }
}

EOF

mkdir($t->testdir() . '/files');
mkdir($t->testdir() . '/auth');
mkdir($t->testdir() . '/auth-json');
mkdir($t->testdir() . '/off');

$t->write_file('files/body.txt', 'BAD BODY');
$t->write_file('auth/body.txt', 'BAD BODY');
$t->write_file('auth-json/body.txt', 'BAD BODY');
$t->write_file('ssi.html', '<p><!--#include virtual="/files/body.txt" --></p>');
$t->write_file('off/body.txt', 'BAD BODY');
$t->write_file('ssi-off.html', '<p><!--#include virtual="/off/body.txt" --></p>');
$t->write_file('ssi-off-proxy.html',
	'<p><!--#include virtual="/off-proxy/x" --></p>');

$t->run();

# a phase 4 deny comes after the response headers were sent

$t->todo_alerts();
$t->plan(16);

###############################################################################

my $log;

unlike(http_get('/files/body.txt'), qr/BAD BODY/, 'static file');
unlike(http_get('/ssi.html'), qr/BAD BODY/, 'static file in ssi subrequest');
unlike(http_get('/auth/body.txt'), qr/BAD BODY/,
	'static file after auth_request');

like(http_get('/fill/x'), qr/BAD BODY/, 'cache filled without ModSecurity');
unlike(http_get('/cached/x'), qr/BAD BODY/,
	'cached response after auth_request');
like($t->read_file('cache.log'), qr!^/cached/x HIT$!m,
	'cached response after auth_request, from the cache');

# the reply is empty for a denied request: the rule must have matched

$log = $t->read_file('error.log');

like($log, qr/\[id "11"\].*\[uri "\/files\/body\.txt"\]/,
	'static file, rule matched');
like($log, qr/\[id "11"\].*\[uri "\/ssi\.html"\]/,
	'static file in ssi subrequest, rule matched');
like($log, qr/\[id "11"\].*\[uri "\/auth\/body\.txt"\]/,
	'static file after auth_request, rule matched');
like($log, qr/\[id "11"\].*\[uri "\/cached\/x"\]/,
	'cached response after auth_request, rule matched');

# the main request's setting governs what its SSI subrequests send

unlike(http_get('/ssi-off-proxy.html'), qr/BAD BODY/,
	'proxied body in ssi subrequest, modsecurity off there');
unlike(http_get('/ssi-off.html'), qr/BAD BODY/,
	'static file in ssi subrequest, modsecurity off there');

$log = $t->read_file('error.log');

like($log, qr/\[id "11"\].*\[uri "\/ssi-off-proxy\.html"\]/,
	'proxied body in ssi subrequest, modsecurity off there, rule matched');
like($log, qr/\[id "11"\].*\[uri "\/ssi-off\.html"\]/,
	'static file in ssi subrequest, modsecurity off there, rule matched');

# The library decides whether to inspect the body from the response headers
# it was given.  Here the auth subrequest's response, application/json, is
# the one it gets: the main request's headers are not passed to it after
# the auth subrequest (public PR #394 changes that).

TODO: {
local $TODO = 'needs #394';

unlike(http_get('/auth-json/body.txt'), qr/BAD BODY/,
	'auth response not inspected');
like($t->read_file('error.log'),
	qr/\[id "11"\].*\[uri "\/auth-json\/body\.txt"\]/,
	'auth response not inspected, rule matched');

}

###############################################################################
