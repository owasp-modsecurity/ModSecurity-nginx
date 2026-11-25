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

        location /auth/ {
            auth_request /auth;
        }

        location = /auth {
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

$t->write_file('files/body.txt', 'BAD BODY');
$t->write_file('auth/body.txt', 'BAD BODY');
$t->write_file('ssi.html', '<p><!--#include virtual="/files/body.txt" --></p>');

$t->run();

# a phase 4 deny comes after the response headers were sent

$t->todo_alerts();
$t->plan(5);

###############################################################################

unlike(http_get('/files/body.txt'), qr/BAD BODY/, 'static file');
unlike(http_get('/ssi.html'), qr/BAD BODY/, 'static file in ssi subrequest');
unlike(http_get('/auth/body.txt'), qr/BAD BODY/,
	'static file after auth_request');

like(http_get('/fill/x'), qr/BAD BODY/, 'cache filled without ModSecurity');
unlike(http_get('/cached/x'), qr/BAD BODY/,
	'cached response after auth_request');

###############################################################################
