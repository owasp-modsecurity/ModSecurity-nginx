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


# Tests for ModSecurity module: with SecRequestBodyLimitAction Reject, a body
# over the limit is answered with 403, also when the first phase 2 rule
# matches.  The library leaves the 403 pending when the body is appended;
# the connector has to take it before phase 2 runs, or that rule can replace
# it (pass clears it, a redirect overrides it).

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

my $t = Test::Nginx->new()->has(qw/http proxy/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            return 200 "backend reached";
        }
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        client_body_buffer_size 64k;

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecRequestBodyAccess On
            SecRequestBodyLimit 100
            SecRequestBodyLimitAction Reject
        ';

        # the body stays in memory, in one buffer
        location /pass {
            modsecurity_rules '
                SecRule REQUEST_HEADERS:X-First "@streq yes" "id:1,phase:2,pass,nolog"
            ';
            proxy_pass http://127.0.0.1:8081;
        }

        location /redirect {
            modsecurity_rules '
                SecRule REQUEST_HEADERS:X-First "@streq yes" "id:2,phase:2,redirect:http://www.example.com/,status:302,log"
            ';
            proxy_pass http://127.0.0.1:8081;
        }

        # the body is saved to a file; this path already took the
        # intervention after every chunk, kept here for coverage
        location /file/pass {
            client_body_in_file_only clean;
            modsecurity_rules '
                SecRule REQUEST_HEADERS:X-First "@streq yes" "id:3,phase:2,pass,nolog"
            ';
            proxy_pass http://127.0.0.1:8081;
        }
    }
}
EOF

$t->run()->plan(9);

###############################################################################

my $big = 'a' x 200;
my $small = 'a' x 50;

foreach my $loc ('/pass', '/file/pass') {
	like(post($loc, $big, 'yes'), qr/^HTTP\/1\.1 403/,
		"$loc: over the limit, first phase 2 rule matches");
	like(post($loc, $big, 'no'), qr/^HTTP\/1\.1 403/,
		"$loc: over the limit, first phase 2 rule does not match");
	like(post($loc, $small, 'yes'), qr/backend reached/,
		"$loc: under the limit");
}

my $r = post('/redirect', $big, 'yes');
like($r, qr/^HTTP\/1\.1 403/, 'redirect: over the limit, 403 is kept');
unlike($r, qr/^Location:/mi, 'redirect: over the limit, no Location');

like(post('/redirect', $small, 'yes'), qr/^HTTP\/1\.1 302/,
	'redirect: under the limit, the phase 2 redirect is sent');


###############################################################################

sub post {
	my ($uri, $body, $first) = @_;
	my $len = length($body);
	return http(<<EOF);
POST $uri HTTP/1.0
Host: localhost
X-First: $first
Content-Type: text/plain
Content-Length: $len

$body
EOF
}

###############################################################################
