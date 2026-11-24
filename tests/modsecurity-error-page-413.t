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


# Tests for ModSecurity-nginx connector (error_page for a 413 nginx raises on
# Content-Length, where the error page takes a further internal redirect).

###############################################################################

use warnings;
use strict;

use Test::More;
use Socket qw/ CRLF /;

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

    modsecurity on;
    modsecurity_rules '
        SecRuleEngine On
        SecRequestBodyAccess On
    ';

    client_max_body_size 16;

    server {
        listen       127.0.0.1:8080;
        server_name  try_files;

        error_page 413 /errors/too-large;

        location / {
            try_files $uri @app;
        }

        location @app {
            proxy_pass http://127.0.0.1:%%PORT_8081%%;
        }
    }

    server {
        listen       127.0.0.1:8080;
        server_name  index;

        error_page 413 /;

        location / {
            index index.html;
        }
    }

    server {
        listen       127.0.0.1:8080;
        server_name  recursive;

        recursive_error_pages on;
        error_page 413 /index.html;

        location / {
        }
    }

    server {
        listen       127.0.0.1:8080;
        server_name  redirect1;

        modsecurity_rules '
            SecRule REQUEST_HEADERS:X-Redirect "@streq yes" \
                "id:1,phase:1,redirect:http://example.com/blocked"
        ';

        error_page 413 /index.html;

        location / {
        }
    }

    server {
        listen       127.0.0.1:8080;
        server_name  redirect2;

        modsecurity_rules '
            SecRule REQUEST_HEADERS:X-Redirect "@streq yes" \
                "id:2,phase:2,redirect:http://example.com/blocked"
        ';

        error_page 413 /;

        location / {
            index index.html;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        modsecurity off;
        client_max_body_size 0;

        location / {
            return 200 "SEE-THIS";
        }
    }
}

EOF

$t->write_file('index.html', 'SEE-THIS');
$t->run();
$t->plan(7);

###############################################################################

# the body arrives late, so nginx is still discarding it (r->discard_body)
# when the access phase runs for the error page

like(http_too_large('try_files'), qr/^HTTP.*413.*SEE-THIS/s,
	'413 error page, try_files fallback');
like(http_too_large('index'), qr/^HTTP.*413.*SEE-THIS/s,
	'413 error page, index');
like(http_too_large('recursive'), qr/^HTTP.*413.*SEE-THIS/s,
	'413 error page, recursive_error_pages');

# a redirect rule matching on the error page pass is not enforced there,
# and its Location must not be sent with the error page

my $r = http_too_large('redirect1', 'X-Redirect: yes');
like($r, qr/^HTTP.*413.*SEE-THIS/s, '413 error page, phase 1 redirect rule');
unlike($r, qr/^Location:/mi,
	'413 error page, no Location from a phase 1 redirect');

$r = http_too_large('redirect2', 'X-Redirect: yes');
like($r, qr/^HTTP.*413.*SEE-THIS/s, '413 error page, phase 2 redirect rule');
unlike($r, qr/^Location:/mi,
	'413 error page, no Location from a phase 2 redirect');

###############################################################################

sub http_too_large {
	my ($host, $header) = @_;

	return http(
		'POST /upload HTTP/1.1' . CRLF
		. "Host: $host" . CRLF
		. ($header ? $header . CRLF : '')
		. 'Connection: close' . CRLF
		. 'Content-Length: 17' . CRLF . CRLF,
		sleep => 0.2,
		body => 'x' x 17
	);
}

###############################################################################
