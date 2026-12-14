#!/usr/bin/perl

# Tests for ModSecurity-nginx connector (redirects in phase 3).
#
# A redirect action in phase 3 replaces a response whose headers are
# already set. The client must get the redirect with its Location header,
# and nothing of the replaced response: no header, no body. error_page and
# msie_refresh apply as for a redirect in phase 1 or 2.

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
        listen       127.0.0.1:8080;
        server_name  localhost;

        root %%TESTDIR%%;
        msie_refresh on;

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecRule ARGS:r "@streq 1" "id:1,phase:3,status:302,redirect:http://www.example.com/blocked"
            SecRule ARGS:r "@streq crlf" "id:2,phase:3,status:302,redirect:http://www.example.com/%{ARGS.to}"
            SecRule ARGS:d "@streq 1" "id:3,phase:3,deny,status:403"
            SecRule ARGS:r2 "@streq 1" "id:4,phase:2,status:302,redirect:http://www.example.com/blocked"
        ';

        location /proxy/ {
            proxy_pass http://127.0.0.1:8081/;
        }

        location = /ep.html {
            error_page 302 = @custom;
        }

        location @custom {
            return 200 "CUSTOM-PAGE";
        }

        location /off/ {
            modsecurity off;
            error_page 404 /err;
        }

        location = /err {
            modsecurity_rules '
                SecAction "id:10,phase:1,status:302,redirect:http://www.example.com/from-err"
            ';
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        root %%TESTDIR%%/backend;

        location / {
            add_header Set-Cookie "session=secret";
            add_header Cache-Control "public, max-age=3600";
            add_header X-Backend "yes";
        }

        location = /moved {
            return 301 http://www.example.com/upstream-location;
        }
    }
}
EOF

$t->write_file('static.html', 'ORIGINAL-BODY');
$t->write_file('ep.html', 'ORIGINAL-BODY');
mkdir($t->testdir() . '/backend');
$t->write_file('backend/big.html', 'BACKEND-BODY' x 100000);
$t->run()->plan(30);

###############################################################################

my ($r, $body);

# phase 3 redirect of a static file

$r = http_get('/static.html?r=1');
like($r, qr!^HTTP/1\.1 302 !, 'static - status');
like($r, qr!^Location: http://www\.example\.com/blocked\x0d?$!m,
	'static - location');
unlike($r, qr!ORIGINAL-BODY!, 'static - original body not sent');
like($r, qr!302 Found!, 'static - nginx redirect page');
($body) = $r =~ /\x0d\x0a\x0d\x0a(.*)\z/s;
like($r, qr!^Content-Length: ${\ length($body)}\x0d?$!m,
	'static - content length of the redirect page');

# phase 3 redirect of a proxied response with its own headers and a large
# body: none of them reach the client

like(http_get('/proxy/big.html'), qr!^Set-Cookie: session=secret!m,
	'proxy - backend headers without a redirect');

$r = http_get('/proxy/big.html?r=1');
like($r, qr!^HTTP/1\.1 302 !, 'proxy - status');
like($r, qr!^Location: http://www\.example\.com/blocked\x0d?$!m,
	'proxy - location');
unlike($r, qr!^Set-Cookie:!mi, 'proxy - no Set-Cookie');
unlike($r, qr!^Cache-Control:!mi, 'proxy - no Cache-Control');
unlike($r, qr!^X-Backend:!mi, 'proxy - no backend header');
unlike($r, qr!BACKEND-BODY!, 'proxy - backend body not sent');

# the response's own Location is not the redirect's

$r = http_get('/proxy/moved?r=1');
like($r, qr!^HTTP/1\.1 302 !, 'upstream location - status');
is(() = $r =~ /^Location:/mig, 1, 'upstream location - one Location');
like($r, qr!^Location: http://www\.example\.com/blocked\x0d?$!m,
	'upstream location - the redirect target');

$r = http_get('/proxy/moved?d=1');
like($r, qr!^HTTP/1\.1 403 !, 'deny with upstream location - status');
unlike($r, qr!^Location:!mi, 'deny with upstream location - no Location');

# a deny in phase 3 is not changed

$r = http_get('/static.html?d=1');
like($r, qr!^HTTP/1\.1 403 !, 'deny - status');
unlike($r, qr!ORIGINAL-BODY!, 'deny - original body not sent');

# CR or LF in the redirect URL: no redirect, no injected header

$r = http_get('/static.html?r=crlf&to=ok%0d%0aX-Injected:%20yes');
like($r, qr!^HTTP/1\.1 500 !, 'crlf - status');
unlike($r, qr!^X-Injected:!mi, 'crlf - no injected header');
unlike($r, qr!^Location:!mi, 'crlf - no location');

# error_page applies to a redirect in phase 3 as in phase 2

like(http_get('/ep.html?r2=1'), qr!CUSTOM-PAGE!, 'error_page - phase 2');
like(http_get('/ep.html?r=1'), qr!CUSTOM-PAGE!, 'error_page - phase 3');

# msie_refresh applies to a redirect in phase 3

$r = http(<<EOF);
GET /static.html?r=1 HTTP/1.0
Host: localhost
User-Agent: Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)

EOF
like($r, qr!http-equiv="Refresh"!i, 'msie_refresh - refresh page');
like($r, qr!http://www\.example\.com/blocked!, 'msie_refresh - target');
unlike($r, qr!ORIGINAL-BODY!, 'msie_refresh - original body not sent');

# a redirect from the access phase of an error_page location is enforced:
# the client gets the redirect, nginx does not use error_page again

$r = http_get('/off/missing');
like($r, qr!^HTTP/1\.1 302 !, 'access phase error_page - status');
like($r, qr!^Location: http://www\.example\.com/from-err\x0d?$!m,
	'access phase error_page - location');

# no redirect: the response is untouched

like(http_get('/static.html'), qr!ORIGINAL-BODY!, 'no redirect - body');

###############################################################################
