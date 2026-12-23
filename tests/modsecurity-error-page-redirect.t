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

# Tests for ModSecurity module with redirect actions and error_page: a phase 3
# redirect on a response served through error_page is enforced, and the
# audit log gets the status of a redirect raised in the access phase.  A
# redirect URL with CR or LF is refused with nginx's own 500 page, with no
# error_page: the request is not passed on to an error_page target, nor is
# its response fetched again there.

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

        root %%TESTDIR%%/http;

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecAuditEngine On
            SecAuditLogParts ABFZ
            SecAuditLogType Serial
            SecAuditLog %%TESTDIR%%/audit.log
            SecResponseBodyAccess On
            SecRule ARGS:r3 "@streq 1" "id:1,phase:3,status:302,redirect:http://www.example.com/r3"
            SecRule ARGS:r1 "@streq 1" "id:2,phase:1,status:302,redirect:http://www.example.com/r1"
            SecRule ARGS:r2 "@streq 1" "id:3,phase:2,status:302,redirect:http://www.example.com/r2"
            SecRule ARGS:rc "@streq 1" "id:4,phase:3,status:302,redirect:http://www.example.com/%{ARGS.to}"
            SecRule RESPONSE_BODY "@contains CUSTOM-500" "id:5,phase:4,deny,status:403"
            SecRule ARGS:rc1 "@streq 1" "id:6,phase:1,status:302,redirect:http://www.example.com/%{ARGS.to}"
            SecRule ARGS:rc2 "@streq 1" "id:7,phase:2,status:302,redirect:http://www.example.com/%{ARGS.to}"
            SecRule RESPONSE_STATUS "@streq 500" "id:8,phase:3,pass,log,msg:\'500 page inspected\'"
        ';

        location /ep/ {
            error_page 404 /404.html;
            error_page 500 /500.html;
        }

        location /fb/ {
            error_page 500 = @backend;
            proxy_pass http://127.0.0.1:8081;
        }

        location @backend {
            proxy_pass http://127.0.0.1:8081;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            return 200 "BACKEND";
        }
    }
}

EOF

mkdir($t->testdir() . '/http');
mkdir($t->testdir() . '/http/ep');
$t->write_file('/http/404.html', 'CUSTOM-404');
$t->write_file('/http/500.html', 'CUSTOM-500');
$t->write_file('/http/ep/index.html', 'INDEX');

$t->run()->plan(21);

###############################################################################

my $r;

# a phase 3 redirect on the response served through error_page

$r = http_get('/ep/missing?r3=1');
like($r, qr!^HTTP/1\.1 302 !, 'phase 3 on error_page - status');
like($r, qr!^Location: http://www\.example\.com/r3\x0d?$!m,
	'phase 3 on error_page - location');
unlike($r, qr!CUSTOM-404!, 'phase 3 on error_page - page not sent');

like(http_get('/ep/missing'), qr!^HTTP/1\.1 404 .*CUSTOM-404!s,
	'no redirect - custom page');

# a redirect URL with CR or LF: nginx's own 500 page, not the error_page
# (which the phase 4 rule would cut off if it were inspected)

$r = http_get('/ep/index.html?rc=1&to=a%0d%0aX-Injected:%20yes');
like($r, qr!^HTTP/1\.1 500 .*<center>nginx!s, 'crlf - nginx error page');
unlike($r, qr!CUSTOM-500!, 'crlf - no error_page');
unlike($r, qr!^X-Injected:!mi, 'crlf - no injected header');

# with an error_page for 500 to a proxied location: the request the rule
# matched is not passed on (phases 1 and 2), and the response is not fetched
# again uninspected (phase 3)

like(http_get('/fb/x'), qr!BACKEND!, 'crlf - backend without a match');
$r = http_get('/fb/x?rc1=1&to=a%0d%0ab');
like($r, qr!^HTTP/1\.1 500 !, 'crlf phase 1 - status');
unlike($r, qr!BACKEND!, 'crlf phase 1 - not passed on');
$r = http_get('/fb/x?rc2=1&to=a%0d%0ab');
like($r, qr!^HTTP/1\.1 500 !, 'crlf phase 2 - status');
unlike($r, qr!BACKEND!, 'crlf phase 2 - not passed on');
$r = http_get('/fb/x?rc=1&to=a%0d%0ab');
like($r, qr!^HTTP/1\.1 500 !, 'crlf phase 3 - status');
unlike($r, qr!BACKEND!, 'crlf phase 3 - not fetched again');

# redirects from the access phase: the audit log gets the status sent

like(http_get('/ep/index.html?r1=1'), qr!^HTTP/1\.1 302 !, 'phase 1 - status');
like(http_get('/ep/index.html?r2=1'), qr!^HTTP/1\.1 302 !, 'phase 2 - status');

$t->stop();

# nginx's 500 page for a refused redirect is not inspected again

unlike($t->read_file('error.log'), qr/500 page inspected/,
	'crlf - 500 page not inspected');

# the status in section F of the audit log entry of a request

my @entries = split /^(?=---\w+---A--$)/m, $t->read_file('audit.log');

sub audit_status {
	my ($uri) = @_;
	my @e = grep { /^GET \Q$uri\E /m } @entries;
	return 'entries: ' . scalar @e unless @e == 1;
	return $e[0] =~ /-F--\x0aHTTP\/[\d.]+ (\d+)\x0a/ ? $1 : 'no F';
}

is(audit_status('/ep/index.html?r1=1'), 302, 'phase 1 - audit log status');
is(audit_status('/ep/index.html?r2=1'), 302, 'phase 2 - audit log status');
is(audit_status('/ep/missing?r3=1'), 302, 'phase 3 - audit log status');
is(audit_status('/ep/index.html?rc=1&to=a%0d%0aX-Injected:%20yes'), 500,
	'crlf - audit log status');

###############################################################################
