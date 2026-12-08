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


# Tests for ModSecurity module (responses with a Content-Encoding).

###############################################################################

use warnings;
use strict;

use Test::More;
use IO::Uncompress::Gunzip qw(gunzip);

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy gzip/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    default_type text/plain;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecResponseBodyAccess On
            SecResponseBodyMimeType text/plain
            SecRule RESPONSE_BODY "@contains SECRET-LEAK" "id:911,phase:4,pass,log"
            SecRule RESPONSE_STATUS "@eq 200" "id:913,phase:4,pass,log"
        ';

        proxy_http_version 1.1;

        location /plain/ {
            proxy_pass http://127.0.0.1:%%PORT_8081%%/;
        }

        location /gz/ {
            modsecurity_rules '
                SecDebugLog %%TESTDIR%%/debug-gz.log
                SecDebugLogLevel 9
            ';
            proxy_pass http://127.0.0.1:%%PORT_8081%%/;
        }

        location /identity/ {
            proxy_pass http://127.0.0.1:%%PORT_8081%%/identity/;
        }

        location /strip/ {
            gzip on;
            gzip_types text/plain;
            gzip_min_length 1;
            gzip_http_version 1.0;
            proxy_set_header Accept-Encoding "";
            proxy_pass http://127.0.0.1:%%PORT_8081%%/;
        }

        location /failclosed/ {
            modsecurity_rules '
                SecRule RESPONSE_HEADERS:Content-Encoding "!@rx ^(?:identity)?$" "id:912,phase:3,t:lowercase,deny,status:502,log"
            ';
            proxy_pass http://127.0.0.1:%%PORT_8081%%/;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        gzip on;
        gzip_types text/plain;
        gzip_min_length 1;
        gzip_proxied any;

        location / {
        }

        location /identity/ {
            add_header Content-Encoding identity;
        }
    }
}
EOF

my $body = ('a' x 100) . 'SECRET-LEAK' . ('b' x 100);

mkdir($t->testdir() . '/identity');
$t->write_file('page', $body);
$t->write_file('identity/page', $body);

$t->run();
$t->plan(15);

###############################################################################

sub get {
	my ($uri, $gzip) = @_;
	my $ae = $gzip ? "Accept-Encoding: gzip\r\n" : '';
	return http("GET $uri HTTP/1.0\r\nHost: localhost\r\n$ae\r\n");
}

sub resp_body {
	my ($r) = @_;
	my ($b) = $r =~ /\r\n\r\n(.*)/s;
	return $b;
}

sub matched {
	my ($log, $id, $uri) = @_;
	return $log =~ /\[id "$id"\][^\n]*\[uri "\Q$uri\E"\]/;
}

sub skipped {
	my ($log, $uri) = @_;
	my @l = $log =~ /ModSecurity: response body not inspected, Content-Encoding is "gzip"[^\n]*request: "GET \Q$uri\E /g;
	return scalar @l;
}

like(get('/plain/page'), qr/^HTTP.*200.*SECRET-LEAK/s, 'plain: delivered');

my $r = get('/gz/page', 1);
like($r, qr/^Content-Encoding: gzip/mi, 'gzip: encoded response passed on');
my ($in, $out) = (resp_body($r), '');
gunzip(\$in => \$out);
is($out, $body, 'gzip: body unchanged');

like(get('/identity/page'), qr/^Content-Encoding: identity.*SECRET-LEAK/ms,
	'identity: delivered');

$r = get('/strip/page', 1);
like($r, qr/^Content-Encoding: gzip/mi, 'stripped Accept-Encoding: client still gets gzip');

like(get('/failclosed/page', 1), qr/^HTTP.*502/, 'phase 3 rule: encoded response refused');
like(get('/failclosed/page'), qr/^HTTP.*200/, 'phase 3 rule: plain response passed');
like(get('/failclosed/identity/page'), qr/^HTTP.*200/,
	'phase 3 rule: identity response passed');

my $log = $t->read_file('error.log');
ok(matched($log, 911, '/plain/page'), 'plain: rule matched');
ok(!matched($log, 911, '/gz/page'), 'gzip: rule not matched');
is(skipped($log, '/gz/page'), 1, 'gzip: logged once as not inspected');
unlike($t->read_file('debug-gz.log'), qr/Appending response body/,
	'gzip: body not appended');
ok(matched($log, 913, '/gz/page'), 'gzip: phase 4 still runs');
ok(matched($log, 911, '/identity/page'), 'identity: rule matched');
ok(matched($log, 911, '/strip/page') && !skipped($log, '/strip/page'),
	'stripped Accept-Encoding: inspected');

###############################################################################
