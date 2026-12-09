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
use IO::Compress::Gzip qw(gzip);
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

        location /none/ {
            proxy_pass http://127.0.0.1:%%PORT_8081%%/none/;
        }

        location /dup/ {
            proxy_pass http://127.0.0.1:%%PORT_8081%%/dup/;
        }

        location /static/ {
            add_header Content-Encoding gzip;
        }

        location /upper/ {
            add_header Content-Encoding GZIP;
        }

        location /dcb/ {
            add_header Content-Encoding dcb;
        }

        location /dcz/ {
            add_header Content-Encoding dcz;
        }

        location /pack/ {
            add_header Content-Encoding pack200-gzip;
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
                SecRule RESPONSE_HEADERS:Content-Encoding "@rx (?:^|,)[ \t]*(?:x-gzip|gzip|deflate|br|zstd|dcb|dcz|pack200-gzip|x-compress|compress)[ \t]*(?:,|$)" "id:912,phase:3,t:lowercase,deny,status:502,log,chain"
                SecRule REQUEST_METHOD "!@streq HEAD" "chain"
                SecRule RESPONSE_STATUS "!@rx ^(?:204|304)$"
            ';
            proxy_pass http://127.0.0.1:%%PORT_8081%%/;
        }

        location /fcstatic/ {
            add_header Content-Encoding gzip;
            modsecurity_rules '
                SecRule RESPONSE_HEADERS:Content-Encoding "@rx (?:^|,)[ \t]*(?:x-gzip|gzip|deflate|br|zstd|dcb|dcz|pack200-gzip|x-compress|compress)[ \t]*(?:,|$)" "id:914,phase:3,t:lowercase,deny,status:502,log,chain"
                SecRule REQUEST_METHOD "!@streq HEAD" "chain"
                SecRule RESPONSE_STATUS "!@rx ^(?:204|304)$"
            ';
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
            gzip off;
            add_header Content-Encoding Identity;
        }

        location /none/ {
            gzip off;
            add_header Content-Encoding none;
        }

        location /dup/ {
            gzip off;
            add_header Content-Encoding gzip;
            add_header Content-Encoding identity;
        }

        location /nocontent/ {
            add_header Content-Encoding gzip;
            return 204;
        }
    }
}
EOF

my $body = ('a' x 100) . 'SECRET-LEAK' . ('b' x 100);
my $gz;
gzip(\$body => \$gz);

for my $d (qw/identity none dup static upper dcb dcz pack fcstatic/) {
	mkdir($t->testdir() . "/$d");
}
$t->write_file($_, $body) for qw(page identity/page none/page);
$t->write_file($_, $gz)
	for qw(dup/page static/page upper/page dcb/page dcz/page pack/page
		fcstatic/page);

$t->run();
$t->plan(38);

###############################################################################

sub get {
	my ($uri, $gzip, $method, $extra) = @_;
	my $ae = $gzip ? "Accept-Encoding: gzip\r\n" : '';
	$method //= 'GET';
	$extra //= '';
	return http("$method $uri HTTP/1.0\r\nHost: localhost\r\n$ae$extra\r\n");
}

sub resp_body {
	my ($r) = @_;
	my ($b) = $r =~ /\r\n\r\n(.*)/s;
	return $b;
}

sub gunzipped {
	my ($r) = @_;
	my ($in, $out) = (resp_body($r), '');
	gunzip(\$in => \$out);
	return $out;
}

sub matched {
	my ($log, $id, $uri) = @_;
	return $log =~ /\[id "$id"\][^\n]*\[uri "\Q$uri\E"\]/;
}

sub skipped {
	my ($log, $uri) = @_;
	my @l = $log =~ /ModSecurity: response body not inspected, Content-Encoding is "[^"]*"[^\n]*request: "[A-Z]+ \Q$uri\E /g;
	return scalar @l;
}

like(get('/plain/page'), qr/^HTTP.*200.*SECRET-LEAK/s, 'plain: delivered');

my $r = get('/gz/page', 1);
like($r, qr/^Content-Encoding: gzip/mi, 'gzip: encoded response passed on');
is(gunzipped($r), $body, 'gzip: body unchanged');

like(get('/identity/page'), qr/^Content-Encoding: Identity.*SECRET-LEAK/ms,
	'Identity: delivered');
like(get('/none/page'), qr/^Content-Encoding: none.*SECRET-LEAK/ms,
	'unknown coding: delivered');

# add_header on a pre-compressed file: not in headers_out.content_encoding
$r = get('/static/page');
like($r, qr/^Content-Encoding: gzip/mi, 'add_header: encoded response passed on');
my ($lm) = $r =~ /^Last-Modified: (.*?)\r?$/mi;
is(gunzipped(get('/upper/page')), $body, 'add_header GZIP: body unchanged');

like(get('/dcb/page'), qr/^Content-Encoding: dcb/mi, 'add_header dcb: passed on');
like(get('/dcz/page'), qr/^Content-Encoding: dcz/mi, 'add_header dcz: passed on');
like(get('/pack/page'), qr/^Content-Encoding: pack200-gzip/mi,
	'add_header pack200-gzip: passed on');

# a backend that sends gzip, then identity
$r = get('/dup/page');
like($r, qr/^Content-Encoding: gzip.*^Content-Encoding: identity/ms,
	'two Content-Encoding headers: both passed on');

# no body, no log line
like(get('/static/page', 0, 'HEAD'), qr/^HTTP.*200/, 'add_header: HEAD');
like(get('/static/page', 0, 'GET', "If-Modified-Since: $lm\r\n"), qr/^HTTP.*304/,
	'add_header: 304');

$r = get('/strip/page', 1);
like($r, qr/^Content-Encoding: gzip/mi, 'stripped Accept-Encoding: client still gets gzip');

like(get('/failclosed/page', 1), qr/^HTTP.*502/, 'phase 3 rule: gzip refused');
like(get('/failclosed/page'), qr/^HTTP.*200/, 'phase 3 rule: plain passed');
like(get('/failclosed/identity/page'), qr/^HTTP.*200/,
	'phase 3 rule: Identity passed');
like(get('/failclosed/none/page'), qr/^HTTP.*200/,
	'phase 3 rule: unknown coding passed');
like(get('/failclosed/nocontent/'), qr/^HTTP.*204/, 'phase 3 rule: 204 passed');
like(get('/fcstatic/page'), qr/^HTTP.*502/, 'phase 3 rule: add_header gzip refused');
$r = get('/fcstatic/page', 0, 'HEAD');
like($r, qr/^HTTP.*200/, 'phase 3 rule: HEAD passed');
($lm) = $r =~ /^Last-Modified: (.*?)\r?$/mi;
like(get('/fcstatic/page', 0, 'GET', "If-Modified-Since: $lm\r\n"), qr/^HTTP.*304/,
	'phase 3 rule: 304 passed');

my $log = $t->read_file('error.log');
ok(matched($log, 911, '/plain/page'), 'plain: rule matched');
ok(!matched($log, 911, '/gz/page'), 'gzip: rule not matched');
is(skipped($log, '/gz/page'), 1, 'gzip: logged once as not inspected');
unlike($t->read_file('debug-gz.log'), qr/Appending response body/,
	'gzip: body not appended');
ok(matched($log, 913, '/gz/page'), 'gzip: phase 4 still runs');
ok(matched($log, 911, '/identity/page'), 'Identity: rule matched');
ok(matched($log, 911, '/none/page') && !skipped($log, '/none/page'),
	'unknown coding: inspected');
is(skipped($log, '/static/page'), 1, 'add_header: logged once, not for HEAD or 304');
is(skipped($log, '/upper/page'), 1, 'add_header GZIP: logged once');
is(skipped($log, '/dcb/page'), 1, 'add_header dcb: logged once');
is(skipped($log, '/dcz/page'), 1, 'add_header dcz: logged once');
is(skipped($log, '/pack/page'), 1, 'add_header pack200-gzip: logged once');
is(skipped($log, '/dup/page'), 1, 'two Content-Encoding headers: logged once');
ok(matched($log, 911, '/strip/page') && !skipped($log, '/strip/page'),
	'stripped Accept-Encoding: inspected');
is(skipped($log, '/failclosed/page'), 0, 'phase 3 rule: refused response not logged');
is(skipped($log, '/failclosed/nocontent/'), 0, '204: not logged');

###############################################################################
