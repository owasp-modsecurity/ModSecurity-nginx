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


# Tests for ModSecurity module (range requests and response body inspection).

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

my $t = Test::Nginx->new()->has(qw/http proxy cache/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    default_type text/plain;

    proxy_cache_path %%TESTDIR%%/cache levels=1:2 keys_zone=range:1m;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecResponseBodyAccess On
            SecResponseBodyMimeType text/plain
            SecRule RESPONSE_BODY "@contains SECRET-LEAK" "id:911,phase:4,pass,log"
        ';

        location /inspect/ {
        }

        location /cached/ {
            proxy_pass http://127.0.0.1:%%PORT_8081%%/ranges/;
            proxy_cache range;
            proxy_cache_valid 200 1h;
        }

        location /force/ {
            proxy_pass http://127.0.0.1:%%PORT_8081%%/;
            proxy_force_ranges on;
        }

        location /proxy/ {
            proxy_pass http://127.0.0.1:%%PORT_8081%%/ranges/;
        }

        location /proxyoff/ {
            proxy_pass http://127.0.0.1:%%PORT_8081%%/ranges/;
            proxy_set_header Range "";
            proxy_set_header If-Range "";
        }

        location /bodyoff/ {
            modsecurity_rules 'SecResponseBodyAccess Off';
        }

        location /off/ {
            modsecurity off;
        }

        location /redir/ {
            try_files /nonexistent /off/file;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            max_ranges 0;
        }

        location /ranges/ {
            alias %%TESTDIR%%/;
        }
    }
}
EOF

# the matched string sits at bytes 100-110
my $body = ('a' x 100) . 'SECRET-LEAK' . ('b' x 100);

for my $d (qw/inspect bodyoff off/) {
	mkdir($t->testdir() . "/$d");
}
$t->write_file("inspect/$_", $body) for qw/plain before after multi ifrange/;
$t->write_file($_, $body) for qw/cachefile forcefile proxyfile proxyofffile/;
$t->write_file('bodyoff/file', $body);
$t->write_file('off/file', $body);

$t->run();
$t->plan(25);

###############################################################################

sub get_range {
	my ($uri, $range) = @_;
	return http(<<EOF);
GET $uri HTTP/1.0
Host: localhost
Range: bytes=$range

EOF
}

sub matched {
	my ($log, $uri) = @_;
	my @m = $log =~ /\[id "911"\][^\n]*\[uri "\Q$uri\E"\]/g;
	return scalar @m;
}

my $r = http_get('/inspect/plain');
like($r, qr/^HTTP.*200.*SECRET-LEAK/s, 'plain: 200');
unlike($r, qr/^Accept-Ranges/mi, 'plain: no Accept-Ranges');

# a range that leaves out the matched string
$r = get_range('/inspect/before', '0-99');
like($r, qr/^HTTP\/1\.1 200/, 'range before the match: full response');
like($r, qr/\r\n\r\na{100}SECRET-LEAK/, 'range before the match: body from byte 0');
unlike($r, qr/^Accept-Ranges/mi, 'range before the match: no Accept-Ranges');

$r = get_range('/inspect/after', '111-210');
like($r, qr/^HTTP\/1\.1 200/, 'range after the match: full response');

# two ranges whose part boundary would fall inside the matched string
$r = get_range('/inspect/multi', '0-104,105-210');
like($r, qr/^HTTP\/1\.1 200/, 'multipart range: full response');
unlike($r, qr/multipart\/byteranges/, 'multipart range: no byteranges');

# Range with a matching If-Range (the HEAD response has no body to match)
my ($etag) = http_head('/inspect/ifrange') =~ /^ETag: (.*?)\r?$/mi;
$r = http(<<EOF);
GET /inspect/ifrange HTTP/1.0
Host: localhost
Range: bytes=0-99
If-Range: $etag

EOF
like($r, qr/^HTTP\/1\.1 200.*\r\n\r\na{100}SECRET-LEAK/s,
	'Range with If-Range: full response from byte 0');

# a cached proxied response; the first request fills the cache
http_get('/cached/cachefile');
like(get_range('/cached/cachefile', '0-99'), qr/^HTTP\/1\.1 200.*\r\n\r\na{100}SECRET-LEAK/s,
	'cached: full response from byte 0');

# the upstream ignores ranges, nginx would apply them with proxy_force_ranges
like(get_range('/force/forcefile', '0-99'), qr/^HTTP\/1\.1 200.*\r\n\r\na{100}SECRET-LEAK/s,
	'proxy_force_ranges: full response from byte 0');

# an uncached proxy_pass forwards the client's Range unless told not to
like(get_range('/proxy/proxyfile', '0-99'), qr/^HTTP\/1\.1 206/,
	'uncached proxy: the backend answers 206');
like(get_range('/proxyoff/proxyofffile', '0-99'),
	qr/^HTTP\/1\.1 200.*\r\n\r\na{100}SECRET-LEAK/s,
	'proxy_set_header Range "": full response from byte 0');

# the connector cannot see SecResponseBodyAccess through the C API, so ranges
# are off in every location with modsecurity on
like(get_range('/bodyoff/file', '0-99'), qr/^HTTP\/1\.1 200/,
	'SecResponseBodyAccess Off: ranges off as well');

# locations without ModSecurity keep range support
like(get_range('/off/file', '0-99'), qr/^HTTP\/1\.1 206/, 'off: 206');

# unless the request was redirected there from a location with modsecurity on
like(get_range('/redir/x', '0-99'), qr/^HTTP\/1\.1 200.*\r\n\r\na{100}SECRET-LEAK/s,
	'redirected to off: full response from byte 0');

my $log = $t->read_file('error.log');
ok(matched($log, '/inspect/plain'), 'plain: rule matched');
ok(matched($log, '/inspect/before'), 'range before the match: rule matched');
ok(matched($log, '/inspect/after'), 'range after the match: rule matched');
ok(matched($log, '/inspect/multi'), 'multipart range: rule matched');
ok(matched($log, '/inspect/ifrange'), 'Range with If-Range: rule matched');
is(matched($log, '/cached/cachefile'), 2,
	'cached: rule matched for the ranged request as well');
ok(matched($log, '/force/forcefile'), 'proxy_force_ranges: rule matched');
ok(matched($log, '/proxyoff/proxyofffile'), 'proxy_set_header Range "": rule matched');
ok(matched($log, '/redir/x'), 'redirected to off: rule matched');

###############################################################################
