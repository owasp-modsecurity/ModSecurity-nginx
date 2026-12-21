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


# Tests for ModSecurity-nginx connector (response data after the last
# buffer: nginx replaces a response with a 412 page for a failed If-Match,
# the page cannot be written at once, and the content handler goes on with
# the body of the replaced response; the rules never see that body, and it
# must not follow the page).  The phase 4 denials of these responses are in
# modsecurity-response-body-after-last-buf-deny.t: they leave a "header
# already sent" alert, and this file checks that there is none.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v2 proxy cache autoindex rewrite empty_gif/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path %%TESTDIR%%/cache keys_zone=one:1m;

    log_format cache '$request_uri $upstream_cache_status';

    proxy_cache_key $uri$is_args$args;

    server {
        listen       127.0.0.1:8080;
        listen       127.0.0.1:8081 http2;
        server_name  localhost;

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecResponseBodyAccess On
            SecRule RESPONSE_BODY "@contains SECRET" "id:1,phase:4,deny,log,status:403"
            SecRule REQUEST_URI "@beginsWith /deny" "id:2,phase:1,deny,log,status:403"
        ';

        location / {
        }

        location /files/ {
            autoindex on;
        }

        location /app/ {
            proxy_pass http://127.0.0.1:8082;
            proxy_cache one;
            proxy_cache_valid 200 1h;
            access_log %%TESTDIR%%/cache.log cache;
        }

        location /gif/ {
            empty_gif;
        }

        location /limit_rate/ {
            alias %%TESTDIR%%/;
            limit_rate 100;
        }

        # fills the cache for /app/ without a phase 4 denial

        location /fill/ {
            modsecurity off;
            rewrite ^/fill(/.*)$ $1 break;
            proxy_pass http://127.0.0.1:8082;
            proxy_cache one;
            proxy_cache_valid 200 1h;
        }

        # error pages for a phase 1 denial, sent with a 200

        location /deny/ {
            error_page 403 =200 /errors/page.html;
        }

        location /deny_limit_rate/ {
            error_page 403 =200 /errors_limit_rate/page.html;
        }

        location /deny_gif/ {
            error_page 403 =200 /gif/;
        }

        location /errors/ {
        }

        location /errors_limit_rate/ {
            alias %%TESTDIR%%/errors/;
            limit_rate 100;
        }
    }

    server {
        listen       127.0.0.1:8082;
        server_name  localhost;

        location / {
            default_type text/html;
            return 200 "The page of the application, SECRET";
        }
    }
}
EOF

$t->write_file('report.html', "A static file, SECRET\n");
$t->write_file('harmless.html', "A static file, HARMLESS\n");

mkdir($t->testdir() . '/files');
$t->write_file('files/SECRET.sql', '');

mkdir($t->testdir() . '/errors');
$t->write_file('errors/page.html', "The error page, ERRORPAGE\n");

$t->run()->plan(50);

###############################################################################

my ($status, $data, $frames, $mark);

# with a debug log, see whether the content handler stopped once the page
# had replaced the response, or went on with the body of the response

my $debug = $t->has_module('--with-debug');
my $error_log = $t->testdir() . '/error.log';

# fill the cache, so that the requests for /app/ below are cache hits

http_get('/fill/app/');

for my $path ('/report.html', '/files/', '/app/') {

	# with an open window, the 412 page is written at once

	($status, $data) = h2_get($path, 65535, '"no-such-etag"');
	ok($status == 412 && $data =~ /412 Precondition Failed.*<\/html>/s
		&& $data !~ /SECRET/, "$path: if-match, 412 page only");

	# with window 0, the 412 page waits, and the content handler sends the
	# body of the replaced response behind it

	$mark = log_mark();
	($status, $data, $frames) = h2_get($path, 0, '"no-such-etag"');
	ok($status == 412 && $data !~ /SECRET/,
		"$path: if-match, window 0, replaced body not sent");
	ok($data =~ /412 Precondition Failed.*<\/html>/s
		&& !grep({ $_->{type} eq "RST_STREAM" } @$frames)
		&& grep({ $_->{type} eq "DATA" && $_->{flags} & 1 } @$frames),
		"$path: if-match, window 0, full page, stream ended");

	SKIP: {
	skip 'no --with-debug', 1 unless $debug;

	ok(handler_stopped($mark),
		"$path: if-match, window 0, content handler stopped");
	}
}

# If-Unmodified-Since fails the same way

$mark = log_mark();
($status, $data) = h2_get('/report.html', 0, undef,
	'Thu, 01 Jan 1970 00:00:01 GMT');
ok($status == 412 && $data =~ /412 Precondition Failed.*<\/html>/s
	&& $data !~ /SECRET/,
	'if-unmodified-since, window 0, replaced body not sent');

SKIP: {
skip 'no --with-debug', 1 unless $debug;

ok(handler_stopped($mark),
	'if-unmodified-since, window 0, content handler stopped');
}

# a body no rule denies is not sent behind the page either: it is not the
# response the page announces

$mark = log_mark();
($status, $data, $frames) = h2_get('/harmless.html', 0, '"no-such-etag"');
ok($status == 412 && $data =~ /412 Precondition Failed.*<\/html>/s
	&& $data !~ /HARMLESS/, 'harmless: if-match, window 0, 412 page only');
ok(!grep({ $_->{type} eq "RST_STREAM" } @$frames),
	'harmless: if-match, window 0, stream not reset');

SKIP: {
skip 'no --with-debug', 1 unless $debug;

ok(handler_stopped($mark),
	'harmless: if-match, window 0, content handler stopped');
}

$mark = log_mark();
($status, $data) = h2_get('/harmless.html', 0);
ok($status == 200 && $data =~ /HARMLESS/, 'harmless: sent without if-match');

# a response that was not replaced is left alone

SKIP: {
skip 'no --with-debug', 1 unless $debug;

ok(log_since($mark) !~ /ModSecurity: (replaced response ended|dropping)/,
	'harmless: without if-match, not header only, nothing dropped');
}

# a content handler of a location (r->content_handler): the connector does
# not set r->header_only for it, so it goes on and its body is dropped

$mark = log_mark();
($status, $data, $frames) = h2_get('/gif/', 0, '"no-such-etag"');
ok($status == 412 && $data =~ /412 Precondition Failed.*<\/html>/s
	&& $data !~ /GIF89a/, 'empty_gif: if-match, window 0, 412 page only');

SKIP: {
skip 'no --with-debug', 1 unless $debug;

my $log = log_since($mark);
ok($log =~ /ModSecurity: dropping response body data/
	&& $log !~ /ModSecurity: replaced response ended/,
	'empty_gif: if-match, window 0, not header only, body dropped');
}

# a cache miss of the proxy module: not header only either; the proxy module
# stops by itself after the page, the replaced body is not sent

$mark = log_mark();
($status, $data, $frames) = h2_get('/app/?miss', 0, '"no-such-etag"');
ok($status == 412 && $data !~ /SECRET/,
	'/app/ miss: if-match, window 0, replaced body not sent');

SKIP: {
skip 'no --with-debug', 1 unless $debug;

ok(log_since($mark) !~ /ModSecurity: replaced response ended/,
	'/app/ miss: if-match, window 0, not header only');
}

($status, $data) = h2_get('/gif/', 0);
ok($status == 200 && $data =~ /^GIF89a/, 'empty_gif: sent without if-match');

like($t->read_file('cache.log'), qr!^/app/\?miss MISS$!m, '/app/ miss: miss');

# HTTP/1.1: limit_rate stalls the write of the page; on a keep-alive
# connection, data after the page would be read as the next response

$mark = log_mark();
$data = http(<<EOF);
GET /limit_rate/report.html HTTP/1.1
Host: localhost
If-Match: "no-such-etag"

EOF

like($data, qr/^HTTP\/1.1 412 .*412 Precondition Failed.*<\/html>/s,
	'limit_rate: if-match, 412 page');
unlike($data, qr/SECRET/, 'limit_rate: if-match, replaced body not sent');
ok(framed($data), 'limit_rate: if-match, nothing after the page');

SKIP: {
skip 'no --with-debug', 1 unless $debug;

ok(handler_stopped($mark), 'limit_rate: if-match, content handler stopped');
}

# nginx closes the connection after a page sent through
# ngx_http_filter_finalize_request(): the page is the last thing on it, also
# with a pipelined request behind

$data = http(<<EOF);
GET /limit_rate/report.html HTTP/1.1
Host: localhost
If-Match: "no-such-etag"

GET /harmless.html HTTP/1.1
Host: localhost
Connection: close

EOF

like($data, qr!^HTTP/1.1 412 .*412 Precondition Failed.*</html>\s*\z!s,
	'limit_rate: pipelined, 412 page last');
unlike($data, qr/SECRET|HARMLESS/, 'limit_rate: pipelined, nothing after it');

$data = http_get('/limit_rate/harmless.html');
like($data, qr/HARMLESS/, 'limit_rate: sent without if-match');

# the /app/ requests were cache hits: a cache miss of the proxy module does
# not send the replaced body

is(scalar(() = $t->read_file('cache.log') =~ m!^/app/ HIT$!mg), 2,
	'/app/: cache hits');
unlike($t->read_file('cache.log'), qr{^/app/ (?!HIT|MISS$)}m,
	'/app/: no other cache status');

# a phase 1 denial answered with an error page and a 200 (error_page =200):
# the page is not inspected, and it is replaced with a 412 page in the same
# way; its own body must not follow the 412 page either

# without If-Match, the error page is sent whole, also when it waits

($status, $data, $frames) = h2_get('/deny/', 0);
ok($status == 200 && $data eq "The error page, ERRORPAGE\n"
	&& !grep({ $_->{type} eq "RST_STREAM" } @$frames),
	'error page: window 0, sent whole');

($status, $data) = h2_get('/deny/', 65535, '"no-such-etag"');
ok($status == 412 && $data =~ /412 Precondition Failed.*<\/html>/s
	&& $data !~ /ERRORPAGE/, 'error page: if-match, 412 page only');

$mark = log_mark();
($status, $data, $frames) = h2_get('/deny/', 0, '"no-such-etag"');
ok($status == 412 && $data !~ /ERRORPAGE/,
	'error page: if-match, window 0, error page body not sent');
ok($data =~ /412 Precondition Failed.*<\/html>/s
	&& !grep({ $_->{type} eq "RST_STREAM" } @$frames)
	&& grep({ $_->{type} eq "DATA" && $_->{flags} & 1 } @$frames),
	'error page: if-match, window 0, full page, stream ended');

SKIP: {
skip 'no --with-debug', 1 unless $debug;

ok(handler_stopped($mark),
	'error page: if-match, window 0, content handler stopped');
}

# a location content handler for the error page (empty_gif) goes on, and its
# body is dropped

$mark = log_mark();
($status, $data, $frames) = h2_get('/deny_gif/', 0, '"no-such-etag"');
ok($status == 412 && $data =~ /412 Precondition Failed.*<\/html>/s
	&& $data !~ /GIF89a/
	&& !grep({ $_->{type} eq "RST_STREAM" } @$frames),
	'error page empty_gif: if-match, window 0, 412 page only');

SKIP: {
skip 'no --with-debug', 1 unless $debug;

my $log = log_since($mark);
ok($log =~ /ModSecurity: dropping response body data/
	&& $log !~ /ModSecurity: replaced response ended/,
	'error page empty_gif: if-match, window 0, body dropped');
}

($status, $data) = h2_get('/deny_gif/', 0);
ok($status == 200 && $data =~ /^GIF89a/,
	'error page empty_gif: window 0, sent without if-match');

# HTTP/1.1 with limit_rate, on a keep-alive connection

$data = http(<<EOF);
GET /deny_limit_rate/ HTTP/1.1
Host: localhost
Connection: close

EOF

like($data, qr!^HTTP/1.1 200 .*\r\n\r\nThe error page, ERRORPAGE\n\z!s,
	'error page limit_rate: sent whole');

$mark = log_mark();
$data = http(<<EOF);
GET /deny_limit_rate/ HTTP/1.1
Host: localhost
If-Match: "no-such-etag"

EOF

like($data, qr!^HTTP/1.1 412 .*412 Precondition Failed.*</html>!s,
	'error page limit_rate: if-match, 412 page');
unlike($data, qr/ERRORPAGE/,
	'error page limit_rate: if-match, error page body not sent');
ok(framed($data), 'error page limit_rate: if-match, nothing after the page');

SKIP: {
skip 'no --with-debug', 1 unless $debug;

ok(handler_stopped($mark),
	'error page limit_rate: if-match, content handler stopped');
}

# the error page is not cut short when it waits, and the connection stays
# open for the next request

$data = http(<<EOF);
GET /deny_limit_rate/ HTTP/1.1
Host: localhost

GET /harmless.html HTTP/1.1
Host: localhost
Connection: close

EOF

like($data, qr!^HTTP/1.1 200 .*?\r\n\r\nThe error page, ERRORPAGE\nHTTP/1.1 200 !s,
	'error page limit_rate: pipelined, sent whole');
like($data, qr!HARMLESS\n\z!s,
	'error page limit_rate: pipelined, next response follows');

# the master has logged a crash by the time the next request is served

http_get('/');
unlike($t->read_file('error.log'), qr/exited on signal/, 'no worker crash');

###############################################################################

# these do not use $t: a named sub that did would keep it alive until global
# destruction, past the checks that Test::Nginx runs when it is destroyed

sub log_mark {
	return -s $error_log;
}

sub log_since {
	my ($mark) = @_;

	open my $fh, '<', $error_log or die "Can't open $error_log: $!";
	seek $fh, $mark, 0;
	local $/;
	return <$fh>;
}

# the body of an HTTP/1.x response ends where its Content-Length says

sub framed {
	my ($data) = @_;

	my ($header, $body) = $data =~ /^(.*?\r\n)\r\n(.*)\z/s or return 0;
	my ($length) = $header =~ /^Content-Length: (\d+)\r$/mi or return 0;
	return length($body) == $length;
}

# the content handler stopped on r->header_only after the page, and sent no
# body for the body filter to drop

sub handler_stopped {
	my $log = log_since(@_);
	return $log =~ /ModSecurity: replaced response ended, header only/
		&& $log !~ /ModSecurity: dropping response body data/;
}

# GET over HTTP/2, with $window as SETTINGS_INITIAL_WINDOW_SIZE and the
# optional If-Match and If-Unmodified-Since request headers; the stream
# window is opened once the response header has been read.  Returns the
# status, the body that arrived before END_STREAM or RST_STREAM, and the
# frames.

sub h2_get {
	my ($path, $window, $if_match, $if_unmodified_since) = @_;

	my @headers = (
		{ name => ':method', value => 'GET', mode => 0 },
		{ name => ':scheme', value => 'http', mode => 0 },
		{ name => ':path', value => $path, mode => 1 },
		{ name => ':authority', value => 'localhost', mode => 1 });

	push @headers, { name => 'if-match', value => $if_match, mode => 1 }
		if defined $if_match;
	push @headers, { name => 'if-unmodified-since',
		value => $if_unmodified_since, mode => 1 }
		if defined $if_unmodified_since;

	my $s = Test::Nginx::HTTP2->new(port(8081));
	$s->h2_settings(0, 0x4 => $window);

	my $sid = $s->new_stream({ headers => \@headers });
	my $frames = $s->read(all => [{ sid => $sid, fin => 0x4 }]);

	$s->h2_window(65535, $sid);

	until (grep { $_->{sid} == $sid
		&& ($_->{type} eq 'RST_STREAM'
			|| ($_->{type} eq 'DATA' && $_->{flags} & 0x1)) } @$frames)
	{
		my $got = $s->read(all => [{ sid => $sid, fin => 1 }], wait => 2);
		last unless @$got;
		push @$frames, @$got;
	}

	my ($frame) = grep { $_->{type} eq "HEADERS" } @$frames;
	my $status = $frame ? $frame->{headers}->{':status'} : 0;

	my $data = join '', map { $_->{data} }
		grep { $_->{type} eq "DATA" && $_->{sid} == $sid } @$frames;

	return ($status, $data, $frames);
}

###############################################################################
