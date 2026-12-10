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


# Tests for ModSecurity-nginx connector (phase 3 intervention while the error
# or redirect page cannot be flushed at once: the denied response body must
# not follow it).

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

my $t = Test::Nginx->new()->has(qw/http http_v2 proxy cache fastcgi empty_gif rewrite/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path %%TESTDIR%%/cache keys_zone=one:1m;

    log_format cache '$request_uri $upstream_cache_status';

    server {
        listen       127.0.0.1:8080;
        listen       127.0.0.1:8081 http2;
        server_name  localhost;

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecRule ARGS "@streq block403" "id:1,phase:3,deny,log,status:403"
            SecRule ARGS "@streq redirect302" "id:2,phase:3,log,status:302,redirect:http://www.example.com/blocked"
        ';

        location / {
        }

        # phase 4 sees the original response, never the page that
        # replaces it
        location /inspect/ {
            alias %%TESTDIR%%/;
            modsecurity_rules '
                SecResponseBodyAccess On
                SecRule RESPONSE_BODY "@rx 403 Forbidden|302 Found" "id:3,phase:4,log,pass"
                SecRule RESPONSE_BODY "@contains should be blocked" "id:4,phase:4,log,pass"
            ';
        }

        location /limit_rate/ {
            alias %%TESTDIR%%/;
            limit_rate 100;
        }

        # an upstream response: the upstream handler is stopped, and a slow
        # client may get the page cut short
        location /proxy/ {
            proxy_pass http://127.0.0.1:8082/;
        }

        # a cache hit: ngx_http_upstream_cache_send() stops on r->header_only
        location /cache/ {
            proxy_pass http://127.0.0.1:8082/;
            proxy_cache one;
            proxy_cache_key $uri;
            proxy_cache_valid 200 1m;
            access_log %%TESTDIR%%/cache.log cache;
        }

        # the upstream redirects to a static location
        location /xaccel/ {
            proxy_pass http://127.0.0.1:8082/xaccel/;
        }

        location /protected/ {
            internal;
            alias %%TESTDIR%%/;
        }

        location /fastcgi/ {
            fastcgi_pass 127.0.0.1:8083;
        }

        # the custom error page is itself an upstream response: it arrives
        # after the header filter has returned, and must be sent whole
        location /errproxy/ {
            proxy_pass http://127.0.0.1:8082/;
            error_page 403 /err403;
        }

        location = /err403 {
            internal;
            proxy_pass http://127.0.0.1:8082/errpage;
        }

        # a content handler of its own, not an upstream
        location /gif {
            empty_gif;
        }
    }

    server {
        listen       127.0.0.1:8082;
        server_name  localhost;

        location / {
        }

        location /xaccel/ {
            add_header X-Accel-Redirect /protected/phase3?what=block403;
            return 200;
        }
    }
}
EOF

$t->write_file("phase3", "should be blocked before this.");
$t->write_file("errpage", "CUSTOM-ERROR-PAGE");

# a large file: denied, it must not be read from disk while the error page
# waits for the client's flow control window.  A sparse file, so it takes no
# disk space.  Not on Windows, where it may not be sparse; skipped where the
# file cannot be made or is not sparse.

my $big_size = 64 * 1024 ** 3;
my $big = $t->testdir() . '/big';

if ($^O ne 'MSWin32' && open(my $fh, '>', $big)) {
	# a file size limit would deliver SIGXFSZ: let truncate() fail instead
	local $SIG{XFSZ} = 'IGNORE';

	# probe with 64 MiB first: without sparse files, all of it is written
	if (truncate($fh, 64 * 1024 ** 2)
		&& ((stat $fh)[12] // 0) * 512 <= 1024 * 1024)
	{
		truncate($fh, $big_size);
	}

	close $fh;

	# not sparse, or not extended: do not keep the disk space
	unlink $big if ((stat $big)[12] // 0) * 512 > 1024 * 1024
		|| (-s $big // 0) != $big_size;
}

$t->run_daemon(\&fastcgi_daemon, port(8083));
$t->run()->waitforsocket('127.0.0.1:' . port(8083));
$t->plan(94);

###############################################################################

my ($uri, $window, $status, $data, $frames, $headers);

for $uri ('/phase3', '/limit_rate/phase3', '/proxy/phase3') {
	$data = http_get("$uri?what=block403");
	like($data, qr/^HTTP.*403/, "block 403 - $uri");
	like($data, qr/403 Forbidden.*<\/html>/s, "full error page - $uri");
	unlike($data, qr/should be blocked/, "no body - $uri");
}

# a custom error page from an upstream is not taken for the denied response

$data = http_get('/errproxy/phase3?what=block403');
like($data, qr/^HTTP.*403/, 'block 403 - proxied error page');
like($data, qr/CUSTOM-ERROR-PAGE/, 'proxied error page body');
unlike($data, qr/should be blocked/, 'no body - proxied error page');

# the whole page arrives once the client opens its window, the stream ends

http_get('/cache/phase3');

for $uri ('/phase3', '/xaccel/x', '/cache/phase3') {
	for $window (65535, 0) {
		($status, $data, $frames) = h2_block("$uri?what=block403", $window);
		is($status, 403, "block 403 - $uri, window $window");
		like($data, qr/403 Forbidden.*<\/html>/s,
			"full error page - $uri, window $window");
		unlike($data, qr/should be blocked/, "no body - $uri, window $window");
		ok(!grep({ $_->{type} eq "RST_STREAM" } @$frames)
			&& grep({ $_->{type} eq "DATA" && $_->{flags} & 1 } @$frames),
			"stream ended, not reset - $uri, window $window");
	}
}

# other content handlers are stopped: no denied body, no crash; the page
# may be cut short

for $uri ('/proxy/phase3', '/fastcgi/x', '/gif') {
	($status, $data) = h2_block("$uri?what=block403", 0);
	is($status, 403, "block 403 - $uri, window 0");
	unlike($data, qr/should be blocked|GIF89a/, "no body - $uri, window 0");
}

# a redirect in phase 3 replaces the response the same way

for $uri ('/phase3', '/limit_rate/phase3', '/proxy/phase3') {
	$data = http_get("$uri?what=redirect302");
	like($data, qr/^HTTP.*302/, "redirect 302 - $uri");
	like($data, qr!^Location: http://www\.example\.com/blocked\x0d?$!mi,
		"redirect location - $uri");
	like($data, qr/302 Found.*<\/html>/s, "full redirect page - $uri");
	unlike($data, qr/should be blocked/, "no body, redirect - $uri");
}

for $uri ('/phase3', '/cache/phase3') {
	for $window (65535, 0) {
		($status, $data, $frames, $headers) =
			h2_block("$uri?what=redirect302", $window);
		is($status, 302, "redirect 302 - $uri, window $window");
		is($headers->{location}, 'http://www.example.com/blocked',
			"redirect location - $uri, window $window");
		like($data, qr/302 Found.*<\/html>/s,
			"full redirect page - $uri, window $window");
		unlike($data, qr/should be blocked/,
			"no body, redirect - $uri, window $window");
		ok(!grep({ $_->{type} eq "RST_STREAM" } @$frames)
			&& grep({ $_->{type} eq "DATA" && $_->{flags} & 1 } @$frames),
			"stream ended, not reset, redirect - $uri, window $window");
	}
}

for $uri ('/proxy/phase3', '/fastcgi/x', '/gif') {
	($status, $data) = h2_block("$uri?what=redirect302", 0);
	is($status, 302, "redirect 302 - $uri, window 0");
	unlike($data, qr/should be blocked|GIF89a/,
		"no body, redirect - $uri, window 0");
}

# the replacing page is not inspected in phase 4

for $uri ('/inspect/phase3?what=block403', '/inspect/phase3?what=redirect302') {
	like(http_get($uri), qr/^HTTP.*(403|302)/, "replaced - $uri");
	($status) = h2_block($uri, 0);
	like($status, qr/^(403|302)$/, "replaced - $uri, window 0");
}

like(http_get('/inspect/phase3'), qr/should be blocked/, 'not replaced');

# the master has logged a crash by the time the next request is served

http_get('/');
unlike($t->read_file('error.log'), qr/exited on signal/, 'no worker crash');
unlike($t->read_file('error.log'), qr/output chain is empty/,
	'no empty output chain');
like($t->read_file('error.log'), qr/\[id "4"\]/, 'phase 4 inspects');
unlike($t->read_file('error.log'), qr/\[id "3"\]/, 'page not inspected');

# by now, the denied cache requests are logged as well

like($t->read_file('cache.log'),
	qr!^/cache/phase3\?what=block403 HIT\n.*^/cache/phase3\?what=block403 HIT$!ms,
	'denied responses were cache hits');
like($t->read_file('cache.log'),
	qr!^/cache/phase3\?what=redirect302 HIT\n.*^/cache/phase3\?what=redirect302 HIT$!ms,
	'redirected responses were cache hits');

# the worker is free while a large denied file waits for the window

SKIP: {
skip 'no large file', 3 if $^O eq 'MSWin32' || (-s $big // 0) != $big_size;

my $read_before = read_bytes($t);

my $s = Test::Nginx::HTTP2->new(port(8081));
$s->h2_settings(0, 0x4 => 0);
my $sid = $s->new_stream({ path => '/big?what=block403' });
$frames = $s->read(all => [{ sid => $sid, fin => 0x4 }]);
my ($frame) = grep { $_->{type} eq "HEADERS" } @$frames;
is($frame->{headers}->{':status'}, 403, 'block 403 - large file, window 0');

like(http_get('/phase3'), qr/should be blocked/, 'other request served');

# the bytes nginx read, as Linux counts them: the file is not read

SKIP: {
my $read = read_bytes($t);
skip 'no /proc/<pid>/io', 1 unless defined $read && defined $read_before;

cmp_ok($read - $read_before, '<', 16 * 1024 ** 2, 'large file not read');

}

}

###############################################################################

# bytes read through read() and pread() by nginx: the master and its workers,
# from /proc/<pid>/io; undef where it cannot be read

sub read_bytes {
	my ($t) = @_;
	my $pid = $t->read_file('nginx.pid');
	return undef unless defined $pid && $pid =~ /^(\d+)/;
	$pid = $1;

	# the workers: without this file, the master alone would be measured
	open(my $ch, '<', "/proc/$pid/task/$pid/children") or return undef;
	my @pids = ($pid, split ' ', (<$ch> // ''));
	close $ch;

	my $total = 0;

	for my $p (@pids) {
		open(my $fh, '<', "/proc/$p/io") or return undef;
		my ($rchar) = map { /^rchar:\s*(\d+)/ ? $1 : () } <$fh>;
		close $fh;
		return undef unless defined $rchar;
		$total += $rchar;
	}

	return $total;
}

sub h2_block {
	my ($path, $window) = @_;

	my $s = Test::Nginx::HTTP2->new(port(8081));
	$s->h2_settings(0, 0x4 => $window);
	my $sid = $s->new_stream({ path => $path });
	my $frames = $s->read(all => [{ sid => $sid, fin => 0x4 }]);
	my ($frame) = grep { $_->{type} eq "HEADERS" } @$frames;

	$s->h2_window(65535, $sid);
	push @$frames, @{$s->read(all => [{ sid => $sid, fin => 1 }], wait => 1)};
	my $data = join '', map { $_->{data} } grep { $_->{type} eq "DATA" }
		@$frames;

	return ($frame->{headers}->{':status'}, $data, $frames, $frame->{headers});
}

# answers every request with a 200 and a body that must not be sent, once
# it has read the request up to the empty FCGI_STDIN record

sub fastcgi_daemon {
	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => '127.0.0.1:' . port(8083),
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		$client->autoflush(1);

		my $in = '';

		while ($client->sysread($in, 65536, length($in))) {
			last if fastcgi_stdin_ended($in);
		}

		print $client fastcgi_record(6, "Content-Type: text/plain\r\n\r\n"
			. "should be blocked before this.")
			. fastcgi_record(6, '')
			. fastcgi_record(3, "\0" x 8);
		close $client;
	}
}

# type 5 is FCGI_STDIN; an empty one ends the request

sub fastcgi_stdin_ended {
	my ($in) = @_;

	while (length($in) >= 8) {
		my ($type, $len, $pad) = (unpack("CCnnCx", $in))[1, 3, 4];
		return 1 if $type == 5 && $len == 0;
		return 0 if length($in) < 8 + $len + $pad;
		substr($in, 0, 8 + $len + $pad, '');
	}

	return 0;
}

# version 1, request id 1, no padding; type 6 is FCGI_STDOUT (an empty one
# ends it), type 3 is FCGI_END_REQUEST

sub fastcgi_record {
	my ($type, $data) = @_;
	return pack("CCnnCx", 1, $type, 1, length($data), 0) . $data;
}

###############################################################################
