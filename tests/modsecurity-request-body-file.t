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


# Tests for ModSecurity module: a request body that nginx saved to a temporary
# file must be inspected, also when the file can no longer be opened by name
# (no free descriptors, or the file was already unlinked).

###############################################################################

use warnings;
use strict;

use Test::More;
use Socket qw/ CRLF /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx qw/ :DEFAULT http_end /;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy upstream_keepalive/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

worker_rlimit_nofile 256;

events {
    worker_connections 256;
}

http {
    %%TEST_GLOBALS_HTTP%%

    upstream backend {
        server 127.0.0.1:8081;
        keepalive 4;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        client_body_buffer_size 8k;

        proxy_http_version 1.1;
        proxy_set_header Connection "";

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecRequestBodyAccess On
            SecRule REQUEST_BODY "@rx BAD BODY" "id:11,phase:request,deny,log,status:403"
        ';

        location / {
            proxy_pass http://backend;
        }

        location /fileonly {
            client_body_in_file_only clean;
            proxy_pass http://backend;
        }

        location /bodylimitreject {
            modsecurity_rules '
                SecRequestBodyLimit 100000
                SecRequestBodyLimitAction Reject
            ';
            proxy_pass http://backend;
        }

        location /bodylimitprocesspartial {
            modsecurity_rules '
                SecRequestBodyLimit 100000
                SecRequestBodyLimitAction ProcessPartial
            ';
            proxy_pass http://backend;
        }

        # a block with a custom error page
        location /limitpage {
            modsecurity_rules '
                SecRequestBodyLimit 16
                SecRequestBodyLimitAction Reject
            ';
            error_page 403 /403.html;
            proxy_pass http://backend;
        }

        location /403.html {
            root %%TESTDIR%%;
            internal;
        }

        location /redirect {
            modsecurity off;
            proxy_pass http://backend;
        }

        # nginx closes the body file once it sends the upstream response,
        # before the post_action request runs
        location /postaction {
            modsecurity off;
            proxy_pass http://backend;
            post_action /after;
        }

        location /after {
            root %%TESTDIR%%;
        }
    }
}
EOF

$t->write_file('403.html', 'CUSTOM 403');
$t->write_file('after', 'AFTER');

$t->run_daemon(\&http_daemon);
$t->run()->waitforsocket('127.0.0.1:' . port(8081));

$t->plan(19);

###############################################################################

like(http_body('/', 'x' x 200000), qr/GOT 200000 bytes/, 'file, pass');
like(http_body('/', 'x' x 200000 . 'BAD BODY'), qr/^HTTP.*403/, 'file, block');
like(http_body('/', 'x' x 65532 . 'BAD BODY'), qr/^HTTP.*403/,
	'file, block, match split between reads');

like(http_body('/fileonly', 'GOOD BODY'), qr/GOT 9 bytes/, 'file only, pass');
like(http_body('/fileonly', 'BAD BODY'), qr/^HTTP.*403/, 'file only, block');
like(http_body('/fileonly', ''), qr/GOT 0 bytes/, 'file only, empty body');

like(http_body('/bodylimitreject', 'x' x 100000), qr/GOT 100000 bytes/,
	'file, limit reject, pass');
like(http_body('/bodylimitreject', 'x' x 100001), qr/^HTTP.*403/,
	'file, limit reject, block');
like(http_body('/bodylimitprocesspartial', 'x' x 100000 . 'BAD BODY'),
	qr/GOT 100008 bytes/, 'file, limit process partial, pass');
like(http_body('/bodylimitprocesspartial', 'x' x 99992 . 'BAD BODY' x 2),
	qr/^HTTP.*403/, 'file, limit process partial, block');

# the body is read in a location without ModSecurity, so the temporary file
# is deleted as soon as it is created; the backend redirects to a location
# with ModSecurity on

like(http_body('/redirect', 'x' x 20000), qr/GOT 20000 bytes/,
	'deleted file, pass');
like(http_body('/redirect', 'x' x 20000 . 'BAD BODY'), qr/^HTTP.*403/,
	'deleted file, block');

# a post_action after a location without ModSecurity: the body file is
# already closed, and is skipped without an error

like(http_body('/postaction', 'x' x 20000), qr/GOT 20000 bytes/,
	'closed file, post_action');

my $closed;

for (1 .. 50) {
	$closed = $t->read_file('error.log') =~ /already closed, not inspected/;
	last if $closed;
	select undef, undef, undef, 0.1;
}

ok($closed && $t->read_file('error.log') !~ /\[crit\].*pread\(\)/,
	'closed file, skipped without an error');

# a block with a custom error page: the request for the error page is not
# inspected again, and the body is not passed to the library a second time

like(http_body_split('/limitpage', 'x' x 32, 'x' x 32),
	qr/^HTTP.*403.*CUSTOM 403/s, 'memory, two buffers, block, error page');
like(http_body('/limitpage', 'x' x 20000), qr/^HTTP.*403.*CUSTOM 403/s,
	'file, block, error page');

# the end of the body is held back until the worker process is out of file
# descriptors; a connection with an unfinished body saved to a file takes two

my $s = http(post('/', 20008) . 'x' x 20000, start => 1);

my @holders;

for (1 .. 100) {
	push @holders, http(post('/', 20008) . 'x' x 20000, start => 1);
}

# makes sure the files above are created, leaves an idle upstream connection

like(http_body('/', 'GOOD BODY'), qr/GOT 9 bytes/, 'memory, pass');

for (1 .. 100) {
	push @holders, http(post('/', 20008), start => 1);
}

SKIP: {
# nginx sets worker_rlimit_nofile with setrlimit() on Unix only, and Winsock
# would report the error as 10024, not 24: on Windows the descriptors are not
# exhausted here
skip 'worker_rlimit_nofile has no effect on Windows', 1 if $^O eq 'MSWin32';

my $exhausted;

for (1 .. 50) {
	$exhausted = $t->read_file('error.log') =~ /accept4?\(\) failed \(24: /;
	last if $exhausted;
	select undef, undef, undef, 0.1;
}

ok($exhausted, 'no free descriptors');

}

# on Windows only the late end of the body is checked

$s->print('BAD BODY');

like(http_end($s), qr/^HTTP.*403/, 'no free descriptors, block');

close $_ for @holders;

# with the descriptors exhausted, nginx disables accepting for a while and
# sets a timer; before 1.30.6 (stable) and 1.31.5 (mainline) the timer was
# left set on worker shutdown and its expiry logged an accept4() "Bad file
# descriptor" alert: let it expire while the worker runs

select undef, undef, undef, 1;

###############################################################################

sub post {
	my ($uri, $length) = @_;

	return "POST $uri HTTP/1.1" . CRLF
		. 'Host: localhost' . CRLF
		. 'Connection: close' . CRLF
		. "Content-Length: $length" . CRLF . CRLF;
}

sub http_body {
	my ($uri, $body) = @_;

	return http(post($uri, length $body) . $body);
}

# the body is sent in two parts, so that nginx reads it into two buffers

sub http_body_split {
	my ($uri, $first, $rest) = @_;

	return http(post($uri, length($first) + length($rest)) . $first,
		sleep => 0.3, body => $rest);
}

###############################################################################

# keepalive backend, answers with the size of the request body it received

sub http_daemon {
	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1:' . port(8081),
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		$client->autoflush(1);

		my $in = '';

		while ($client->sysread($in, 65536, length($in))) {
			next unless $in =~ /^(.*?\x0d\x0a\x0d\x0a)(.*)$/s;
			my ($headers, $body) = ($1, $2);

			my $length = $headers =~ /^Content-Length: (\d+)/mi ? $1 : 0;
			next if length($body) < $length;

			my $out = "GOT $length bytes";
			my $extra = $headers =~ m!^\S+ /redirect!
				? 'X-Accel-Redirect: /target' . CRLF : '';

			print $client 'HTTP/1.1 200 OK' . CRLF . $extra
				. 'Content-Length: ' . length($out) . CRLF . CRLF
				. $out;

			$in = '';
		}

		close $client;
	}
}

###############################################################################
