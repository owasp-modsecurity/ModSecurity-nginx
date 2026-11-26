#!/usr/bin/perl

# Tests for ModSecurity-nginx connector (phase 3 intervention while the error
# page cannot be flushed at once: the denied response body must not follow it).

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

my $t = Test::Nginx->new()->has(qw/http http_v2 proxy fastcgi/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        listen       127.0.0.1:8081 http2;
        server_name  localhost;

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecRule ARGS "@streq block403" "id:1,phase:3,deny,log,status:403"
        ';

        location / {
        }

        location /limit_rate/ {
            alias %%TESTDIR%%/;
            limit_rate 100;
        }

        # the denied body comes from an upstream; with limit_rate, nginx
        # itself closes the connection when the upstream part ends, before
        # the pending error page is sent (filter_finalize), as on master
        location /proxy/ {
            proxy_pass http://127.0.0.1:8082/;
        }

        location /fastcgi/ {
            fastcgi_pass 127.0.0.1:8083;
        }
    }

    server {
        listen       127.0.0.1:8082;
        server_name  localhost;

        location / {
        }
    }
}
EOF

$t->write_file("phase3", "should be blocked before this.");
$t->run_daemon(\&fastcgi_daemon, port(8083));
$t->run()->waitforsocket('127.0.0.1:' . port(8083));
$t->plan(20);

###############################################################################

my ($uri, $window, $s, $sid, $frames, $frame, $data);

for $uri ('/phase3', '/limit_rate/phase3', '/proxy/phase3') {
	$data = http_get("$uri?what=block403");
	like($data, qr/^HTTP.*403/, "block 403 - $uri");
	like($data, qr/403 Forbidden.*<\/html>/s, "full error page - $uri");
	unlike($data, qr/should be blocked/, "no body - $uri");
}

for $window (65535, 0) {
	$s = Test::Nginx::HTTP2->new(port(8081));
	$s->h2_settings(0, 0x4 => $window);
	$sid = $s->new_stream({ path => '/phase3?what=block403' });
	$frames = $s->read(all => [{ sid => $sid, fin => 0x4 }]);
	($frame) = grep { $_->{type} eq "HEADERS" } @$frames;
	is($frame->{headers}->{':status'}, 403, "block 403 - window $window");

	$s->h2_window(65535, $sid);
	push @$frames, @{$s->read(all => [{ sid => $sid, fin => 1 }], wait => 1)};
	$data = join '', map { $_->{data} } grep { $_->{type} eq "DATA" } @$frames;
	like($data, qr/403 Forbidden.*<\/html>/s, "full error page - window $window");
	unlike($data, qr/should be blocked/, "no body - window $window");
	ok(!grep({ $_->{type} eq "RST_STREAM" } @$frames)
		&& grep({ $_->{type} eq "DATA" && $_->{flags} & 1 } @$frames),
		"stream ended, not reset - window $window");
}

# fastcgi, window 0: the upstream handler must not go on with its context,
# which filter_finalize has cleared

$s = Test::Nginx::HTTP2->new(port(8081));
$s->h2_settings(0, 0x4 => 0);
$sid = $s->new_stream({ path => '/fastcgi/x?what=block403' });
$frames = $s->read(all => [{ sid => $sid, fin => 0x4 }]);
($frame) = grep { $_->{type} eq "HEADERS" } @$frames;
is($frame->{headers}->{':status'}, 403, "block 403 - fastcgi, window 0");

$s->h2_window(65535, $sid);
push @$frames, @{$s->read(all => [{ sid => $sid, fin => 1 }], wait => 1)};
$data = join '', map { $_->{data} } grep { $_->{type} eq "DATA" } @$frames;
unlike($data, qr/should be blocked/, "no body - fastcgi, window 0");

# the master has logged a crash by the time the next request is served

http_get('/');
unlike($t->read_file('error.log'), qr/exited on signal/,
	'no worker crash - fastcgi, window 0');

###############################################################################

# answers every request with a 200 and a body that must not be sent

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
		$client->sysread(my $request, 65536);

		print $client fastcgi_record(6, "Content-Type: text/plain\r\n\r\n"
			. "should be blocked before this.")
			. fastcgi_record(6, '')
			. fastcgi_record(3, "\0" x 8);
		close $client;
	}
}

# version 1, request id 1, no padding; type 6 is FCGI_STDOUT (an empty one
# ends it), type 3 is FCGI_END_REQUEST

sub fastcgi_record {
	my ($type, $data) = @_;
	return pack("CCnnCx", 1, $type, 1, length($data), 0) . $data;
}

###############################################################################
