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

# Tests for ModSecurity module over HTTP/2: a denied request, with its body
# read or not, does not reach a backend through an error_page to a named
# location, and an error_page to a URI gets no body (see
# modsecurity-denied-request-served-again.t).

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;

use IO::Select;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v2 proxy/);

plan(skip_all => 'no "http2" directive before nginx 1.25.1')
	unless $t->has_version('1.25.1');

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
        SecRule REQUEST_HEADERS:User-Agent "@streq badbot" "id:2,phase:1,deny,status:403,log"
        SecRule REQUEST_BODY "@contains attack" "id:4,phase:2,deny,status:403,log"
    ';

    server {
        listen       127.0.0.1:8080;
        http2 on;
        server_name  localhost;

        root %%TESTDIR%%/html;

        location /named/ {
            error_page 403 = @app;
        }

        location @app {
            proxy_pass http://127.0.0.1:8081;
        }

        location /uri/ {
            error_page 403 /error;
        }

        location = /error {
            proxy_pass http://127.0.0.1:8081;
        }
    }
}

EOF

mkdir($t->testdir() . '/html');
for my $dir (qw/named uri/) {
	mkdir($t->testdir() . "/html/$dir");
	$t->write_file("html/$dir/page", "static page\n");
}

$t->run_daemon(\&backend);
$t->run()->waitforsocket('127.0.0.1:' . port(8081))
	or die "backend did not start";

$t->plan(11);

###############################################################################

my ($status, $body) = post('/named/page', 'p=named-cl', 'badbot', 1);
ok($status == 403 && $body !~ /GOT:/, 'named, phase 1, length: not proxied');

($status, $body) = post('/named/page', 'p=named-nocl', 'badbot', 0);
ok($status == 403 && $body !~ /GOT:/, 'named, phase 1, no length: not proxied');

($status, $body) = post('/named/page', 'p=named-late', 'badbot', 0, 1);
ok($status == 403 && $body !~ /GOT:/,
	'named, phase 1, body sent later: not proxied');

($status, $body) = post('/named/page', 'p=attack-named', 'curl', 1);
ok($status == 403 && $body !~ /GOT:/, 'named, phase 2: not proxied');

($status, $body) = post('/uri/page', 'p=uri-cl', 'badbot', 1);
like($body, qr/GOT:\nGET \/error /, 'uri, phase 1: error page served');
unlike($body, qr/uri-cl|Content-Length: [1-9]/i, 'uri, phase 1, length: no body');

($status, $body) = post('/uri/page', 'p=uri-nocl', 'badbot', 0);
ok($body =~ /GOT:\nGET \/error / && $body !~ /uri-nocl|Content-Length: [1-9]/i,
	'uri, phase 1, no length: no body');

($status, $body) = post('/uri/page', 'p=uri-late', 'badbot', 0, 1);
ok($body =~ /GOT:\nGET \/error / && $body !~ /uri-late|Content-Length: [1-9]/i,
	'uri, phase 1, body sent later: no body');

($status, $body) = post('/uri/page', 'p=attack-uri', 'curl', 1);
like($body, qr/GOT:\nGET \/error /, 'uri, phase 2: error page served');
unlike($body, qr/attack-uri|Content-Length: [1-9]/i, 'uri, phase 2: no body');

($status, $body) = post('/uri/page', 'p=attack-uri-nocl', 'curl', 0);
ok($body =~ /GOT:\nGET \/error / && $body !~ /attack-uri-nocl|Content-Length: [1-9]/i,
	'uri, phase 2, no length: no body');

###############################################################################

# sends a POST, returns the status and the response body

sub post {
	my ($uri, $data, $ua, $length, $late) = @_;

	my $s = Test::Nginx::HTTP2->new();
	my @headers = (
		{ name => ':method', value => 'POST' },
		{ name => ':scheme', value => 'http' },
		{ name => ':path', value => $uri },
		{ name => ':authority', value => 'localhost' },
		{ name => 'user-agent', value => $ua },
		{ name => 'content-type',
			value => 'application/x-www-form-urlencoded' },
	);
	push @headers, { name => 'content-length', value => length $data }
		if $length;

	my $sid = $s->new_stream({ headers => \@headers, body_more => 1 });

	select undef, undef, undef, 0.3 if $late;

	$s->h2_body($data);

	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	my ($frame) = grep { $_->{type} eq "HEADERS" } @$frames;
	my $body = join '', map { $_->{data} }
		grep { $_->{type} eq "DATA" } @$frames;

	return ($frame ? $frame->{headers}->{':status'} : 0, $body);
}

# echoes the request it gets

sub backend {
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

		my $req = '';
		my $sel = IO::Select->new($client);

		while ($req !~ /\x0d\x0a\x0d\x0a/ && $sel->can_read(1)) {
			last unless sysread($client, my $buf, 65536);
			$req .= $buf;
		}

		my ($len) = $req =~ /^Content-Length: (\d+)/mi;
		my ($head) = $req =~ /^(.*?\x0d\x0a\x0d\x0a)/s;

		while (defined $len && defined $head
			&& length($req) < length($head) + $len
			&& $sel->can_read(1))
		{
			last unless sysread($client, my $buf, 65536);
			$req .= $buf;
		}

		$req =~ s/\r//g;

		print $client "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"
			. "GOT:\n$req";
		close $client;
	}
}

###############################################################################
