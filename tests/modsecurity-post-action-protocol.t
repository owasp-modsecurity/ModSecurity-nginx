#!/usr/bin/perl

# Tests for ModSecurity module, the protocol of a post_action request.
# ngx_http_post_action() sets r->http_version to HTTP/0.9: REQUEST_PROTOCOL
# must still be the one the client used, or a rule on it (CRS 920430) denies
# every post_action request.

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

    server {
        listen       127.0.0.1:8080;
        http2 on;
        server_name  localhost;

        location / {
            post_action /pa;
            return 200 "main";
        }

        # the transaction starts here, in the post_action request
        location /pa {
            modsecurity on;
            modsecurity_rules '
                SecRuleEngine On
                SecAction "id:1,phase:1,pass,log,msg:\'post_action %{REQUEST_URI} %{REQUEST_PROTOCOL}\'"
                SecRule REQUEST_PROTOCOL "!@within HTTP/1.0 HTTP/1.1 HTTP/2.0" "id:2,phase:1,deny,status:403,log"
            ';
            proxy_pass http://127.0.0.1:8081$request_uri;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        access_log %%TESTDIR%%/backend.log;

        return 200;
    }
}
EOF

$t->run()->plan(13);

###############################################################################

# the backend log shows the upstream request, HTTP/1.0 or, since nginx 1.29,
# HTTP/1.1 (proxy_http_version): its presence is what the test checks

like(http("GET /h11 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
	qr/^HTTP\/1\.1 200 .*main$/s, 'HTTP/1.1');
like(wait_log($t, 'error.log', qr/post_action \/h11 /), qr/"post_action \/h11 HTTP\/1\.1"/,
	'HTTP/1.1, post_action sees HTTP/1.1');
like(wait_log($t, 'backend.log', qr/\/h11 /), qr/"GET \/h11 HTTP\/1\.[01]"/,
	'HTTP/1.1, post_action not denied');

like(http("GET /h10 HTTP/1.0\r\nHost: localhost\r\n\r\n"),
	qr/^HTTP\/1\.1 200 .*main$/s, 'HTTP/1.0');
like(wait_log($t, 'error.log', qr/post_action \/h10 /), qr/"post_action \/h10 HTTP\/1\.0"/,
	'HTTP/1.0, post_action sees HTTP/1.0');

my $s = Test::Nginx::HTTP2->new();
my $sid = $s->new_stream({ path => '/h2' });
my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
my ($frame) = grep { $_->{type} eq 'HEADERS' } @$frames;
is($frame->{headers}->{':status'}, 200, 'HTTP/2');
like(wait_log($t, 'error.log', qr/post_action \/h2 /), qr/"post_action \/h2 HTTP\/2\.0"/,
	'HTTP/2, post_action sees HTTP/2.0');
like(wait_log($t, 'backend.log', qr/\/h2 /), qr/"GET \/h2 HTTP\/1\.[01]"/,
	'HTTP/2, post_action not denied');

# nginx allows spaces after the version, and keeps them in r->http_protocol

like(http("GET /sp HTTP/1.1  \r\nHost: localhost\r\nConnection: close\r\n\r\n"),
	qr/^HTTP\/1\.1 200 .*main$/s, 'spaces after the version');
like(wait_log($t, 'error.log', qr/post_action \/sp /), qr/"post_action \/sp HTTP\/1\.1"/,
	'spaces after the version, post_action sees HTTP/1.1');
like(wait_log($t, 'backend.log', qr/\/sp /), qr/"GET \/sp HTTP\/1\.[01]"/,
	'spaces after the version, post_action not denied');

# an HTTP/0.9 request has no protocol in its request line: it stays HTTP/0.9

like(http("GET /h09\r\n"), qr/^main$/, 'HTTP/0.9');
like(wait_log($t, 'error.log', qr/post_action \/h09 /), qr/"post_action \/h09 HTTP\/0\.9"/,
	'HTTP/0.9, post_action sees HTTP/0.9');

###############################################################################

# post_action runs after the response has been sent: wait for its log line

sub wait_log {
	my ($t, $file, $re) = @_;

	for (1 .. 50) {
		select(undef, undef, undef, 0.1), next
			unless -e $t->testdir() . '/' . $file;
		my $log = $t->read_file($file);
		return $log if $log =~ $re;
		select undef, undef, undef, 0.1;
	}

	return -e $t->testdir() . '/' . $file ? $t->read_file($file) : '';
}

###############################################################################
