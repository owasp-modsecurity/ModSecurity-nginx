#!/usr/bin/perl

# Tests for ModSecurity-nginx connector (request body rejected by nginx
# while the access handler is waiting for it).

###############################################################################

use warnings;
use strict;

use Test::More;
use Socket qw/ CRLF /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v2 proxy/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen 127.0.0.1:8081;
        location / {
            return 200 "TEST-OK-IF-YOU-SEE-THIS";
        }
    }

    server {
        listen       127.0.0.1:8080;
        listen       127.0.0.1:8082;
        http2        on;
        server_name  localhost;

        client_max_body_size 16;
        lingering_timeout 1s;

        location / {
            modsecurity on;
            modsecurity_rules '
                SecRuleEngine On
                SecRequestBodyAccess On
            ';
            proxy_pass http://127.0.0.1:8081;
        }
    }
}
EOF

$t->run();

$t->plan(6);

###############################################################################

# The body arrives only after ngx_http_read_client_request_body() has
# returned NGX_AGAIN to the access handler.  nginx then rejects it without
# calling the post handler; the request must still be finalized (the
# connection closed, the request logged) and not left behind.

like(http_chunked('zz' . CRLF), qr/^HTTP.*400/,
	'malformed chunk, connection closed');
like(http_chunked('20' . CRLF . 'x'), qr/^HTTP.*413/,
	'too large chunk, connection closed');

my ($s, $sid, $frames, $frame);

$s = Test::Nginx::HTTP2->new(port(8082));
$sid = $s->new_stream({ body => 'short', headers => [
	{ name => ':method', value => 'POST' },
	{ name => ':scheme', value => 'http' },
	{ name => ':path', value => '/' },
	{ name => ':authority', value => 'localhost' },
	{ name => 'content-length', value => '10' }]});
$frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
($frame) = grep { $_->{type} eq "HEADERS" } @$frames;
is($frame->{headers}->{':status'}, 400, 'short h2 body, stream closed');

$t->stop();

my $log = $t->read_file('access.log');

like($log, qr/"POST \/ HTTP\/1\.1" 400 /, 'malformed chunk, logged');
like($log, qr/"POST \/ HTTP\/1\.1" 413 /, 'too large chunk, logged');
like($log, qr/"POST \/ HTTP\/2\.0" 400 /, 'short h2 body, logged');

###############################################################################

sub http_chunked {
	my ($body) = @_;

	return http(
		'POST / HTTP/1.1' . CRLF
		. 'Host: localhost' . CRLF
		. 'Transfer-Encoding: chunked' . CRLF . CRLF,
		sleep => 0.2,
		body => $body
	);
}

###############################################################################
