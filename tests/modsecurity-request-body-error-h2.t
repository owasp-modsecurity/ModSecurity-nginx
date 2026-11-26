#!/usr/bin/perl

# Tests for ModSecurity-nginx connector (request body rejected by nginx
# while the access handler is waiting for it, HTTP/2).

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

my $t = Test::Nginx->new()->has(qw/http http_v2/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    client_max_body_size 16;
    lingering_timeout 1s;

    modsecurity on;
    modsecurity_rules '
        SecRuleEngine On
        SecRequestBodyAccess On
    ';

    server {
        listen       127.0.0.1:8080 http2;
        server_name  localhost;

        location / {
        }
    }
}
EOF

$t->run();

$t->plan(6);

###############################################################################

# The request runs when HEADERS is parsed, before DATA is read.  nginx then
# rejects the body without calling the post handler; the request must still
# be finalized and logged, not left behind.  The status is sent whether or
# not the request leaks; a leaked stream is caught by the access.log checks
# below.

is(h2_status('/short', 'short', '10'), 400, 'short h2 body');
is(h2_status('/long', 'too long', '2'), 400, 'long h2 body');
is(h2_status('/large', 'x' x 32), 413, 'too large h2 body');

$t->stop();

my $log = $t->read_file('access.log');

like($log, qr!"POST /short HTTP/2\.0" 400 !, 'short h2 body, logged');
like($log, qr!"POST /long HTTP/2\.0" 400 !, 'long h2 body, logged');
like($log, qr!"POST /large HTTP/2\.0" 413 !, 'too large h2 body, logged');

###############################################################################

sub h2_status {
	my ($uri, $body, $length) = @_;

	my $s = Test::Nginx::HTTP2->new();
	my $sid = $s->new_stream({ body => $body, headers => [
		{ name => ':method', value => 'POST' },
		{ name => ':scheme', value => 'http' },
		{ name => ':path', value => $uri },
		{ name => ':authority', value => 'localhost' },
		defined $length
			? { name => 'content-length', value => $length } : ()]});
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);

	my ($frame) = grep { $_->{type} eq "HEADERS" } @$frames;
	return $frame->{headers}->{':status'};
}

###############################################################################
