#!/usr/bin/perl

# Tests for ModSecurity module (HTTP/2 request without :method, answered
# by an error_page that points to a named location).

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

my $t = Test::Nginx->new()->has(qw/http http_v2 proxy/)->plan(3);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080 http2;
        server_name  localhost;

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
        ';

        error_page 400 404 @error;

        location / {
        }

        location @error {
            proxy_pass http://127.0.0.1:8081;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        return 200 "error page";
    }
}
EOF

$t->run();

###############################################################################

# /missing is a 404; a duplicate or missing :method is a 400 from nginx's
# HTTP/2 code: all three go to @error, the last one with r->method_name empty

my $method = { name => ':method', value => 'GET' };
my @request = (
	{ name => ':scheme', value => 'http' },
	{ name => ':path', value => '/missing' },
	{ name => ':authority', value => 'localhost' });

is(h2_response($method, @request), '404 error page', 'not found');
is(h2_response($method, @request, $method), '400 error page',
	'duplicate :method');
like(h2_response(@request), qr/^400 /, 'no :method');

###############################################################################

sub h2_response {
	my (@headers) = @_;

	my $s = Test::Nginx::HTTP2->new();
	my $sid = $s->new_stream({ headers => \@headers });
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);

	my ($head) = grep { $_->{type} eq "HEADERS" } @$frames;
	my ($data) = grep { $_->{type} eq "DATA" } @$frames;

	return 'no response' unless $head;
	return $head->{headers}->{':status'} . ' ' . ($data ? $data->{data} : '');
}

###############################################################################
