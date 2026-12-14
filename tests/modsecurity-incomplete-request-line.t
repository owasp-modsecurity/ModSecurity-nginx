#!/usr/bin/perl

# Tests for ModSecurity module with an incomplete request line (request
# rejected with 400 before nginx stored its method name or its URI, sent on
# by an error_page: an HTTP/2 request without :method through one to a
# named location, a request without a URI, HTTP/2 or HTTP/1.x, through one
# to a URI, and an HTTP/1.x HEAD request with neither, whose method nginx
# has parsed; and, sent on by a post_action, an HTTP/2 request without
# :method and an HTTP/1.x GET request with neither).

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

$t->plan(20);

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

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecRule REQUEST_URI "@streq /seen" "id:1,phase:1,pass,log,msg:\'method [%{REQUEST_METHOD}]\'"
        ';

        error_page 400 404 @error;

        location / {
        }

        location @error {
            proxy_pass http://127.0.0.1:8081;
        }
    }

    # an error_page to a URI: without a URI, nginx refuses a redirect to a
    # named location (500), but redirects to a URI, with r->unparsed_uri
    # empty

    server {
        listen       127.0.0.1:8082;
        listen       127.0.0.1:8083;
        http2 on;
        server_name  localhost;

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecAction "id:2,phase:1,pass,log,msg:\'uri [%{REQUEST_URI}] method [%{REQUEST_METHOD}] %{REQUEST_PROTOCOL}\'"
        ';

        error_page 400 /error;

        location /error {
            proxy_pass http://127.0.0.1:8081;
        }
    }

    # the same for an HTTP/2 :path that does not parse, with its own rule,
    # so that its log line cannot be taken for another case's

    server {
        listen       127.0.0.1:8085;
        http2 on;
        server_name  localhost;

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecAction "id:4,phase:1,pass,log,msg:\'bad path uri [%{REQUEST_URI}] method [%{REQUEST_METHOD}] %{REQUEST_PROTOCOL}\'"
        ';

        error_page 400 /error;

        location /error {
            proxy_pass http://127.0.0.1:8081;
        }
    }

    # post_action runs after the 400 even without an error_page, and a
    # post_action to a URI does not set the method to GET

    server {
        listen       127.0.0.1:8084;
        listen       127.0.0.1:8086;
        http2 on;
        server_name  localhost;

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecAction "id:3,phase:1,pass,log,msg:\'post_action method [%{REQUEST_METHOD}]\'"
        ';

        post_action /pa;

        location /pa {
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

# /missing is a 404; a duplicate, missing or empty :method is a 400 from
# nginx's HTTP/2 code: all of them go to @error, with r->method_name empty
# for the last ones.  The proxied request line is then incomplete, and the
# backend answers its own 400.

my $method = { name => ':method', value => 'GET' };
my @request = (
	{ name => ':scheme', value => 'http' },
	{ name => ':path', value => '/missing' },
	{ name => ':authority', value => 'localhost' });

is(h2_response($method, @request), '404 error page', 'not found');
is(h2_response($method, @request, $method), '400 error page',
	'duplicate :method');
like(h2_response(@request), qr/^400 /, 'no :method');
like(h2_response(@request, { name => ':method', value => '' }), qr/^400 /,
	'empty :method');
is(h2_response_port(8082, $method, grep { $_->{name} ne ':path' } @request),
	'400 error page', 'no :path, error_page to a URI');
like($t->read_file('error.log'),
	qr/\[id "2"\] \[rev "[^"]*"\] \[msg "uri \[\] method \[GET\] HTTP\/2\.0"\]/,
	'no :path, REQUEST_URI is empty, not the error_page target');
is(h2_response_port(8085, $method,
	(map { $_->{name} eq ':path' ? { %$_, value => '/../x' } : $_ } @request)),
	'400 error page', ':path that does not parse, error_page to a URI');
like($t->read_file('error.log'),
	qr/\[id "4"\] \[rev "[^"]*"\] \[msg "bad path uri \[\] method \[GET\] HTTP\/2\.0"\]/,
	':path that does not parse, REQUEST_URI is empty');

# the same over HTTP/1.x: a URI that does not parse

like(http("GET /../x HTTP/1.0\r\nHost: localhost\r\n\r\n",
	PeerAddr => '127.0.0.1:' . port(8083)),
	qr/^HTTP\/1\.1 400 .*\x0d\x0a\x0d\x0aerror page$/s,
	'HTTP/1.0, URI that does not parse, error_page to a URI');
like($t->read_file('error.log'),
	qr/\[id "2"\] \[rev "[^"]*"\] \[msg "uri \[\] method \[GET\] HTTP\/1\.0"\]/,
	'HTTP/1.0, REQUEST_URI is empty');

# a request line that does not parse: nginx has stored neither the method
# name nor the URI, but has parsed the method, and a HEAD keeps it through
# an error_page to a URI

like(http("HEAD /x Y\r\n\r\n", PeerAddr => '127.0.0.1:' . port(8083)),
	qr/^HTTP\/1\.1 400 /, 'HEAD, request line that does not parse');
like($t->read_file('error.log'),
	qr/\[id "2"\] \[rev "[^"]*"\] \[msg "uri \[\] method \[HEAD\] HTTP\/1\.0"\]/,
	'HEAD, request line that does not parse, method parsed, URI empty');

# the same with a post_action, which keeps the method

like(http("GET /x Y\r\n\r\n", PeerAddr => '127.0.0.1:' . port(8086)),
	qr/^HTTP\/1\.1 400 /, 'request line that does not parse, post_action');

my $re = qr/\[id "3"\] \[rev "[^"]*"\] \[msg "post_action method \[GET\]"\]/;
like(wait_log($t, $re), $re, 'post_action, method parsed');

# no :method, then post_action to a URI: the method is still empty

like(h2_response_port(8084, @request), qr/^400 /, 'no :method, post_action');

# post_action runs after the response has been sent: wait for its log line

$re = qr/\[id "3"\] \[rev "[^"]*"\] \[msg "post_action method \[\]"\]/;
like(wait_log($t, $re), $re,
	'no :method, post_action, rule matched with an empty method');

# the library got the request without a method and ran phase 1

my @seen = (
	{ name => ':scheme', value => 'http' },
	{ name => ':path', value => '/seen' },
	{ name => ':authority', value => 'localhost' });

like(h2_response(@seen), qr/^400 /, 'no :method, rule');
like($t->read_file('error.log'), qr/\[id "1"\] \[rev "[^"]*"\] \[msg "method \[\]"\]/,
	'no :method, rule matched with an empty method');

like(h2_response(@seen, { name => ':method', value => '' }), qr/^400 /,
	'empty :method, rule');
my $n = () = $t->read_file('error.log')
	=~ /\[id "1"\] \[rev "[^"]*"\] \[msg "method \[\]"\]/g;
is($n, 2, 'empty :method, rule matched with an empty method');

###############################################################################

sub wait_log {
	my ($t, $re) = @_;

	for (1 .. 50) {
		my $log = $t->read_file('error.log');
		return $log if $log =~ $re;
		select undef, undef, undef, 0.1;
	}

	return $t->read_file('error.log');
}

sub h2_response {
	return h2_response_port(8080, @_);
}

sub h2_response_port {
	my ($port, @headers) = @_;

	my $s = Test::Nginx::HTTP2->new(port($port));
	my $sid = $s->new_stream({ headers => \@headers });
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);

	my ($head) = grep { $_->{type} eq "HEADERS" } @$frames;
	my ($data) = grep { $_->{type} eq "DATA" } @$frames;

	return 'no response' unless $head;
	return $head->{headers}->{':status'} . ' ' . ($data ? $data->{data} : '');
}

###############################################################################
