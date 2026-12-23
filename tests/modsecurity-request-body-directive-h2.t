#!/usr/bin/perl

# Tests for ModSecurity-nginx connector (modsecurity_request_body directive,
# HTTP/2): a request without a Content-Length.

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
        listen       127.0.0.1:8081;

        location / {
            return 200 "TEST-OK";
        }
    }

    server {
        listen       127.0.0.1:8080;
        http2        on;
        server_name  localhost;

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecRequestBodyAccess On
            SecRule REQUEST_BODY "@rx BAD BODY" "id:11,phase:2,deny,log,status:403"
        ';

        location /off {
            modsecurity_request_body off;
            proxy_pass http://127.0.0.1:8081;
        }

        location /redirect {
            modsecurity_request_body off;
            try_files /nonexistent @on;
        }

        location @on {
            proxy_pass http://127.0.0.1:8081;
        }
    }
}

EOF

$t->run()->plan(4);

###############################################################################

is(status('/off', 'VERY BAD BODY'), 200, 'off: body not inspected');
is(status('/redirect', 'VERY BAD BODY'), 403,
	'off redirected to on: body inspected');
is(status('/redirect', 'GOOD BODY'), 200,
	'off redirected to on: good body passes');
is(status('/redirect'), 200, 'off redirected to on: request without a body');

###############################################################################

sub status {
	my ($path, $body) = @_;

	my $s = Test::Nginx::HTTP2->new();
	my $sid = $s->new_stream({
		method => 'POST', path => $path,
		defined $body ? (body_more => 1) : ()
	});

	# the body comes after the headers have been processed

	if (defined $body) {
		select undef, undef, undef, 0.2;
		$s->h2_body($body);
	}

	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	my ($frame) = grep { $_->{type} eq 'HEADERS' } @$frames;

	return $frame->{headers}->{':status'};
}

###############################################################################
