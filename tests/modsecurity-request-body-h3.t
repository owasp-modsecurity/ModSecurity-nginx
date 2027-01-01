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


# Tests for ModSecurity-nginx connector (request body over HTTP/3).
#
# The rules must get the whole body, in memory or in a file, with or without
# a Content-Length, however it is split into DATA frames and packets, and the
# proxied server must get the same.  A body nginx rejects gives the error
# nginx has for it, and a stream the client gives up does no harm.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP3;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v3 proxy cryptx/)
	->has_daemon('openssl');

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  localhost;

        client_body_buffer_size 4k;

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecRequestBodyAccess On
            SecRequestBodyLimit 10000
            SecRequestBodyLimitAction Reject
            SecRule REQUEST_BODY "@contains BAD BODY" \
                "id:1,phase:2,deny,status:403"
            SecRule ARGS_POST:arg "@streq BAD ARG" \
                "id:2,phase:2,deny,status:403"
            SecRule ARGS_POST:arg "@streq REDIRECT" \
                "id:3,phase:2,status:302,redirect:https://example.com/blocked"
        ';

        location / {
            proxy_pass http://127.0.0.1:8081;
        }

        location /partial {
            modsecurity_rules '
                SecRequestBodyLimitAction ProcessPartial
            ';
            proxy_pass http://127.0.0.1:8081;
        }

        location /max {
            client_max_body_size 16;
            proxy_pass http://127.0.0.1:8081;
        }

        location /static {
        }
    }

    # what the proxied server gets: the length, the start and the end

    map $request_body $got {
        "~^(?<start>.{1,9}).*(?<=(?<end>.{9}))$"  "$content_length $start $end";
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        client_body_buffer_size 64k;

        location / {
            proxy_pass http://127.0.0.1:8082;
            add_header X-Body $got;
        }
    }

    server {
        listen       127.0.0.1:8082;
        server_name  localhost;

        location / {
            return 200 SEE-THIS;
        }
    }
}
EOF

$t->write_file('openssl.conf', <<EOF);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOF

my $d = $t->testdir();

foreach my $name ('localhost') {
	system('openssl req -x509 -new '
		. "-config $d/openssl.conf -subj /CN=$name/ "
		. "-out $d/$name.crt -keyout $d/$name.key "
		. ">>$d/openssl.out 2>&1") == 0
		or die "Can't create certificate for $name: $!\n";
}

$t->write_file('static', 'SEE-THIS');

$t->run()->plan(29);

###############################################################################

# one connection for all requests

my $s = Test::Nginx::HTTP3->new();

# each is run with and without a Content-Length

foreach my $length (1, 0) {
	my $name = $length ? 'length' : 'no length';
	my $x = 'x' x 8000;

	is(body('/', ['GOOD BODY'], $length), '200 9 GOOD BODY GOOD BODY',
		"$name - memory, passed");
	is(body('/', ['BAD BODY'], $length), 403, "$name - memory, denied");
	is(body('/', ['xxxB', 'AD B', 'ODY'], $length), 403,
		"$name - memory, denied, split");
	is(body('/', ["GOOD BODY$x", 'THE END'], $length),
		'200 8016 GOOD BODY xxTHE END', "$name - file, passed");
	is(body('/', ["${x}BAD", ' BODY'], $length), 403,
		"$name - file, denied, split");
	is(body('/', ['y' x 10000], $length), '200 10000 yyyyyyyyy yyyyyyyyy',
		"$name - limit, passed");
	is(body('/', ['y' x 10000, 'y'], $length), 403, "$name - limit, denied");
	is(body('/partial', ['y' x 10000, 'BAD BODY'], $length),
		'200 10008 yyyyyyyyy yBAD BODY', "$name - partial, passed");
	is(body('/partial', ['y' x 9992, 'BAD BODY', 'y'], $length), 403,
		"$name - partial, denied");
	is(body('/max', ['z' x 17], $length), 413,
		"$name - over client_max_body_size");
	is(body('/static', ['BAD BODY'], $length), 403, "$name - static, denied");
}

is(body('/', ['arg=BAD+ARG'], 1), 403, 'form, denied');
is(body('/', ['arg=REDIRECT'], 1), '302 https://example.com/blocked',
	'form, redirect');
is(body('/', [], 0), '200', 'no body');
is(body('/', ['short'], 1, 6), 400, 'less than the Content-Length');

SKIP: {
	skip 'not before nginx 1.27.0', 1
		unless $t->has_version('1.27.0');

	is(body('/', ['too long'], 1, 7), 400, 'more than the Content-Length');
}

# the client gives up in the middle of a body

my $sid = $s->new_stream({ headers => headers('/reset', 100),
	body_more => 1 });
$s->h3_body('BAD BODY', $sid, { body_more => 1 });
$s->reset_stream($sid, 0x10c);

is(body('/', ['GOOD BODY'], 1), '200 9 GOOD BODY GOOD BODY',
	'after a cancelled stream');

undef $s;
$t->stop();

like($t->read_file('access.log'), qr!"POST /reset HTTP/3\.0" 400 0 !,
	'cancelled stream, not inspected');

###############################################################################

sub headers {
	my ($path, $length) = @_;

	return [
		{ name => ':method', value => 'POST' },
		{ name => ':scheme', value => 'https' },
		{ name => ':path', value => $path },
		{ name => ':authority', value => 'localhost' },
		{ name => 'content-type',
			value => 'application/x-www-form-urlencoded' },
		defined $length
			? { name => 'content-length', value => $length } : ()
	];
}

# sends each part of the body in a packet and a DATA frame of its own;
# returns the status, and what the proxied server got or the Location

sub body {
	my ($path, $parts, $length, $n) = @_;

	$n //= length(join '', @$parts);

	my $sid = $s->new_stream({ headers => headers($path,
		$length ? $n : undef), body_more => scalar @$parts });

	while (@$parts) {
		my $part = shift @$parts;
		$s->h3_body($part, $sid, { body_more => scalar @$parts });
	}

	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	my ($frame) = grep { $_->{type} eq "HEADERS" && $_->{sid} == $sid }
		@$frames;
	my $h = $frame ? $frame->{headers} : {};

	return join ' ', grep { $_ }
		$h->{':status'}, $h->{'x-body'} // $h->{location};
}

###############################################################################
