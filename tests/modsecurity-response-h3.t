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


# Tests for ModSecurity-nginx connector (responses over HTTP/3).
#
# Phase 3 must see the headers that are sent over HTTP/3, and a deny or a
# redirect there must give a whole response.  In phase 4 the headers have
# been sent: the stream is reset, so that the client cannot take what it got
# for the whole response, and the connection stays open for other requests.

###############################################################################

use warnings;
use strict;

use Test::More;
use Socket qw/ CRLF /;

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

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecResponseBodyAccess On
            SecResponseBodyMimeType text/plain
            SecRule ARGS:deny "@streq 3" "id:1,phase:3,deny,status:403"
            SecRule ARGS:redirect "@streq 3" \
                "id:2,phase:3,status:302,redirect:https://example.com/blocked"
            SecRule RESPONSE_BODY "@contains LEAK" \
                "id:3,phase:4,deny,status:403"
        ';

        output_buffers 2 1k;

        location / {
        }

        location /trailer {
            add_trailer X-Trailer "$host";
        }

        location /limit {
            modsecurity_rules '
                SecResponseBodyLimit 1024
                SecResponseBodyLimitAction Reject
            ';
        }

        location /limit-partial {
            modsecurity_rules '
                SecResponseBodyLimit 1024
                SecResponseBodyLimitAction ProcessPartial
            ';
        }

        # The redirects from /https/dir to /https/dir/, and so on.
        location /https/ {
            modsecurity_rules '
                SecRule RESPONSE_HEADERS:Location \
                    "@streq https://localhost:%%PORT_8980_UDP%%/https/dir/" \
                    "id:4,phase:3,deny,status:403"
            ';
        }

        location /noport/ {
            port_in_redirect off;
            modsecurity_rules '
                SecRule RESPONSE_HEADERS:Location \
                    "@streq https://localhost/noport/dir/" \
                    "id:5,phase:3,deny,status:403"
            ';
        }

        location /wire/ {
        }

        # HTTP/3 has no Transfer-Encoding, and nginx sends neither the length
        # nor the type of a 204.
        location /length {
            proxy_pass http://127.0.0.1:8081;
            modsecurity_rules '
                SecRule &RESPONSE_HEADERS:Transfer-Encoding "!@eq 0" \
                    "id:6,phase:3,deny,status:403"
            ';
        }

        location /no-content {
            proxy_pass http://127.0.0.1:8081;
            modsecurity_rules '
                SecRule &RESPONSE_HEADERS:Content-Length "!@eq 0" \
                    "id:7,phase:3,deny,status:403"
                SecRule &RESPONSE_HEADERS:Content-Type "!@eq 0" \
                    "id:8,phase:3,deny,status:403"
            ';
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

my $big = 'x' x 9000;

$t->write_file('small', 'SEE-THIS');
$t->write_file('trailer', 'SEE-THIS');
$t->write_file('big', $big);
$t->write_file('leak', 'LEAK');
$t->write_file('big-leak', $big . 'LEAK');
$t->write_file('limit', 'x' x 2000);
$t->write_file('limit-partial', 'x' x 2000);

for my $dir (qw/https noport wire/) {
	mkdir("$d/$dir");
	mkdir("$d/$dir/dir");
}

$t->run_daemon(\&http_daemon, port(8081));
$t->run()->waitforsocket('127.0.0.1:' . port(8081));
$t->plan(25);

###############################################################################

# one connection for all requests

my $s = Test::Nginx::HTTP3->new();

# phase 3

is(get('/small')->{body}, 'SEE-THIS', 'passed');

my $r = get('/small?deny=3');
is($r->{headers}{':status'}, 403, 'phase 3 deny');
like($r->{body}, qr/403 Forbidden.*<\/html>\x0d?\x0a$/s, 'phase 3 deny - page');
is($r->{end}, 'end', 'phase 3 deny - end of the stream');

$r = get('/small?redirect=3');
is($r->{headers}{':status'}, 302, 'phase 3 redirect');
is($r->{headers}{location}, 'https://example.com/blocked',
	'phase 3 redirect - Location');
is($r->{end}, 'end', 'phase 3 redirect - end of the stream');

$r = get('/small?deny=3', method => 'HEAD');
is("$r->{headers}{':status'} $r->{body}$r->{end}", '403 end',
	'phase 3 deny, HEAD');

# the headers the rules see

my $p = port(8980);

is(get('/wire/dir')->{headers}{location}, "https://localhost:$p/wire/dir/",
	'Location');
is(get('/https/dir')->{headers}{':status'}, 403, 'Location - seen');
is(get('/noport/dir')->{headers}{':status'}, 403,
	'Location without port - seen');

$r = get('/length');
is($r->{headers}{':status'}, 200, 'no Transfer-Encoding - not seen');
is($r->{body}, 'SEE-THIS', 'no Content-Length - body');
is(get('/no-content')->{headers}{':status'}, 204, '204 - headers not seen');

# phase 4

$r = get('/big');
ok($r->{body} eq $big, 'response body, passed');
is($r->{end}, 'end', 'response body, passed - end of the stream');

$r = get('/trailer');
is($r->{body}, 'SEE-THIS', 'response body with a trailer');
is($r->{trailers}{'x-trailer'}, 'localhost', 'trailer');

$r = get_reset('/leak');
is("$r->{body}$r->{end}", 'reset', 'phase 4 deny');

$r = get_reset('/big-leak');
unlike($r->{body}, qr/LEAK/, 'phase 4 deny, several buffers');
is($r->{end}, 'reset', 'phase 4 deny, several buffers - stream reset');

$r = get_reset('/limit');
is($r->{end}, 'reset', 'SecResponseBodyLimit, reject');
cmp_ok(length($r->{body}), '<=', 1024, 'SecResponseBodyLimit, reject - body');
is(length(get('/limit-partial')->{body}), 2000,
	'SecResponseBodyLimit, partial');

is(get('/small')->{body}, 'SEE-THIS', 'the connection is still open');

###############################################################################

# the headers, the body, the trailers, and how the stream has ended

sub get {
	my ($path, %extra) = @_;

	my $sid = $s->new_stream({ path => $path, %extra });
	return response($sid, { sid => $sid, fin => 1 });
}

# the same for a stream that is to be reset: it has no end, and get() would
# only stop at the timeout of read()

sub get_reset {
	my ($path) = @_;

	return response($s->new_stream({ path => $path }),
		{ type => 'RESET_STREAM' });
}

sub response {
	my ($sid, $last) = @_;

	my $frames = $s->read(all => [$last]);
	$frames = [grep { defined $_->{sid} && $_->{sid} == $sid } @$frames];

	my ($headers, $trailers) = map { $_->{headers} }
		grep { $_->{type} eq 'HEADERS' } @$frames;

	return {
		headers => $headers || {},
		trailers => $trailers || {},
		body => join('', map { $_->{data} }
			grep { $_->{type} eq 'DATA' } @$frames),
		end => (grep { $_->{type} eq 'RESET_STREAM' } @$frames) ? 'reset'
			: (grep { $_->{flags} } @$frames) ? 'end' : 'open'
	};
}

sub http_daemon {
	my ($port) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		$client->autoflush(1);

		my $uri = '';

		while (<$client>) {
			$uri = $1 if /^GET (\S+)/;
			last if /^\x0d?\x0a?$/;
		}

		if ($uri eq '/no-content') {
			print $client 'HTTP/1.1 204 No Content' . CRLF
				. 'Content-Type: text/plain' . CRLF
				. 'Content-Length: 0' . CRLF
				. 'Connection: close' . CRLF . CRLF;

		} else {
			print $client 'HTTP/1.1 200 OK' . CRLF
				. 'Content-Type: text/plain' . CRLF
				. 'Connection: close' . CRLF . CRLF
				. 'SEE-THIS';
		}

		close $client;
	}
}

###############################################################################
