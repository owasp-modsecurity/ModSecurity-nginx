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


# Tests for ModSecurity-nginx connector (JSON, XML and multipart bodies).
#
# The rules see what is in a structured request body, however nginx got it:
# in one buffer, in a temporary file, chunked, or over HTTP/2.  Each body has
# the value a rule looks for behind enough padding to be in the file.  The
# request is passed on only if nothing matches, and then with its whole body.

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

my $t = Test::Nginx->new()->has(qw/http http_v2 proxy rewrite/);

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

        modsecurity on;
        modsecurity_rules_file %%TESTDIR%%/rules.conf;

        location / {
            client_body_buffer_size 64k;
            proxy_pass http://127.0.0.1:8081;
        }

        location /file {
            client_body_buffer_size 1k;
            proxy_pass http://127.0.0.1:8081;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            add_header X-Length $http_content_length;
            return 204;
        }
    }
}
EOF

$t->write_file('rules.conf', <<'EOF');
SecRuleEngine On
SecRequestBodyAccess On
SecRule REQUEST_HEADERS:Content-Type "@beginsWith application/json" "id:1,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRule REQUEST_HEADERS:Content-Type "@beginsWith text/xml" "id:2,phase:1,pass,nolog,ctl:requestBodyProcessor=XML"
SecRule REQBODY_ERROR "!@eq 0" "id:3,phase:2,deny,status:400,log"
SecRule ARGS:json.a.b "@streq evil" "id:4,phase:2,deny,status:403,log"
SecRule XML:/r/a/text() "@streq evil" "id:5,phase:2,deny,status:403,log"
SecRule ARGS:field "@streq evil" "id:6,phase:2,deny,status:403,log"
SecRule FILES:upload "@endsWith .php" "id:7,phase:2,deny,status:403,log"
EOF

$t->run();

###############################################################################

my $pad = 'x' x 4000;

my %type = (
	json => 'application/json; charset=utf-8',
	xml => 'text/xml',
	field => 'multipart/form-data; boundary=BOUNDARY',
	file => 'multipart/form-data; boundary=BOUNDARY'
);

my %body = (
	json => sub { qq({"pad":"$pad","a":{"b":"$_[0]"}}) },
	xml => sub { "<r><pad>$pad</pad><a>$_[0]</a></r>" },
	field => sub { multipart('name="field"', $_[0]) },
	file => sub { multipart(
		'name="upload"; filename="' . ($_[0] eq 'evil' ? 'a.php' : 'a.txt')
		. '"' . CRLF . 'Content-Type: text/plain', 'content') }
);

# libModSecurity can be built without the parsers for JSON and XML: a body
# that is cut short is then no error

my %has = map { ($_ => status(post('/', $type{$_},
	substr($body{$_}->('good'), 0, 4005))) == 400) } qw/json xml/;

plan(tests => 4 * 8 + 4);

foreach my $kind (qw/json xml field file/) {
	SKIP: {
		skip "no $kind support in libModSecurity", 8
			unless $has{$kind} // 1;

		foreach my $case (['/', 'buffer'], ['/file', 'file'],
			['/file', 'chunked', 1])
		{
			my ($uri, $name, $chunked) = @$case;

			is(status(post($uri, $type{$kind}, $body{$kind}->('evil'),
				$chunked)), 403, "$kind, $name - denied");

			my $body = $body{$kind}->('good');
			my $r = post($uri, $type{$kind}, $body, $chunked);
			like($r, qr/^HTTP\/1\.1 204 .*^X-Length: @{[length $body]}\x0d$/ms,
				"$kind, $name - passed on");
		}

		is(h2('/file', $type{$kind}, $body{$kind}->('evil')), 403,
			"$kind, HTTP/2 - denied");
		is(h2('/file', $type{$kind}, $body{$kind}->('good')), 204,
			"$kind, HTTP/2 - passed on");
	}
}

# a multipart body without its end

is(status(post('/', $type{field}, substr($body{field}->('good'), 0, -20))),
	400, 'multipart, no final boundary - denied');

# a body is parsed by its type

is(status(post('/', 'text/plain', $body{field}->('evil'))), 204,
	'multipart as text/plain - passed on');

###############################################################################

sub multipart {
	my ($header, $value) = @_;

	return join CRLF, '--BOUNDARY',
		'Content-Disposition: form-data; name="pad"', '', $pad,
		'--BOUNDARY', "Content-Disposition: form-data; $header", '', $value,
		'--BOUNDARY--', '';
}

sub post {
	my ($uri, $type, $body, $chunked) = @_;

	my $length = 'Content-Length: ' . length $body;

	if ($chunked) {
		$length = 'Transfer-Encoding: chunked';
		$body = join('', map { sprintf('%x', length) . CRLF . $_ . CRLF }
			unpack('(a1500)*', $body)) . '0' . CRLF . CRLF;
	}

	return http("POST $uri HTTP/1.1" . CRLF
		. 'Host: localhost' . CRLF
		. 'Connection: close' . CRLF
		. "Content-Type: $type" . CRLF
		. $length . CRLF . CRLF
		. $body);
}

sub status {
	my ($r) = @_;

	return ($r // '') =~ /^HTTP\/1\.1 (\d+) / ? $1 : 0;
}

sub h2 {
	my ($uri, $type, $body) = @_;

	my $s = Test::Nginx::HTTP2->new();
	my $sid = $s->new_stream({ headers => [
		{ name => ':method', value => 'POST' },
		{ name => ':scheme', value => 'http' },
		{ name => ':path', value => $uri },
		{ name => ':authority', value => 'localhost' },
		{ name => 'content-type', value => $type, mode => 2 }],
		body => $body });
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);

	my ($frame) = grep { $_->{type} eq 'HEADERS' } @$frames;
	return $frame->{headers}->{':status'};
}

###############################################################################
