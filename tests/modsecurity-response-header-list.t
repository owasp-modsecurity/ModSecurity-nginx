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


# Tests for ModSecurity-nginx connector (response headers taken from the
# header list, issue #230).
#
# * A header another filter deleted (hash 0) is not sent and must not be
#   seen.  The SSI filter runs before this module and deletes ETag.
# * Server, Date and Last-Modified are submitted by dedicated resolvers.  On a
#   proxied response the dedicated fields point into the header list, so the
#   list walk must not submit them a second time.  When they come from the
#   list, the rules see them under the key nginx sends (an upstream may send
#   it in lowercase), and an unparsable upstream Last-Modified is still seen
#   once.
# * A Last-Modified that nginx builds itself is only sent with 200, 206 and
#   304, and must not be seen otherwise.  On an error_page response the
#   header filter ignores interventions, so these cases log instead of deny.
# * With "server_tokens build", the rules see the Server value nginx sends.
#
# Server or Date deleted by another module (hash 0) cannot be produced with
# stock nginx modules (only e.g. headers-more does it), so it is not tested.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy ssi/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        modsecurity on;
        default_type text/html;

        location /ssi/ {
            ssi on;
            modsecurity_rules '
                SecRuleEngine On
                SecRule &RESPONSE_HEADERS:ETag "!@eq 0" \
                    "id:1,phase:3,deny,status:403"
            ';
        }

        location /plain/ {
            modsecurity_rules '
                SecRuleEngine On
                SecRule &RESPONSE_HEADERS:ETag "!@eq 0" \
                    "id:2,phase:3,deny,status:403"
            ';
        }

        location /once/ {
            proxy_pass http://127.0.0.1:8081/;
            proxy_pass_header Server;
            proxy_pass_header Date;
            modsecurity_rules '
                SecRuleEngine On
                SecRule &RESPONSE_HEADERS:Server "!@eq 1" \
                    "id:3,phase:3,deny,status:403"
                SecRule &RESPONSE_HEADERS:Date "!@eq 1" \
                    "id:4,phase:3,deny,status:403"
                SecRule &RESPONSE_HEADERS:Last-Modified "!@eq 1" \
                    "id:5,phase:3,deny,status:403"
            ';
        }

        location /value/ {
            proxy_pass http://127.0.0.1:8081/;
            proxy_pass_header Server;
            modsecurity_rules '
                SecRuleEngine On
                SecRule RESPONSE_HEADERS:Server "@streq upstream-server" \
                    "id:6,phase:3,deny,status:403"
            ';
        }

        location /lm/ {
            proxy_pass http://127.0.0.1:8081/;
            modsecurity_rules '
                SecRuleEngine On
                SecRule RESPONSE_HEADERS:Last-Modified \
                    "@streq Mon, 02 Jan 2006 15:04:05 GMT" \
                    "id:7,phase:3,deny,status:403"
            ';
        }

        location /badlm/ {
            proxy_pass http://127.0.0.1:8081/;
            modsecurity_rules '
                SecRuleEngine On
                SecRule &RESPONSE_HEADERS:Last-Modified "!@eq 1" \
                    "id:8,phase:3,deny,status:403"
                SecRule RESPONSE_HEADERS:Last-Modified "!@streq not-a-date" \
                    "id:9,phase:3,deny,status:403"
            ';
        }

        location /lower/ {
            proxy_pass http://127.0.0.1:8081/;
            proxy_pass_header Server;
            proxy_pass_header Date;
            modsecurity_rules '
                SecRuleEngine On
                SecRule RESPONSE_HEADERS_NAMES "@rx ^(?:server|date|last-modified)$" \
                    "id:10,phase:3,pass,log,msg:LOWER-SEEN"
                SecRule RESPONSE_HEADERS_NAMES "@rx ^(?:Server|Date|Last-Modified)$" \
                    "id:11,phase:3,deny,status:403"
            ';
        }

        location /lmgen/ {
            error_page 404 /lmgen/err.html;
            modsecurity_rules '
                SecRuleEngine On
                SecRule &RESPONSE_HEADERS:Last-Modified "!@eq 0" \
                    "id:12,phase:3,pass,log,msg:LM-SEEN-%{RESPONSE_STATUS}"
            ';
        }

        location /tokens/ {
            server_tokens build;
            modsecurity_rules '
                SecRuleEngine On
                SecRule RESPONSE_HEADERS:Server "@rx ^" \
                    "id:13,phase:3,pass,log,msg:TOKENS"
            ';
        }

        location /pass/ {
            proxy_pass http://127.0.0.1:8081/;
            proxy_pass_header Server;
            modsecurity_rules '
                SecRuleEngine On
            ';
        }
    }
}
EOF

mkdir($t->testdir() . '/ssi');
mkdir($t->testdir() . '/plain');
mkdir($t->testdir() . '/lmgen');
mkdir($t->testdir() . '/tokens');
$t->write_file('lmgen/index.html', 'SEE-THIS');
$t->write_file('lmgen/err.html', 'ERROR-PAGE');
$t->write_file('tokens/index.html', 'SEE-THIS');
$t->write_file('ssi/index.html', 'SEE-THIS');
$t->write_file('plain/index.html', 'SEE-THIS');
$t->run_daemon(\&http_daemon);
$t->run()->waitforsocket('127.0.0.1:' . port(8081));
$t->plan(22);

###############################################################################

my $r;

$r = http_get('/ssi/index.html');
like($r, qr/^HTTP.* 200.*SEE-THIS/s, 'ETag deleted by ssi not seen');
unlike($r, qr/ETag/i, 'ETag deleted by ssi not sent');
like(http_get('/plain/index.html'), qr/^HTTP.* 403/, 'ETag seen without ssi');

$r = http_get('/once/ok');
like($r, qr/^HTTP.* 200.*SEE-THIS/s,
    'proxied Server, Date and Last-Modified seen once');
like(http_get('/pass/ok'), qr/\x0d\x0aServer: upstream-server\x0d\x0a/,
    'proxied Server sent');
like(http_get('/value/ok'), qr/^HTTP.* 403/, 'proxied Server value seen');

# An upstream's Last-Modified is sent whatever the status.

like(http_get('/lm/ok'), qr/^HTTP.* 403/, 'proxied Last-Modified seen on 200');
like(http_get('/lm/missing'), qr/^HTTP.* 403/,
    'proxied Last-Modified seen on 404');
$r = http_get('/pass/missing');
like($r, qr/^HTTP.* 404/, 'proxied 404');
like($r, qr/\x0d\x0aLast-Modified: Mon, 02 Jan 2006 15:04:05 GMT\x0d\x0a/,
    'proxied Last-Modified sent on 404');

# An upstream Last-Modified that nginx cannot parse is sent as is, and seen
# exactly once.

$r = http_get('/badlm/badlm');
like($r, qr/^HTTP.* 200.*SEE-THIS/s, 'unparsable Last-Modified seen once');
like($r, qr/\x0d\x0aLast-Modified: not-a-date\x0d\x0a/,
    'unparsable Last-Modified sent');

# Server, Date and Last-Modified from the list keep the key nginx sends.

$r = http_get('/lower/lower');
like($r, qr/^HTTP.* 200.*SEE-THIS/s, 'lowercase keys not seen capitalized');
like(http_get('/pass/lower'), qr/\x0d\x0aserver: upstream-server\x0d\x0a/,
    'lowercase key sent');

# A Last-Modified built by nginx is not sent with 404, nor seen.

like(http_get('/lmgen/index.html'), qr/^HTTP.* 200.*Last-Modified/s,
    'generated Last-Modified sent on 200');
$r = http_get('/lmgen/missing');
like($r, qr/^HTTP.* 404.*ERROR-PAGE/s, 'error_page served');
unlike($r, qr/Last-Modified/, 'generated Last-Modified not sent on 404');

# server_tokens build: the rules see what is sent.

$r = http_get('/tokens/index.html');
my ($server) = $r =~ /\x0d\x0aServer: ([^\x0d]*)\x0d\x0a/;
ok(defined $server, 'server_tokens build - Server sent');
$server = '' unless defined $server;

$t->stop();

my $log = $t->read_file('error.log');

like($log, qr/LOWER-SEEN/, 'lowercase key seen');
like($log, qr/LM-SEEN-200/, 'generated Last-Modified seen on 200');
unlike($log, qr/LM-SEEN-404/, 'generated Last-Modified not seen on 404');
like($log, qr/against variable `RESPONSE_HEADERS:Server' \(Value: `\Q$server\E' \)/,
    'server_tokens build - Server value seen');

###############################################################################

sub http_daemon {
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

		my $headers = '';

		while (<$client>) {
			$headers .= $_;
			last if (/^\x0d?\x0a?$/);
		}

		my ($uri) = $headers =~ /^\S+ (\S+) /;
		$uri = '' unless defined $uri;

		if ($uri eq '/badlm') {
			print $client "HTTP/1.1 200 OK\r\n"
				. "Last-Modified: not-a-date\r\n"
				. "Content-Length: 8\r\n"
				. "Connection: close\r\n\r\nSEE-THIS";
			close $client;
			next;
		}

		if ($uri eq '/lower') {
			print $client "HTTP/1.1 200 OK\r\n"
				. "server: upstream-server\r\n"
				. "date: Mon, 02 Jan 2006 15:04:05 GMT\r\n"
				. "last-modified: Mon, 02 Jan 2006 15:04:05 GMT\r\n"
				. "Content-Length: 8\r\n"
				. "Connection: close\r\n\r\nSEE-THIS";
			close $client;
			next;
		}

		my $status = $uri eq '/ok' ? '200 OK' : '404 Not Found';

		print $client <<"EOF";
HTTP/1.1 $status\r
Server: upstream-server\r
Date: Mon, 02 Jan 2006 15:04:05 GMT\r
Last-Modified: Mon, 02 Jan 2006 15:04:05 GMT\r
Content-Length: 8\r
Connection: close\r
\r
SEE-THIS
EOF

		close $client;
	}
}

###############################################################################
