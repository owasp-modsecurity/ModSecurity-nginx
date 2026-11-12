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

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http/);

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
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
        }
    }

    server {
        listen       127.0.0.1:8082;
        server_name  localhost;

        error_page 400 413 /error.html;

        location / {
            root %%TESTDIR%%;
        }
    }
}
EOF

$t->write_file('error.html', 'CUSTOM-ERROR-PAGE');
$t->run();

$t->plan(8);

###############################################################################

# The body is sent only once nginx has answered "100 Continue", which it does
# from ngx_http_read_client_request_body() called by the access handler, so
# the body always arrives after the handler has returned NGX_AGAIN.  nginx
# then rejects it without calling the post handler; the request must still be
# finalized (the connection closed, the request logged) and not left behind.

like(http_late_body('/malformed', 'zz' . CRLF), qr/^HTTP.*400/,
	'malformed chunk, connection closed');
like(http_late_body('/large', '20' . CRLF . 'x'), qr/^HTTP.*413/,
	'too large chunk, connection closed');

# With error_page the request is redirected and reaches the access handler
# again, which must not keep waiting for a body that nobody will read.

like(http_late_body('/ep-malformed', 'zz' . CRLF, 8082),
	qr/^HTTP.*400.*CUSTOM-ERROR-PAGE/s,
	'malformed chunk, error_page, connection closed');
like(http_late_body('/ep-large', '20' . CRLF . 'x', 8082),
	qr/^HTTP.*413.*CUSTOM-ERROR-PAGE/s,
	'too large chunk, error_page, connection closed');

$t->stop();

my $log = $t->read_file('access.log');

like($log, qr!"POST /malformed HTTP/1\.1" 400 !, 'malformed chunk, logged');
like($log, qr!"POST /large HTTP/1\.1" 413 !, 'too large chunk, logged');
like($log, qr!"POST /ep-malformed HTTP/1\.1" 400 !,
	'malformed chunk, error_page, logged');
like($log, qr!"POST /ep-large HTTP/1\.1" 413 !,
	'too large chunk, error_page, logged');

###############################################################################

sub http_late_body {
	my ($uri, $body, $port) = @_;

	my $s = http(
		"POST $uri HTTP/1.1" . CRLF
		. 'Host: localhost' . CRLF
		. 'Transfer-Encoding: chunked' . CRLF
		. 'Expect: 100-continue' . CRLF . CRLF,
		start => 1, PeerAddr => '127.0.0.1:' . port($port // 8080)
	) or return;

	my $continue;

	eval {
		local $SIG{ALRM} = sub { die "timeout\n" };
		alarm(8);
		$continue = $s->getline();
		$s->getline();
		alarm(0);
	};
	alarm(0);

	unless (defined $continue && $continue =~ /^HTTP\/1\.1 100/) {
		diag("$uri: no 100 Continue, got: " . ($continue // '(nothing)'));
		return;
	}

	$s->print($body);

	return Test::Nginx::http_end($s);
}

###############################################################################
