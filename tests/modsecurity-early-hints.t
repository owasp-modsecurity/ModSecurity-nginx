#!/usr/bin/perl

# Tests for ModSecurity and 103 Early Hints responses of a proxied server:
# by default the 103 is not forwarded, since its headers are never inspected;
# "modsecurity_early_hints pass" forwards it.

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

my $t = Test::Nginx->new()->has(qw/http proxy/);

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

        early_hints 1;

        modsecurity_rules '
            SecRuleEngine On
            SecRule RESPONSE_HEADERS:X-Internal-Token "@rx ." "id:1,phase:3,deny,status:403,log"
        ';

        location / {
            modsecurity on;
            proxy_pass http://127.0.0.1:8081;
            proxy_http_version 1.1;
        }

        location /pass/ {
            modsecurity on;
            modsecurity_early_hints pass;
            proxy_pass http://127.0.0.1:8081;
            proxy_http_version 1.1;
        }

        location /detection-only/ {
            modsecurity on;
            modsecurity_rules '
                SecRuleEngine DetectionOnly
            ';
            proxy_pass http://127.0.0.1:8081;
            proxy_http_version 1.1;
        }

        location /engine-off/ {
            modsecurity on;
            modsecurity_rules '
                SecRuleEngine Off
            ';
            proxy_pass http://127.0.0.1:8081;
            proxy_http_version 1.1;
        }

        location /modsecurity-off/ {
            modsecurity off;
            proxy_pass http://127.0.0.1:8081;
            proxy_http_version 1.1;
        }

        location /redirect-drop/ {
            modsecurity on;
            try_files $uri @modsecurity-off-drop;
        }

        location @modsecurity-off-drop {
            modsecurity off;
            proxy_pass http://127.0.0.1:8081;
            proxy_http_version 1.1;
        }

        location /redirect-before-access/ {
            modsecurity on;
            error_page 404 = @modsecurity-off-drop;
            return 404;
        }

        location /redirect-pass/ {
            modsecurity on;
            try_files $uri @modsecurity-off-pass;
        }

        location @modsecurity-off-pass {
            modsecurity off;
            modsecurity_early_hints pass;
            proxy_pass http://127.0.0.1:8081;
            proxy_http_version 1.1;
        }
    }
}
EOF

$t->run_daemon(\&http_daemon);
$t->try_run('no early_hints')->plan(16);
$t->waitforsocket('127.0.0.1:' . port(8081));

###############################################################################

# drop (the default)

my $r = get('/in-early-hints');
unlike($r, qr/^HTTP\/1\.1 103/m, 'drop: no early hints');
unlike($r, qr/s3cr3t-token/, 'drop: header in early hints not sent');
like($r, qr/^HTTP\/1\.1 200.*TEST-OK-IF-YOU-SEE-THIS/s,
	'drop: final response');

like(get('/in-final-response'), qr/^HTTP\/1\.1 403/, 'phase 3 deny');
like(get('/in-early-hints-and-final-response'), qr/^HTTP\/1\.1 403/,
	'drop: phase 3 deny after early hints');

# pass

$r = get('/pass/in-early-hints');
like($r, qr/^HTTP\/1\.1 103.*s3cr3t-token.*^HTTP\/1\.1 200/ms,
	'pass: early hints forwarded uninspected');
like(get('/pass/in-early-hints-and-final-response'),
	qr/^HTTP\/1\.1 103.*^HTTP\/1\.1 403/ms,
	'pass: phase 3 deny of the final response');

# the connector cannot read the rule engine state: drop applies

unlike(get('/detection-only/in-early-hints'), qr/^HTTP\/1\.1 103/m,
	'detection only: no early hints');
unlike(get('/engine-off/in-early-hints'), qr/^HTTP\/1\.1 103/m,
	'engine off: no early hints');

# no transaction

like(get('/modsecurity-off/in-early-hints'),
	qr/^HTTP\/1\.1 103.*s3cr3t-token/ms, 'modsecurity off: early hints');

# internal redirect into a "modsecurity off" location: the transaction
# created before the redirect is kept, and the setting of the location
# that proxies the request applies

$r = get('/redirect-drop/in-early-hints');
unlike($r, qr/^HTTP\/1\.1 103/m,
	'internal redirect: drop in modsecurity off location');
unlike($r, qr/s3cr3t-token/, 'internal redirect: header in early hints not sent');
like($r, qr/^HTTP\/1\.1 200.*TEST-OK-IF-YOU-SEE-THIS/s,
	'internal redirect: final response');
like(get('/redirect-pass/in-early-hints'),
	qr/^HTTP\/1\.1 103.*s3cr3t-token.*^HTTP\/1\.1 200/ms,
	'internal redirect: pass in modsecurity off location');

# a redirect before the access phase: no transaction, the 103 is forwarded

like(get('/redirect-before-access/in-early-hints'),
	qr/^HTTP\/1\.1 103.*s3cr3t-token.*^HTTP\/1\.1 200/ms,
	'redirect before access phase: early hints');

# control: nginx itself sends no 103 to HTTP/1.0 clients

like(http_get('/pass/in-early-hints'), qr/^HTTP\/1\.1 200/,
	'control: no early hints to HTTP/1.0');

###############################################################################

sub get {
	my ($uri) = @_;
	http(<<EOF);
GET $uri HTTP/1.1
Host: localhost
Connection: close

EOF
}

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
		my $uri = '';

		while (<$client>) {
			$headers .= $_;
			last if (/^\x0d?\x0a?$/);
		}

		$uri = $1 if $headers =~ /^\S+\s+([^ ]+)\s+HTTP/i;

		my $CRLF = "\x0d\x0a";

		my $early = "HTTP/1.1 103 Early Hints" . $CRLF
			. "Link: </style.css>; rel=preload; as=style" . $CRLF
			. "X-Internal-Token: s3cr3t-token" . $CRLF . $CRLF;

		my $final = "HTTP/1.1 200 OK" . $CRLF
			. "Content-Type: text/html" . $CRLF
			. "Connection: close" . $CRLF;

		if ($uri =~ /in-early-hints$/) {
			print $client $early . $final . $CRLF
				. "TEST-OK-IF-YOU-SEE-THIS";

		} elsif ($uri =~ /in-early-hints-and-final-response$/) {
			print $client $early . $final
				. "X-Internal-Token: s3cr3t-token" . $CRLF . $CRLF
				. "TEST-OK-IF-YOU-SEE-THIS";

		} else {
			print $client $final
				. "X-Internal-Token: s3cr3t-token" . $CRLF . $CRLF
				. "TEST-OK-IF-YOU-SEE-THIS";
		}

		close $client;
	}
}

###############################################################################
