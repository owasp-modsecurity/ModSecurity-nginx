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


# Tests for ModSecurity-nginx connector (response body phase at log time
# for responses cut short, with phase 5 in a thread pool).

###############################################################################

use warnings;
use strict;

use Test::More;
use IO::Socket::INET;
use Socket qw/ CRLF /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx qw/ :DEFAULT http_end /;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy threads/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

thread_pool modsec threads=1;
thread_pool slow threads=1 max_queue=1;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        modsecurity on;
        modsecurity_log_thread_pool modsec;
        modsecurity_rules '
            SecRuleEngine On
            SecResponseBodyAccess On
            SecRule RESPONSE_BODY "@contains BAD BODY" "id:15,phase:4,pass,log"
            SecRule REQUEST_URI "@rx short" "id:11,phase:4,deny,log,status:403,chain"
                SecRule RESPONSE_BODY "@contains BAD BODY" "t:none"
            SecRule REQUEST_URI "@rx ." "id:13,phase:5,log"
            SecAuditEngine RelevantOnly
            SecAuditLogParts ABFHZ
            SecAuditLog %%TESTDIR%%/audit.log
            SecAuditLogType Serial
            SecAuditLogStorageDir %%TESTDIR%%/
        ';

        location / {
            proxy_pass http://127.0.0.1:8081;
            proxy_http_version 1.1;
        }

        # the only thread sleeps in phase 5 and the queue holds one task:
        # a later post is refused and the request is logged inline
        location /slow/ {
            modsecurity_log_thread_pool slow max_pending=16;
            modsecurity_rules '
                SecRule REQUEST_URI "@inspectFile %%TESTDIR%%/sleep.sh" "id:16,phase:5,pass,nolog"
            ';
            proxy_pass http://127.0.0.1:8081;
            proxy_http_version 1.1;
        }
    }
}

EOF

$t->write_file('sleep.sh', "#!/bin/sh\nsleep 1\n");
chmod(0755, $t->testdir() . '/sleep.sh');

$t->run_daemon(\&http_daemon);
$t->try_run('no modsecurity_log_thread_pool')->plan(14);
$t->waitforsocket('127.0.0.1:' . port(8081));

###############################################################################

# /short and /nolastchunk are cut short by the upstream: the response body
# phase runs at log time, on the event loop, before phase 5 is handed to the
# thread pool; /complete ends with the last buffer and gets it from the body
# filter

foreach my $uri ('/short', '/nolastchunk', '/complete') {
	http_get($uri);
	my $log = wait_for_file($t, 'audit.log', qr/\[id "13"\].*\[uri "$uri"\]/);

	my $n = () = $log =~ /\[id "15"\].*\[uri "$uri"\]/g;
	is($n, 1, "$uri - response body phase");
	$n = () = $log =~ /\[id "13"\].*\[uri "$uri"\]/g;
	is($n, 1, "$uri - logging phase");
}

my $errlog = $t->read_file('error.log');

# a phase 5 rule message written from the thread has no ", client: ..."
like($errlog, qr/^(?:(?!client:).)*\[id "13"\].*\[uri "\/short"\](?:(?!client:).)*$/m,
	'phase 5 in the thread pool');
like($errlog, qr/intervention could not be applied/, 'not applied - warning');
unlike($errlog, qr/could not post logging/, 'nothing logged inline');

# the requests to /slow/ are sent together, so their logging phases are
# posted while the only thread of their pool sleeps in phase 5 of the first
# one: at least one post is refused, and that request is logged on the event
# loop, with one response body phase

my @s = map { http_get("/slow/short?n=$_", start => 1) } 1 .. 3;
http_end($_) for @s;

my $log;
for (1 .. 100) {
	$log = $t->read_file('audit.log');
	my $c = () = $log =~ /\[id "13"\][^\n]*\[uri "\/slow\/short"\]/g;
	last if $c >= 3;
	select undef, undef, undef, 0.1;
}

for my $n (1 .. 3) {
	my ($rec) = grep { /n=$n / } split /-{3}\w+-{3}Z--/, $log;
	my $c = () = ($rec // '') =~ /\[id "15"\]/g;
	is($c, 1, "slow $n - response body phase once");
}

$errlog = $t->read_file('error.log');
like($errlog, qr/queue overflow/, 'slow - post refused');
like($errlog, qr/could not post logging to thread pool/, 'slow - logged inline');

###############################################################################

sub wait_for_file {
	my ($t, $name, $re) = @_;
	my $data = '';
	for (1 .. 50) {
		$data = $t->read_file($name);
		last if $data =~ $re;
		select undef, undef, undef, 0.1;
	}
	return $data;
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

	my $body = 'BAD BODY';

	while (my $client = $server->accept()) {
		$client->autoflush(1);

		my $headers = '';
		my $uri = '';

		while (<$client>) {
			$headers .= $_;
			last if (/^\x0d?\x0a?$/);
		}

		$uri = $1 if $headers =~ /^\S+\s+([^ ?]+)/i;

		print $client "HTTP/1.1 200 OK" . CRLF .
			"Content-Type: text/plain" . CRLF .
			"Connection: close" . CRLF;

		if ($uri eq '/complete') {
			print $client "Content-Length: " . length($body) . CRLF . CRLF .
				$body;

		} elsif ($uri eq '/nolastchunk') {
			print $client "Transfer-Encoding: chunked" . CRLF . CRLF .
				sprintf("%x", length($body)) . CRLF . $body . CRLF;

		} else {
			print $client "Content-Length: " . (length($body) + 1) . CRLF .
				CRLF . $body;
		}

		close $client;
	}
}

###############################################################################
