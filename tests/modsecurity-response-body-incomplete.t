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


# Tests for ModSecurity-nginx connector (response body phase for responses
# which do not reach their regular end).

###############################################################################

use warnings;
use strict;

use Test::More;
use IO::Select;
use IO::Socket::INET;
use Socket qw/ CRLF SOL_SOCKET SO_RCVBUF pack_sockaddr_in inet_aton /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy ssi auth_request/);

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
        modsecurity_rules '
            SecRuleEngine On
            SecResponseBodyAccess On
            SecResponseBodyLimitAction ProcessPartial
            SecRule RESPONSE_BODY "@contains BAD BODY" "id:15,phase:4,pass,log"
            SecRule REQUEST_URI "!@rx ^/(?:complete|large)$" "id:11,phase:4,deny,log,status:403,chain"
                SecRule RESPONSE_BODY "@contains BAD BODY" "t:none"
            SecRule REQUEST_METHOD "@streq HEAD" "id:14,phase:4,pass,log"
            SecRule REQUEST_URI "@rx ^/(?:ws|ws-postaction|authslow)$" "id:16,phase:4,pass,log"
            SecRule REQUEST_URI "@streq /ssi" "id:17,phase:4,pass,log"
            SecRule REQUEST_URI "@streq /ssi" "id:18,phase:4,pass,log,chain"
                SecRule RESPONSE_BODY "@contains HEAD FRAGMENT TAIL" "t:none"
            SecRule REQUEST_URI "@rx ." "id:12,phase:5,nolog"
            SecRule REQUEST_URI "@rx ." "id:13,phase:5,log"
            SecAuditEngine RelevantOnly
            SecAuditLogParts AFHZ
            SecAuditLog %%TESTDIR%%/audit.log
            SecAuditLogType Serial
            SecAuditLogStorageDir %%TESTDIR%%/
        ';

        location / {
            proxy_pass http://127.0.0.1:8081;
            proxy_http_version 1.1;
        }

        # post_action marks the request header only before the log phase
        location = /postaction {
            proxy_pass http://127.0.0.1:8081/short;
            proxy_http_version 1.1;
            post_action @post;
        }

        location @post {
            access_log %%TESTDIR%%/post.log;
            return 204;
        }

        # modsecurity_use_error_log of this location, not of @post
        location = /postaction-quiet {
            modsecurity_use_error_log off;
            proxy_pass http://127.0.0.1:8081/short;
            proxy_http_version 1.1;
            post_action @post;
        }

        # a post_action sets r->header_only, and one that answers itself
        # changes the status: neither may decide the response body phase
        location = /head-postaction {
            proxy_pass http://127.0.0.1:8081/short;
            proxy_http_version 1.1;
            post_action @post200;
        }

        location @post200 {
            access_log %%TESTDIR%%/post200.log;
            return 200 "x";
        }

        location = /ws-postaction {
            proxy_pass http://127.0.0.1:8081/ws;
            proxy_http_version 1.1;
            proxy_set_header Upgrade $http_upgrade;
            proxy_set_header Connection "upgrade";
            proxy_read_timeout 1s;
            post_action @post200;
        }

        # an upgraded connection that ends with a timeout
        location = /ws {
            proxy_pass http://127.0.0.1:8081;
            proxy_http_version 1.1;
            proxy_set_header Upgrade $http_upgrade;
            proxy_set_header Connection "upgrade";
            proxy_read_timeout 1s;
        }

        # the client goes away before the main response; the auth
        # subrequest has no ctx
        location /authslow {
            auth_request /auth;
            proxy_pass http://127.0.0.1:8081;
        }

        location = /auth {
            return 200;
        }

        # the logged subrequest finishes before the main response; it has
        # no ctx
        location = /ssi {
            ssi on;
            proxy_pass http://127.0.0.1:8081;
        }

        location = /fragment {
            log_subrequest on;
            return 200 "FRAGMENT";
        }
    }
}
EOF

$t->run_daemon(\&http_daemon);
$t->run()->waitforsocket('127.0.0.1:' . port(8081));
$t->plan(30);

###############################################################################

# /complete and /large end with the last buffer, /short and /nolastchunk are
# cut short by the upstream (/postaction too, with a post_action), /hangup
# by the client.  Rule 15 shows the response body phase; rule 11 denies the
# responses cut short, which can only be logged (for /complete and /large,
# a deny after the headers would make the body filter finalize the request
# with an alert)

foreach my $uri ('/complete', '/short', '/nolastchunk', '/postaction',
	'/large', '/hangup')
{
	get($uri, $uri eq '/hangup');

	# the only worker process has finalized the request above
	# by the time it answers the one sent later

	http_get('/');

	my $log = $t->read_file('audit.log');

	my $n = () = $log =~ /\[id "15"\].*\[uri "$uri"\]/g;
	is($n, 1, "$uri - response body phase");

	$n = () = $log =~ /\[id "13"\].*\[uri "$uri"\]/g;
	is($n, 1, "$uri - logging phase");
}

# the post_action has run

like($t->read_file('post.log'), qr/GET \/postaction /, 'post_action - run');

# the intervention found at log time cannot be applied any more

like($t->read_file('error.log'), qr/intervention could not be applied/,
	'not applied - warning');

# modsecurity_use_error_log off in the location that sent the response

get('/postaction-quiet');
http_get('/');
unlike($t->read_file('error.log'),
	qr/\[id "11"\].*\[uri "\/postaction-quiet"\]/,
	'not applied - modsecurity_use_error_log off');
like($t->read_file('audit.log'), qr/\[id "15"\].*\[uri "\/postaction-quiet"\]/,
	'not applied - modsecurity_use_error_log off - response body phase');

# the status logged is the one sent, not the one of the deny

my ($short) = grep { /\[uri "\/short"\]/ } split /-{3}\w+-{3}Z--/,
	$t->read_file('audit.log');
like($short, qr/-{3}\w+-{3}F--\s+HTTP\/1\.\d 200/, 'not applied - status logged');

# a response without a body has no response body phase

http_head('/head');
http_get('/');
like($t->read_file('audit.log'), qr/\[id "13"\].*\[uri "\/head"\]/, 'HEAD - logged');
unlike($t->read_file('audit.log'), qr/\[id "14"\]/, 'HEAD - no response body phase');

# nor has an upgraded connection that times out

http('GET /ws HTTP/1.1' . CRLF . 'Host: localhost' . CRLF
	. 'Upgrade: websocket' . CRLF . 'Connection: Upgrade' . CRLF . CRLF);
http_get('/');
like($t->read_file('audit.log'), qr/\[id "13"\].*\[uri "\/ws"\]/, 'upgrade - logged');
unlike($t->read_file('audit.log'), qr/\[id "16"\].*\[uri "\/ws"\]/,
	'upgrade - no response body phase');

# nor do they after a post_action, which sets r->header_only and, when it
# answers itself, changes the status

http_head('/head-postaction');
http_get('/');
like($t->read_file('post200.log'), qr/HEAD \/head-postaction /,
	'HEAD post_action - run');
unlike($t->read_file('audit.log'),
	qr/\[id "14"\].*\[uri "\/head-postaction"\]/,
	'HEAD post_action - no response body phase');

http('GET /ws-postaction HTTP/1.1' . CRLF . 'Host: localhost' . CRLF
	. 'Upgrade: websocket' . CRLF . 'Connection: Upgrade' . CRLF . CRLF);
http_get('/');
like($t->read_file('post200.log'), qr/GET \/ws-postaction /,
	'upgrade post_action - run');
unlike($t->read_file('audit.log'), qr/\[id "16"\].*\[uri "\/ws-postaction"\]/,
	'upgrade post_action - no response body phase');

# nor a request that sent no response

my $s = http('GET /authslow HTTP/1.0' . CRLF . 'Host: localhost' . CRLF . CRLF,
	start => 1);
select undef, undef, undef, 0.5;
$s->close();
http_get('/');
like($t->read_file('audit.log'), qr/\[id "13"\].*\[uri "\/authslow"\]/,
	'no response - logged');
unlike($t->read_file('audit.log'), qr/\[id "16"\].*\[uri "\/authslow"\]/,
	'no response - no response body phase');

# a subrequest logged before the end of the main response does not run
# the response body phase of the main request, which runs it once
# (rule 18 shows that it sees the whole body)

http_get('/ssi');
http_get('/');
like($t->read_file('audit.log'), qr/\[id "13"\].*\[uri "\/ssi"\]/, 'ssi - logged');
my $n = () = $t->read_file('audit.log') =~ /\[id "17"\]/g;
is($n, 1, 'ssi - response body phase once');
like($t->read_file('audit.log'), qr/\[id "18"\]/, 'ssi - whole body');

###############################################################################

# a small receive buffer keeps nginx from sending out a large response
# which is not being read

sub get {
	my ($uri, $hangup) = @_;

	my $s = IO::Socket::INET->new(Proto => 'tcp');
	$s->setsockopt(SOL_SOCKET, SO_RCVBUF, 4096);
	$s->connect(pack_sockaddr_in(port(8080), inet_aton('127.0.0.1')))
		or die "Can't connect to nginx: $!\n";

	$s->print("GET $uri HTTP/1.0" . CRLF . "Host: localhost" . CRLF . CRLF);

	my $buf = '';
	eval {
		local $SIG{ALRM} = sub { die "timeout\n" };
		alarm(8);
		while ($s->sysread($buf, 65536)) {
			last if $hangup && $buf =~ /BAD BODY/;
		}
		alarm(0);
	};
	alarm(0);

	$s->close();
}

# wait until nginx closes the upstream connection, at most $timeout seconds

sub wait_close {
	my ($client, $timeout) = @_;

	my $sel = IO::Select->new($client);
	my $buf;

	while ($sel->can_read($timeout)) {
		last unless $client->sysread($buf, 4096);
	}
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

		$uri = $1 if $headers =~ /^\S+\s+([^ ]+)\s+HTTP/i;

		if ($uri eq '/ws') {
			print $client "HTTP/1.1 101 Switching Protocols" . CRLF .
				"Upgrade: websocket" . CRLF .
				"Connection: Upgrade" . CRLF . CRLF;
			wait_close($client, 5);
			close $client;
			next;
		}

		if ($uri eq '/authslow') {
			wait_close($client, 5);
		}

		print $client "HTTP/1.1 200 OK" . CRLF .
			"Content-Type: " . ($uri eq '/ssi' ? 'text/html' : 'text/plain')
			. CRLF . "Connection: close" . CRLF;

		if ($uri eq '/complete') {
			print $client "Content-Length: " . length($body) . CRLF . CRLF .
				$body;

		} elsif ($uri eq '/short') {
			print $client "Content-Length: " . (length($body) + 1) . CRLF .
				CRLF . $body;

		} elsif ($uri eq '/nolastchunk') {
			print $client "Transfer-Encoding: chunked" . CRLF . CRLF .
				sprintf("%x", length($body)) . CRLF . $body . CRLF;

		} elsif ($uri eq '/large' || $uri eq '/hangup') {
			print $client "Content-Length: " . (length($body) + (16 << 20)) .
				CRLF . CRLF . $body;
			print $client ' ' x (1 << 20) for (1 .. 16);

		} elsif ($uri eq '/ssi') {
			my $page = 'HEAD <!--# include virtual="/fragment" --> TAIL';
			print $client "Content-Length: " . length($page) . CRLF . CRLF .
				$page;

		} else {
			print $client "Content-Length: 0" . CRLF . CRLF;
		}

		close $client;
	}
}

###############################################################################
