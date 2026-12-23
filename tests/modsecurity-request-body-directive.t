#!/usr/bin/perl

# Tests for ModSecurity-nginx connector (modsecurity_request_body directive).

###############################################################################

use warnings;
use strict;

use Test::More;
use IO::Select;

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

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecRequestBodyAccess On
            SecRule REQUEST_BODY "@rx BAD BODY" "id:11,phase:2,deny,log,status:403"
            SecRule ARGS:what "@streq badarg" "id:12,phase:2,deny,log,status:403"
            SecRule ARGS:what "@streq badarg" "id:13,phase:3,deny,log,status:418"
            SecRule REQUEST_HEADERS:Content-Type "^(?:application(?:/soap\\+|/)|text/)xml" "id:200000,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"
            SecRule REQUEST_HEADERS:Content-Type "^application/json" "id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
            SecRule REQBODY_ERROR "!@eq 0" "id:200002,phase:2,t:none,log,deny,status:400"
            SecRule MULTIPART_STRICT_ERROR "!@eq 0" "id:200003,phase:2,t:none,log,deny,status:400"
            SecRule MULTIPART_UNMATCHED_BOUNDARY "@eq 1" "id:200004,phase:2,t:none,log,deny,status:400"
            SecRule ARGS_GET:mark "@rx ^(\\w+)$" "id:20,phase:1,pass,capture,log,msg:\'mark-%{TX.1}-end\'"
        ';

        location /inspect {
            proxy_pass http://127.0.0.1:%%PORT_8081%%;
        }

        location /skip {
            modsecurity_request_body off;
            proxy_pass http://127.0.0.1:%%PORT_8081%%;
        }

        location /nobuffer {
            modsecurity_request_body off;
            proxy_request_buffering off;
            proxy_pass http://127.0.0.1:%%PORT_8081%%;
        }

        location /early {
            modsecurity_request_body off;
            proxy_request_buffering off;
            proxy_pass http://127.0.0.1:%%PORT_8081%%;
        }

        location /earlybuf {
            proxy_request_buffering off;
            proxy_pass http://127.0.0.1:%%PORT_8081%%;
        }

        location /redirect {
            modsecurity_request_body off;
            try_files /nonexistent @inspect;
        }

        location @inspect {
            proxy_pass http://127.0.0.1:%%PORT_8081%%;
        }

        location /redirectoff {
            modsecurity_request_body off;
            try_files /nonexistent @skip;
        }

        location @skip {
            modsecurity_request_body off;
            proxy_pass http://127.0.0.1:%%PORT_8081%%;
        }

        location /ontooff {
            try_files /nonexistent @skip;
        }

        # the body was read, and sent to a backend, before the redirect

        location /fallback {
            modsecurity_request_body off;
            client_body_buffer_size 1k;
            proxy_intercept_errors on;
            error_page 404 = @inspect;
            proxy_pass http://127.0.0.1:%%PORT_8081%%/notfound;
        }

        location /accel {
            modsecurity_request_body off;
            proxy_pass http://127.0.0.1:%%PORT_8081%%/accelto;
        }

        location /accelnobuffer {
            modsecurity_request_body off;
            proxy_request_buffering off;
            proxy_pass http://127.0.0.1:%%PORT_8081%%/accelto;
        }

        location /static {
        }

        # nothing listens there: the part of the body already read is left

        location /nobufferdown {
            modsecurity_request_body off;
            proxy_request_buffering off;
            error_page 502 = /static/file;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }

        location /errorpage {
            modsecurity_request_body off;
            error_page 403 /denied;
            proxy_pass http://127.0.0.1:%%PORT_8081%%;
        }

        location /limiterror {
            modsecurity_rules '
                SecRequestBodyLimit 16
                SecRequestBodyLimitAction Reject
            ';
            error_page 403 /denied;
            proxy_pass http://127.0.0.1:%%PORT_8081%%;
        }

        location /denied {
            proxy_pass http://127.0.0.1:%%PORT_8081%%;
        }

        location /skipxml {
            modsecurity_request_body off;
            modsecurity_rules 'SecRuleRemoveById 200000';
            proxy_pass http://127.0.0.1:%%PORT_8081%%;
        }

        location /parent {
            modsecurity_request_body off;

            location /parent/child {
                proxy_pass http://127.0.0.1:%%PORT_8081%%;
            }

            location /parent/on {
                modsecurity_request_body on;
                proxy_pass http://127.0.0.1:%%PORT_8081%%;
            }
        }
    }
}

EOF

mkdir($t->testdir() . '/static');
$t->write_file('static/file', 'STATIC-OK');

$t->run_daemon(\&http_daemon);
$t->run()->waitforsocket('127.0.0.1:' . port(8081));
$t->plan(38);

###############################################################################

like(http_post('/inspect', 'GOOD BODY'), qr/LEN=9/, 'default: good body passes');
like(http_post('/inspect', 'VERY BAD BODY'), qr/^HTTP.*403/, 'default: bad body blocked');
like(http_post('/skip', 'VERY BAD BODY'), qr/LEN=13/, 'off: body not inspected, upstream gets it');
like(http_post('/skip?what=badarg', 'GOOD BODY'), qr/^HTTP.*403/, 'off: phase 2 still runs on ARGS');
like(http_get('/skip'), qr/LEN=0/, 'off: GET without body works');
like(http_post('/nobuffer', 'VERY BAD BODY'), qr/LEN=13/, 'off + proxy_request_buffering off: full body reaches upstream');
like(http_post('/parent/child', 'VERY BAD BODY'), qr/LEN=13/, 'off inherited by nested location');
like(http_post('/parent/on', 'VERY BAD BODY'), qr/^HTTP.*403/, 'on overrides inherited off');
like(http_post('/parent/on', 'GOOD BODY'), qr/LEN=9/, 'on overrides inherited off, good body passes');

like(http_post('/inspect?what=badarg', 'GOOD BODY'), qr/^HTTP.*403/,
	'on: phase 2 deny skips response phase');
like(http_post('/redirect', 'VERY BAD BODY'), qr/^HTTP.*403/,
	'off redirected to on: body inspected');
like(http_post('/redirect?mark=post', 'GOOD BODY'), qr/LEN=9/,
	'off redirected to on: good body passes');
like(http_post_chunked('/redirect', 'VERY BAD BODY'), qr/^HTTP.*403/,
	'off redirected to on: chunked body inspected');
like(http_get('/redirect?mark=get'), qr/LEN=0/,
	'off redirected to on: GET without body works');
like(http_post('/redirectoff?mark=off', 'VERY BAD BODY'), qr/LEN=13/,
	'off redirected to off: body not inspected');
like(http_post('/ontooff', 'VERY BAD BODY'), qr/^HTTP.*403/,
	'on redirected to off: body inspected before the redirect');
like(http_post('/errorpage?what=badarg', 'VERY BAD BODY'),
	qr/^HTTP.*403.*TEST-OK/s, 'off: phase 2 deny with error_page');
like(http_post_split('/limiterror?what=badarg', 'x' x 32, 'x' x 32),
	qr/^HTTP.*403.*TEST-OK/s, 'body limit reject between buffers with error_page');

# the location with "off" has read the body before the redirect

like(http_post('/fallback', 'VERY BAD BODY'), qr/^HTTP.*403/,
	'off redirected to on by the backend: body inspected');
like(http_post('/fallback', ('x' x 5000) . 'VERY BAD BODY'),
	qr/^HTTP.*403/,
	'off redirected to on by the backend: body in a file inspected');
like(http_post('/fallback', 'x' x 5000), qr/LEN=5000/,
	'off redirected to on by the backend: good body passes');
like(http_post('/accel', 'VERY BAD BODY'), qr/^HTTP.*403/,
	'off, X-Accel-Redirect to on: body inspected');
like(http_post('/accel', 'GOOD BODY'), qr/STATIC-OK/,
	'off, X-Accel-Redirect to on: good body passes');

my $mp = "--XyZ\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n"
	. "VERY BAD BODY\r\n--XyZ--\r\n";
my $mplen = length($mp);

like(http_post('/inspect', '{"a":', 'application/json'),
	qr/^HTTP.*400/, 'on: invalid JSON rejected');
like(http_post('/skip', '{"a":"VERY BAD BODY"}', 'application/json'),
	qr/LEN=21/, 'off: JSON body passes');
like(http_post('/inspect', $mp, 'multipart/form-data; boundary=XyZ'),
	qr/^HTTP.*403/, 'on: multipart body inspected');
like(http_post('/skip', $mp, 'multipart/form-data; boundary=XyZ'),
	qr/LEN=$mplen/, 'off: multipart body passes');
like(http_post('/inspect', '<a>', 'text/xml'),
	qr/^HTTP.*400/, 'on: invalid XML rejected');
like(http_post('/skipxml', '<a>VERY BAD BODY</a>', 'text/xml'),
	qr/LEN=20/, 'off: XML body passes without XML processor');

# the upstream must see the beginning of the request body before the client
# has sent all of it, otherwise the body is still being buffered by nginx

my $s = http_post_delayed('/early', 'VERY BAD BODY', 6);
like(http_read($s, 5), qr/EARLY LEN=6/,
	'off + proxy_request_buffering off: partial body streamed to upstream');
http_post_finish($s, 'VERY BAD BODY', 6);

$s = http_post_delayed('/earlybuf', 'VERY BAD BODY', 6);
is(http_read($s, 3), '',
	'on + proxy_request_buffering off: nothing sent upstream before the body is complete');
http_post_finish($s, 'VERY BAD BODY', 6);
like(http_read($s, 5), qr/^HTTP.*403/,
	'on + proxy_request_buffering off: complete body still inspected');

# all of the body was streamed to the backend: nothing is left to inspect

$s = http_post_delayed('/accelnobuffer?mark=stream', 'VERY BAD BODY', 6);
select undef, undef, undef, 0.5;
http_post_finish($s, 'VERY BAD BODY', 6);
like(http_read($s, 5), qr/STATIC-OK/,
	'off + unbuffered, X-Accel-Redirect to on: body is gone');

# only a part of the body was read, and none of it sent

$s = http_post_delayed('/nobufferdown', 'VERY BAD BODY AND MORE', 13);
like(http_read($s, 5), qr/^HTTP.*403/,
	'off + unbuffered, backend down: the part that was read is inspected');

$t->stop();

is(marks($t, 'post'), 2, 'off redirected to on: a new transaction');
is(marks($t, 'get'), 1, 'off redirected to on: same transaction without a body');
is(marks($t, 'off'), 1, 'off redirected to off: same transaction');
is(marks($t, 'stream'), 1, 'off + unbuffered: same transaction, no body left');

###############################################################################

sub http_post_split {
	my ($uri, $first, $rest) = @_;

	return http(<<EOF . $first, sleep => 0.2, body => $rest);
POST $uri HTTP/1.0
Host: localhost
Content-Type: application/x-www-form-urlencoded
Content-Length: @{[ length($first . $rest) ]}

EOF
}

sub http_post {
	my ($url, $body, $type) = @_;
	my $len = length($body);
	$type = 'application/x-www-form-urlencoded' unless defined $type;
	return http(<<EOF);
POST $url HTTP/1.0
Host: localhost
Content-Type: $type
Content-Length: $len

$body
EOF
}

sub http_post_chunked {
	my ($url, $body) = @_;
	my $len = sprintf('%x', length($body));
	return http(<<EOF . "$len\r\n$body\r\n0\r\n\r\n");
POST $url HTTP/1.1
Host: localhost
Connection: close
Content-Type: application/x-www-form-urlencoded
Transfer-Encoding: chunked

EOF
}

sub marks {
	my ($t, $mark) = @_;
	my @lines = $t->read_file('error.log') =~ /msg "mark-$mark-end"/g;
	return scalar @lines;
}

sub http_post_delayed {
	my ($url, $body, $sent) = @_;
	my $len = length($body);
	return http(<<EOF . substr($body, 0, $sent), start => 1);
POST $url HTTP/1.1
Host: localhost
Connection: close
Content-Type: application/x-www-form-urlencoded
Content-Length: $len

EOF
}

sub http_post_finish {
	my ($s, $body, $sent) = @_;

	local $SIG{PIPE} = 'IGNORE';

	eval {
		log_out(substr($body, $sent));
		$s->print(substr($body, $sent));
	};
}

sub http_read {
	my ($s, $timeout) = @_;
	my $reply = '';
	my $select = IO::Select->new($s);

	while ($select->can_read($timeout)) {
		my $buf = '';
		my $n = $s->sysread($buf, 1024);
		last if (!defined $n || $n == 0);
		$reply .= $buf;
	}

	log_in($reply);
	return $reply;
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

		my $select = IO::Select->new($client);
		my $buf = '';

		# the whole request is read with sysread(), so that no part of
		# it is left in a buffer where select() cannot see it

		while ($buf !~ /\x0d?\x0a\x0d?\x0a/) {
			last unless $select->can_read(5);
			my $chunk = '';
			my $n = $client->sysread($chunk, 1024);
			last if (!defined $n || $n == 0);
			$buf .= $chunk;
		}

		my ($headers, $body) = split(/\x0d?\x0a\x0d?\x0a/, $buf, 2);
		$headers = '' unless defined $headers;
		$body = '' unless defined $body;

		my $uri = '';
		my $len = 0;

		$uri = $1 if $headers =~ /^\S+\s+([^ ]+)\s+HTTP/i;
		$len = $1 if $headers =~ /Content-Length:\s*(\d+)/i;

		# /early answers with the part of the request body that nginx
		# has already forwarded, the other locations wait for all of it

		my $timeout = ($uri =~ m!^/early!) ? 1 : 5;

		while (length($body) < $len && $select->can_read($timeout)) {
			my $chunk = '';
			my $n = $client->sysread($chunk, $len - length($body));
			last if (!defined $n || $n == 0);
			$body .= $chunk;
		}

		my $got = length($body);

		if ($uri =~ m!^/early!) {
			print $client <<"EOF";
HTTP/1.1 200 OK
Connection: close

EARLY LEN=$got
EOF
		} elsif ($uri =~ m!^/notfound!) {
			print $client <<"EOF";
HTTP/1.1 404 Not Found
Connection: close

EOF
		} elsif ($uri =~ m!^/accelto!) {
			print $client <<"EOF";
HTTP/1.1 200 OK
X-Accel-Redirect: /static/file
Connection: close

EOF
		} else {
			print $client <<"EOF";
HTTP/1.1 200 OK
Connection: close

TEST-OK LEN=$got
EOF
		}

		close $client;
	}
}

###############################################################################
