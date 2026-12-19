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

# Tests for ModSecurity module: nginx runs the phases again for a request
# that the module has denied, through an error_page to a named location or
# a post_action.  The request is denied again there and does not reach a
# backend; a "return" in the named location still answers, and
# "modsecurity off" there passes the request on as before.  The request is
# also denied again in every location it is sent on to from there, and in a
# named location that inherits "modsecurity off" from the server level:
# only "modsecurity off" in the location itself passes it on.  An
# error_page to a URI still serves the error page, but without the body of
# the request, read or not, unless its location goes on to a named
# location.

###############################################################################

use warnings;
use strict;

use Test::More;
use Socket qw/ CRLF /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

use IO::Select;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy rewrite/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    lingering_timeout 1s;
    client_body_buffer_size 1k;

    modsecurity on;
    modsecurity_rules '
        SecRuleEngine On
        SecRequestBodyAccess On
        SecRule ARGS_GET "@contains phase1" "id:1,phase:1,deny,status:403,log"
        SecRule REQUEST_HEADERS:User-Agent "@streq badbot" "id:2,phase:1,deny,status:403,log"
        SecRule ARGS "@contains attack" "id:3,phase:2,deny,status:403,log"
        SecRule REQUEST_BODY "@contains attack" "id:4,phase:2,deny,status:403,log"
        SecRule RESPONSE_HEADERS:X-Leak "@streq yes" "id:5,phase:3,deny,status:403,log"
    ';

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        root %%TESTDIR%%/html;

        # error_page to a named location that proxies

        location /named/ {
            error_page 403 = @app;
        }

        location @app {
            proxy_pass http://127.0.0.1:8081;
        }

        # error_page to a URI that proxies

        location /uri/ {
            # nginx caches the value of $content_length for the request
            set $cl $content_length;
            error_page 403 /error;
        }

        location = /error {
            proxy_set_header X-CL "cl=$content_length";
            proxy_set_header X-File "file=$request_body_file";
            proxy_pass http://127.0.0.1:8081;
        }

        # error_page to a URI whose location goes on to a named location

        location /uri-named/ {
            error_page 403 /error-named;
        }

        location = /error-named {
            try_files /no-such-file @app;
        }

        # a named location with rules of its own in DetectionOnly mode

        location /detect/ {
            error_page 403 = @detect;
        }

        location @detect {
            modsecurity_rules 'SecRuleEngine DetectionOnly';
            proxy_pass http://127.0.0.1:8081;
        }

        # a named location that answers itself

        location /return/ {
            error_page 403 = @return;
        }

        location @return {
            return 200 "custom block page";
        }

        # opt-out: no ModSecurity in the named location

        location /off/ {
            error_page 403 = @off;
        }

        location @off {
            modsecurity off;
            proxy_pass http://127.0.0.1:8081;
        }

        # "modsecurity off" in the named location, which sends the request
        # on to a location where it is on

        location /off-try/ {
            error_page 403 = @off-try;
        }

        location @off-try {
            modsecurity off;
            try_files /no-such-file /to-backend;
        }

        location /off-rewrite/ {
            error_page 403 = @off-rewrite;
        }

        location @off-rewrite {
            modsecurity off;
            rewrite ^ /to-backend last;
        }

        # ... a static page of its own

        location /off-page/ {
            error_page 403 = @off-page;
        }

        location @off-page {
            modsecurity off;
            try_files /403.html =404;
        }

        # ... a location with "modsecurity off" of its own, or of the
        # location that encloses it

        location /off-off/ {
            error_page 403 = @off-off;
        }

        location @off-off {
            modsecurity off;
            try_files /no-such-file /backend-off;
        }

        location = /backend-off {
            modsecurity off;
            proxy_pass http://127.0.0.1:8081;
        }

        location /off-nested/ {
            error_page 403 = @off-nested;
        }

        location @off-nested {
            modsecurity off;
            rewrite ^ /outer-off/inner last;
        }

        location /outer-off/ {
            modsecurity off;

            location /outer-off/inner {
                proxy_pass http://127.0.0.1:8081;
            }
        }

        # error_page to a URI with "modsecurity off": the body still does
        # not go with it

        location /uri-off/ {
            error_page 403 /error-off;
        }

        location = /error-off {
            modsecurity off;
            proxy_pass http://127.0.0.1:8081;
        }

        # the named location sends the request on with rewrite

        location /rewrite/ {
            error_page 403 = @rewrite;
        }

        location @rewrite {
            rewrite ^ /to-backend last;
        }

        location = /to-backend {
            proxy_pass http://127.0.0.1:8081;
        }

        # "if" in the named location takes the request into the if block
        # before the access phase

        location /if/ {
            error_page 403 = @if;
        }

        location @if {
            if ($request_method) {
                proxy_pass http://127.0.0.1:8081;
            }
        }

        # a static error page for a URI

        location /static-uri/ {
            error_page 403 /403.html;
        }

        # a phase 3 deny of a proxied response

        location /phase3/ {
            error_page 403 = @app;
            proxy_pass http://127.0.0.1:8081;
        }

        # post_action after a location that inspects and denies

        location /pa-deny/ {
            post_action @pa;
        }

        location @pa {
            proxy_pass http://127.0.0.1:8081;
        }

        # post_action after a location that does not inspect

        location /pa-return/ {
            post_action @pa;
            return 302 http://example.com/;
        }

        location /pa-uri/ {
            post_action /pa-target;
            return 302 http://example.com/;
        }

        location = /pa-target {
            proxy_pass http://127.0.0.1:8081;
        }

        # post_action to a URI after a location that inspects and denies

        location /pa-deny-uri/ {
            post_action /pa-target;
        }

        # opt-out for post_action

        location /pa-off/ {
            post_action @pa-off;
        }

        location @pa-off {
            modsecurity off;
            proxy_pass http://127.0.0.1:8081;
        }
    }

    # post_action inherited by its own target: nginx runs it up to ten times

    server {
        listen       127.0.0.1:8082;
        server_name  localhost;

        post_action @inherited;

        location / {
            return 302 http://example.com/;
        }

        location @inherited {
            proxy_pass http://127.0.0.1:8081;
        }
    }

    # "modsecurity off" at the server level, "modsecurity on" only in the
    # location that ends the request: the named, post_action or error_page
    # location inherits "off"

    server {
        listen       127.0.0.1:8084;
        server_name  localhost;

        modsecurity off;

        location /on/ {
            modsecurity on;
            error_page 403 = @inherited-off;
        }

        location @inherited-off {
            proxy_pass http://127.0.0.1:8081;
        }

        location /on-pa/ {
            modsecurity on;
            post_action @inherited-off;
        }

        location /on-uri/ {
            modsecurity on;
            error_page 403 /error-inherited-off;
        }

        location = /error-inherited-off {
            proxy_pass http://127.0.0.1:8081;
        }
    }

    # recursive_error_pages

    server {
        listen       127.0.0.1:8083;
        server_name  localhost;

        root %%TESTDIR%%/html;

        recursive_error_pages on;
        error_page 403 = @app;

        location @app {
            proxy_pass http://127.0.0.1:8081;
        }
    }
}

EOF

mkdir($t->testdir() . '/html');
for my $dir (qw/named uri uri-named detect return off rewrite if static-uri
	pa-deny pa-deny-uri pa-off off-try off-rewrite off-page off-off off-nested
	uri-off/)
{
	mkdir($t->testdir() . "/html/$dir");
	$t->write_file("html/$dir/page", "static page\n");
}
$t->write_file('html/page', "static page\n");
$t->write_file('html/403.html', "custom static 403\n");

$t->run_daemon(\&backend, $t->testdir() . '/backend.log');
$t->run()->waitforsocket('127.0.0.1:' . port(8081))
	or die "backend did not start";

$t->plan(65);

###############################################################################

# error_page to a named location: denied in phase 1 or 2, the request does
# not reach the backend, whatever its body

like(http_get('/named/page'), qr/static page/, 'named: allowed request');

my $r = http_get('/named/page?x=phase1');
like($r, qr/^HTTP\/1\.1 403 /, 'named, phase 1: denied');
unlike($r, qr/GOT:/, 'named, phase 1: not proxied');

$r = post('/named/page', 'p=named-p1-body', ua => 'badbot');
ok($r =~ /^HTTP\/1\.1 403 / && $r !~ /GOT:/, 'named, phase 1, body: not proxied');

$r = post('/named/page', 'p=named-p1-late', ua => 'badbot', late => 1);
ok($r =~ /^HTTP\/1\.1 403 / && $r !~ /GOT:/,
	'named, phase 1, body sent later: not proxied');

$r = post('/named/page', 'p=named-p1-chunked', ua => 'badbot', chunked => 1);
ok($r =~ /^HTTP\/1\.1 403 / && $r !~ /GOT:/,
	'named, phase 1, chunked body: not proxied');

$r = post('/named/page', 'p=attack-named-p2');
like($r, qr/^HTTP\/1\.1 403 /, 'named, phase 2: denied');
unlike($r, qr/GOT:/, 'named, phase 2: not proxied');

$r = post('/named/page', 'p=attack-named-p2-chunked', chunked => 1);
ok($r =~ /^HTTP\/1\.1 403 / && $r !~ /GOT:/,
	'named, phase 2, chunked body: not proxied');

# the named location sends the request on before the access phase

$r = http_get('/rewrite/page?x=attack');
ok($r =~ /^HTTP\/1\.1 403 / && $r !~ /GOT:/, 'named, rewrite: not proxied');

# "if" in the named location: the request is marked before the if block
# takes it out of the named location

$r = http_get('/if/page?x=phase1');
ok($r =~ /^HTTP\/1\.1 403 / && $r !~ /GOT:/, 'named, if: not proxied');

# a phase 3 deny: the response is not fetched again, uninspected

like(http_get('/phase3/ok'), qr/GOT:/, 'phase 3: allowed response');

$r = http_get('/phase3/leak');
ok($r =~ /^HTTP\/1\.1 403 / && $r !~ /GOT:/, 'phase 3: not fetched again');

# the status comes from the location that ended the request: rules of the
# named location in DetectionOnly mode do not let it through

$r = http_get('/detect/page?x=phase1');
ok($r =~ /^HTTP\/1\.1 403 / && $r !~ /GOT:/, 'named, DetectionOnly: not proxied');

# a named location that answers itself, and the opt-out

like(http_get('/return/page?x=phase1'), qr/custom block page/,
	'named, return: answers');
like(http_get('/off/page?x=phase1'), qr/GOT:\nGET \/off\/page\?x=phase1 /,
	'named, modsecurity off: proxied');

# "modsecurity off" in the named location, which sends the request on:
# denied again in the location it gets to, unless that has
# "modsecurity off" of its own (or of the location that encloses it)

$r = post('/off-try/page', 'p=attack-off-try');
ok($r =~ /^HTTP\/1\.1 403 / && $r !~ /GOT:/,
	'named, modsecurity off, try_files on: not proxied');

$r = http_get('/off-try/page?x=phase1');
ok($r =~ /^HTTP\/1\.1 403 / && $r !~ /GOT:/,
	'named, modsecurity off, try_files on, phase 1: not proxied');

$r = post('/off-rewrite/page', 'p=attack-off-rewrite');
ok($r =~ /^HTTP\/1\.1 403 / && $r !~ /GOT:/,
	'named, modsecurity off, rewrite on: not proxied');

like(http_get('/off-page/page?x=phase1'), qr/custom static 403/,
	'named, modsecurity off, static page: served');

like(post('/off-off/page', 'p=attack-off-off'),
	qr/GOT:\nPOST \/backend-off .*attack-off-off/s,
	'named, modsecurity off, try_files off: proxied');

like(http_get('/off-nested/page?x=phase1'),
	qr/GOT:\nGET \/outer-off\/inner\?x=phase1 /,
	'named, modsecurity off, enclosing location off: proxied');

# "modsecurity off" inherited from the server level does not count

$r = http_get('/on/page?x=phase1', socket => sock(8084));
ok($r =~ /^HTTP\/1\.1 403 / && $r !~ /GOT:/,
	'named, modsecurity off inherited: not proxied');

$r = post('/on/page', 'p=attack-inherited-p2', port => 8084);
ok($r =~ /^HTTP\/1\.1 403 / && $r !~ /GOT:/,
	'named, modsecurity off inherited, phase 2: not proxied');

$r = post('/on-uri/page', 'p=on-uri-p2-attack', port => 8084);
like($r, qr/GOT:\nGET \/error-inherited-off /,
	'uri, modsecurity off inherited, phase 2: error page served');
ok(clean($r, qr/on-uri-p2-attack|Content-Length: [1-9]/i),
	'uri, modsecurity off inherited, phase 2: no body');

$r = post('/on-uri/page', 'p=on-uri-p1-body', ua => 'badbot', port => 8084);
ok(clean($r, qr/on-uri-p1-body|Content-Length: [1-9]/i),
	'uri, modsecurity off inherited, phase 1: no body');

# recursive_error_pages: denied again at once, no redirection cycle

$r = http_get('/page?x=phase1', socket => sock(8083));
ok($r =~ /^HTTP\/1\.1 403 / && $r !~ /GOT:/, 'recursive: not proxied');

# error_page to a URI: the error page is served, but the body of a request
# denied in phase 1 was never inspected and does not go with it

$r = post('/uri/page', 'p=uri-p1-body', ua => 'badbot');
like($r, qr/GOT:\nGET \/error /, 'uri, phase 1: error page served');
ok(clean($r, qr/uri-p1-body|Content-Length: [1-9]/i), 'uri, phase 1: no body');
like($r, qr/^X-CL: cl=$/m, 'uri, phase 1: no length in $content_length');

$r = post('/uri/page', 'p=uri-p1-late', ua => 'badbot', late => 1);
ok(clean($r, qr/uri-p1-late|Content-Length: [1-9]/i),
	'uri, phase 1, body sent later: no body');

$r = post('/uri/page', 'p=uri-p1-chunked', ua => 'badbot', chunked => 1);
ok(clean($r, qr/uri-p1-chunked|Content-Length: [1-9]|Transfer-Encoding/i),
	'uri, phase 1, chunked body: no body');

$r = post('/uri/page', 'p=uri-p1-continue', ua => 'badbot', expect => 1);
ok($r =~ /GOT:/ && $r !~ /100 Continue/, 'uri, phase 1: no 100 Continue');

$r = http_get('/uri/page?x=phase1');
like($r, qr/GOT:\nGET \/error /, 'uri, phase 1, no body: error page served');

# the location of the error page URI goes on to a named location: the
# request is ended again there, and nginx answers with its own page

$r = http_get('/uri-named/page?x=phase1');
ok($r =~ /^HTTP\/1\.1 403 / && $r !~ /GOT:/,
	'uri to a named location: not proxied');

# a request without a body keeps its connection

$r = http("GET /static-uri/page?x=phase1 HTTP/1.1" . CRLF
	. "Host: localhost" . CRLF . CRLF
	. "GET /static-uri/page HTTP/1.1" . CRLF
	. "Host: localhost" . CRLF
	. "Connection: close" . CRLF . CRLF);
like($r, qr/^HTTP\/1\.1 403 .*custom static 403.*HTTP\/1\.1 200 .*static page/s,
	'uri, phase 1, no body: connection kept');

# the body of a request denied in phase 2 was inspected, but does not go
# with the error page either

$r = post('/uri/page', 'p=attack-uri-p2');
like($r, qr/GOT:\nGET \/error /, 'uri, phase 2: error page served');
ok(clean($r, qr/attack-uri-p2|Content-Length: [1-9]/i), 'uri, phase 2: no body');
like($r, qr/^X-CL: cl=0$/m, 'uri, phase 2: no length in $content_length');

$r = post('/uri/page', 'p=attack-uri-p2-chunked', chunked => 1);
ok(clean($r, qr/attack-uri-p2-chunked|Content-Length: [1-9]|Transfer-Encoding/i),
	'uri, phase 2, chunked body: no body');

$r = post('/uri/page', 'p=attack-uri-p2-file&q=' . ('x' x 4096));
like($r, qr/GOT:\nGET \/error /, 'uri, phase 2, body in a file: error page served');
ok(clean($r, qr/attack-uri-p2-file|xxxx|Content-Length: [1-9]/i),
	'uri, phase 2, body in a file: no body');
like($r, qr/^X-File: file=$/m, 'uri, phase 2, body in a file: no $request_body_file');

# ... nor where ModSecurity is off

$r = post('/uri-off/page', 'p=attack-uri-off-p2');
like($r, qr/GOT:\nGET \/error-off /, 'uri, modsecurity off, phase 2: error page served');
ok(clean($r, qr/attack-uri-off-p2|Content-Length: [1-9]/i),
	'uri, modsecurity off, phase 2: no body');

$r = post('/uri-off/page', 'p=uri-off-p1-body', ua => 'badbot');
ok(clean($r, qr/uri-off-p1-body|Content-Length: [1-9]/i),
	'uri, modsecurity off, phase 1: no body');

# post_action: neither after a location that denied the request, nor after
# one that did not inspect it and where the rules deny it now

like(http_get('/pa-deny/page?x=phase1&m=pa-deny-p1'), qr/^HTTP\/1\.1 403 /,
	'post_action after a deny, phase 1: denied');
like(post('/pa-deny/page', 'p=attack&m=pa-deny-p2'), qr/^HTTP\/1\.1 403 /,
	'post_action after a deny, phase 2: denied');
like(http_get('/pa-return/x?x=phase1&m=pa-return-p1'), qr/^HTTP\/1\.1 302 /,
	'post_action after return, phase 1: redirected');
http_get('/pa-return/x?x=attack&m=pa-return-p2');
http(<<EOF);
GET /pa-uri/x?m=pa-uri HTTP/1.0
Host: localhost
User-Agent: badbot
X-Marker: pa-uri-p1

EOF
# post_action to a URI drops the arguments: the marker is in a header

like(http(<<EOF), qr/^HTTP\/1\.1 403 /, 'post_action to a URI after a deny: denied');
GET /pa-deny-uri/page?x=phase1 HTTP/1.0
Host: localhost
X-Marker: pa-deny-uri-p1

EOF
http(<<EOF);
GET /pa-deny-uri/page HTTP/1.0
Host: localhost
X-Marker: pa-deny-uri-allowed

EOF
http_get('/pa-off/page?x=phase1&m=pa-off');
http_get('/pa-return/x?m=pa-allowed');

http_get('/on-pa/page?x=phase1&m=pa-inherited-off', socket => sock(8084));
http_get('/x?x=phase1&m=pa-inherited', socket => sock(8082));
http_get('/x?m=pa-inherited-ok', socket => sock(8082));

$t->stop();

my $log = $t->read_file('backend.log');

unlike($log, qr/pa-deny-p1/, 'post_action after a deny, phase 1: not proxied');
unlike($log, qr/pa-deny-p2/, 'post_action after a deny, phase 2: not proxied');
unlike($log, qr/pa-return-p1/, 'post_action after return, phase 1: not proxied');
unlike($log, qr/pa-return-p2/, 'post_action after return, phase 2: not proxied');
unlike($log, qr/pa-uri-p1/, 'post_action to a URI: not proxied');
unlike($log, qr/pa-deny-uri-p1/,
	'post_action to a URI after a deny: not proxied');
like($log, qr/pa-deny-uri-allowed/, 'post_action to a URI, allowed: proxied');
like($log, qr/pa-off/, 'post_action, modsecurity off: proxied');
like($log, qr/pa-allowed/, 'post_action, allowed: proxied');
unlike($log, qr/m=pa-inherited /, 'post_action inherited: never proxied');
like($log, qr/pa-inherited-ok/, 'post_action inherited, allowed: proxied');
unlike($log, qr/pa-inherited-off/,
	'post_action, modsecurity off inherited: not proxied');

unlike($log, qr/named-p1|uri-p1|uri-off-p1|on-uri-p1/,
	'no body denied in phase 1 proxied');
unlike($log, qr/attack-(named|uri|inherited|off-try|off-rewrite)|on-uri-p2/,
	'no body denied in phase 2 proxied, but with modsecurity off of its own');

###############################################################################

sub sock {
	my ($port) = @_;
	return IO::Socket::INET->new('127.0.0.1:' . port($port));
}

# the part of the response after the backend's "GOT:" has none of $bad

sub clean {
	my ($r, $bad) = @_;
	return $r =~ /GOT:\n(.*)/s && $1 !~ $bad;
}

sub post {
	my ($uri, $body, %extra) = @_;

	my $head = "POST $uri HTTP/1.1" . CRLF
		. 'Host: localhost' . CRLF
		. 'Connection: close' . CRLF
		. 'Content-Type: application/x-www-form-urlencoded' . CRLF;
	$head .= 'User-Agent: ' . $extra{ua} . CRLF if $extra{ua};
	$head .= 'Expect: 100-continue' . CRLF if $extra{expect};

	if ($extra{chunked}) {
		$head .= 'Transfer-Encoding: chunked' . CRLF . CRLF;
		$body = sprintf("%x", length $body) . CRLF . $body . CRLF
			. '0' . CRLF . CRLF;
	} else {
		$head .= 'Content-Length: ' . length($body) . CRLF . CRLF;
	}

	return http($head . $body,
		$extra{port} ? (socket => sock($extra{port})) : ())
		unless $extra{late} || $extra{expect};

	my $s = IO::Socket::INET->new('127.0.0.1:' . port($extra{port} || 8080));
	$s->print($head);
	select undef, undef, undef, 0.3;
	return http($body, socket => $s);
}

# echoes the request it gets, and logs it

sub backend {
	my ($logfile) = @_;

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

		my $req = '';
		my $sel = IO::Select->new($client);

		while ($req !~ /\x0d\x0a\x0d\x0a/ && $sel->can_read(1)) {
			last unless sysread($client, my $buf, 65536);
			$req .= $buf;
		}

		my ($len) = $req =~ /^Content-Length: (\d+)/mi;
		my ($head) = $req =~ /^(.*?\x0d\x0a\x0d\x0a)/s;

		while (defined $len && defined $head
			&& length($req) < length($head) + $len
			&& $sel->can_read(1))
		{
			last unless sysread($client, my $buf, 65536);
			$req .= $buf;
		}

		$req =~ s/\r//g;

		open my $fh, '>>', $logfile or die "Can't open $logfile: $!\n";
		print $fh "$req\n";
		close $fh;

		my $leak = $req =~ /^GET \/phase3\/leak/ ? "X-Leak: yes\r\n" : '';

		print $client "HTTP/1.1 200 OK\r\nConnection: close\r\n$leak\r\n"
			. "GOT:\n$req";
		close $client;
	}
}

###############################################################################
