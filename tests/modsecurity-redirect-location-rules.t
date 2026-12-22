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


# Tests for ModSecurity module: a request that an internal redirect (try_files,
# index, X-Accel-Redirect) takes into a location with rules of its own must be
# inspected with the rules of that location.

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

my $t = Test::Nginx->new()->has(qw/http proxy auth_request/);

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
            SecAuditEngine RelevantOnly
            SecAuditLogParts ABHZ
            SecAuditLogType Serial
            SecAuditLog %%TESTDIR%%/audit.log
            SecRule ARGS:once "@streq 1" "id:11,phase:1,pass,log,msg:redirect-once"
        ';

        location / {
            modsecurity_rules '
                SecRule ARGS:audit "@streq 1" "id:12,phase:1,pass,log,auditlog"
            ';
            root %%TESTDIR%%;
            index index.php;
            try_files $uri $uri/ /index.php?$args;
        }

        # the access phase subrequest's response goes through the header
        # filter before try_files
        location /auth/ {
            root %%TESTDIR%%;
            auth_request /authok;
            try_files $uri /index.php?$args;
        }

        location = /authok {
            proxy_pass http://127.0.0.1:8081/;
        }

        # error_page to a named location with rules of its own
        location /ep404/ {
            root %%TESTDIR%%;
            try_files $uri =404;
            error_page 404 = @app;
        }

        location @app {
            modsecurity_rules '
                SecRule ARGS "@streq attack" "id:41,phase:1,deny,status:403"
            ';
            proxy_pass http://127.0.0.1:8081;
        }

        location /accel/ {
            proxy_pass http://127.0.0.1:8081;
        }

        # the body is in a temporary file when the redirect comes
        location /accelfile/ {
            client_body_buffer_size 16;
            proxy_pass http://127.0.0.1:8081;
        }

        location ~ \.php$ {
            modsecurity_rules '
                SecRule ARGS "@streq attack" "id:21,phase:1,deny,status:403"
                SecRule REQUEST_BODY "@contains attack" "id:22,phase:2,deny,status:403"
                SecRule RESPONSE_HEADERS:X-Debug "@streq on" "id:23,phase:3,deny,status:403"
                SecRule REQUEST_METHOD "@streq POST" "id:24,phase:1,deny,status:403,chain"
                    SecRule ARGS:m "@streq post" "t:none"
            ';
            proxy_pass http://127.0.0.1:8081;
        }

        location /nested/ {
            try_files $uri /app/nested/index?$args;
        }

        location /app/ {
            modsecurity_rules '
                SecRule ARGS "@streq attack" "id:31,phase:1,deny,status:403"
            ';

            location /app/nested/ {
                proxy_pass http://127.0.0.1:8081;
            }
        }

        # redirected to a location with modsecurity off: no new transaction,
        # the first one goes on there with the rules of the first location
        location /tooff/ {
            modsecurity_rules '
                SecRule RESPONSE_HEADERS:X-Debug "@streq on" "id:71,phase:3,deny,status:403"
            ';
            root %%TESTDIR%%;
            try_files $uri /off/index?$args;
        }

        location /off/ {
            modsecurity off;
            proxy_pass http://127.0.0.1:8081;
        }

        location /same/ {
            try_files $uri /static/file;
        }

        location /static/ {
            alias %%TESTDIR%%/;
        }

        location /ep/ {
            modsecurity_rules '
                SecRule REQUEST_BODY "@contains attack" "id:51,phase:2,deny,status:403"
            ';
            error_page 403 /err/403.html;
            proxy_pass http://127.0.0.1:8081;
        }

        location /ep3/ {
            modsecurity_rules '
                SecRule RESPONSE_HEADERS:X-Debug "@streq on" "id:61,phase:3,deny,status:403"
            ';
            error_page 403 /err3/403.html;
            proxy_pass http://127.0.0.1:8081;
        }

        location /ep3r/ {
            modsecurity_rules '
                SecRule RESPONSE_HEADERS:X-Debug "@streq on" "id:63,phase:3,redirect:/elsewhere"
            ';
            error_page 302 /err3r/302.html;
            proxy_pass http://127.0.0.1:8081;
        }

        location /err3r/ {
            modsecurity_rules '
                SecRule REQUEST_URI "@rx ." "id:64,phase:1,pass,log,msg:ERRLOC-REDIRECT"
            ';
            alias %%TESTDIR%%/;
        }

        location /err3/ {
            modsecurity_rules '
                SecRule REQUEST_URI "@rx ." "id:62,phase:1,pass,log,msg:ERRLOC-PHASE1"
            ';
            alias %%TESTDIR%%/;
        }

        location /err/ {
            modsecurity_rules '
                SecRule ARGS "@streq never" "id:52,phase:1,deny,status:403"
            ';
            alias %%TESTDIR%%/;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  backend;

        location / {
            add_header X-Debug $arg_debug;
            return 200 "BACKEND $request_uri";
        }

        location /accel/ {
            add_header X-Accel-Redirect /index.php?$args;
            return 200 "";
        }

        location /accelfile/ {
            add_header X-Accel-Redirect /index.php?$args;
            return 200 "";
        }
    }
}

EOF

$t->write_file('file', 'FILE');
$t->write_file('403.html', 'CUSTOM 403');
$t->write_file('302.html', 'CUSTOM 302');
mkdir($t->testdir() . '/dir');
$t->write_file('dir/index.php', '');

$t->run();
$t->plan(31);

###############################################################################

# the rules of location ~ \.php$ block each attack sent there directly

like(http_get('/index.php?q=attack'), qr/^HTTP.* 403 /, 'phase 1, direct');
like(http_post('/index.php', 'attack'), qr/^HTTP.* 403 /, 'phase 2, direct');
like(http_get('/index.php?debug=on'), qr/^HTTP.* 403 /, 'phase 3, direct');

# try_files and X-Accel-Redirect take a harmless request to the same location

like(http_get('/missing?q=ok'), qr/BACKEND \/index\.php\?q=ok/,
	'try_files reaches index.php');
like(http_get('/accel/x?q=ok'), qr/BACKEND \/index\.php\?q=ok/,
	'X-Accel-Redirect reaches index.php');

# the same attacks, taken there by a redirect, are blocked as well

like(http_get('/missing?q=attack'), qr/^HTTP.* 403 /, 'phase 1, try_files');
like(http_post('/missing', 'attack'), qr/^HTTP.* 403 /, 'phase 2, try_files');
like(http_get('/missing?debug=on'), qr/^HTTP.* 403 /, 'phase 3, try_files');
like(http_get('/accel/x?q=attack'), qr/^HTTP.* 403 /,
	'phase 1, X-Accel-Redirect');

# the body read in the first location is inspected by the rules of the
# location X-Accel-Redirect leads to, from memory and from a temporary file

like(http_post('/accel/x', 'attack'), qr/^HTTP.* 403 /,
	'phase 2, X-Accel-Redirect');
like(http_post('/accelfile/x', 'x' x 100 . 'attack'), qr/^HTTP.* 403 /,
	'phase 2, X-Accel-Redirect, body in a temporary file');
like(http_post('/accelfile/x', 'x' x 100), qr/BACKEND \/index\.php/,
	'X-Accel-Redirect, harmless body in a temporary file');

# X-Accel-Redirect changes the method to GET: the new transaction sees the
# method the client sent

like(http_post('/accel/x?m=post', 'x'), qr/^HTTP.* 403 /,
	'X-Accel-Redirect, method of the request line');

# a subrequest's response has gone through the header filter before the
# redirect

like(http_get('/auth/missing?q=ok'), qr/BACKEND \/index\.php\?q=ok/,
	'auth_request, try_files reaches index.php');
like(http_get('/auth/missing?q=attack'), qr/^HTTP.* 403 /,
	'phase 1, auth_request and try_files');

# error_page to a named location with rules of its own

like(http_get('/ep404/missing?q=ok'), qr/BACKEND \/ep404\/missing\?q=ok/,
	'error_page reaches named location');

like(http_get('/ep404/missing?q=attack'), qr/^HTTP.* 403 /,
	'phase 1, error_page to named location');

# index

like(http_get('/dir/?q=ok'), qr/BACKEND \/dir\/index\.php\?q=ok/,
	'index reaches index.php');
like(http_get('/dir/?q=attack'), qr/^HTTP.* 403 /, 'phase 1, index');

# a nested location inherits the rules of the enclosing one

like(http_get('/nested/missing?q=ok'), qr/BACKEND \/app\/nested\/index\?q=ok/,
	'try_files reaches nested location');
like(http_get('/nested/missing?q=attack'), qr/^HTTP.* 403 /,
	'phase 1, try_files, inherited rules');

# modsecurity off where the request is redirected to: the first transaction
# goes on there, and its phase 3 rules run

like(http_get('/tooff/missing?q=ok'), qr/BACKEND \/off\/index\?q=ok/,
	'modsecurity off target - served');
like(http_get('/tooff/missing?debug=on'), qr/^HTTP.* 403 /,
	'modsecurity off target - phase 3 of the first location');

# what the first transaction matched without an intervention is logged

http_get('/missing?audit=1');
my @first = $t->read_file('audit.log') =~ /\[id "12"\]/g;
is(scalar @first, 1, 'first transaction in audit log');

# a redirect between locations without rules of their own is inspected once

http_get('/same/missing?once=1');
my @once = $t->read_file('error.log') =~ /redirect-once/g;
is(scalar @once, 1, 'same rules: one evaluation');

# a phase 2 deny keeps its transaction on the error_page pass into a location
# with rules of its own: the custom page is served and the block is logged

like(http_post('/ep/x', 'attack'), qr/^HTTP.* 403 .*CUSTOM 403/s,
	'phase 2 deny, error_page into a location with rules');
my $block = qr/\[id "51"\]/;
my @audit = wait_log($t, 'audit.log', $block) =~ /$block/g;
is(scalar @audit, 1, 'phase 2 deny, error_page: block in audit log');

# a phase 3 deny keeps its transaction on the error_page pass into a location
# with rules of its own: the rules of that location do not run on the page

like(http_get('/ep3/x?debug=on'), qr/^HTTP.* 403 .*CUSTOM 403/s,
	'phase 3 deny, error_page into a location with rules');
unlike($t->read_file('error.log'), qr/ERRLOC-PHASE1/,
	'phase 3 deny, error_page: no new transaction');

# the same for a phase 3 redirect: the page error_page serves for the 302 does
# not start a new transaction either

like(http_get('/ep3r/x?debug=on'),
	qr/^HTTP.* 302 .*^Location: \S*\/elsewhere\r?\n.*CUSTOM 302/ms,
	'phase 3 redirect, error_page into a location with rules');
unlike($t->read_file('error.log'), qr/ERRLOC-REDIRECT/,
	'phase 3 redirect, error_page: no new transaction');

###############################################################################

# nginx writes the audit log after it has sent the response: wait for the entry

sub wait_log {
	my ($t, $file, $re) = @_;

	for (1 .. 50) {
		my $log = $t->read_file($file);
		return $log if $log =~ $re;
		select undef, undef, undef, 0.1;
	}

	return $t->read_file($file);
}

sub http_post {
	my ($uri, $body) = @_;

	return http(
		"POST $uri HTTP/1.0" . CRLF
		. 'Host: localhost' . CRLF
		. 'Content-Length: ' . length($body) . CRLF . CRLF
		. $body
	);
}

###############################################################################
