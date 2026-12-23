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


# Tests for ModSecurity-nginx connector (modsecurity_phase4_log).

###############################################################################

use warnings;
use strict;

use Test::More;
use Socket qw/ CRLF /;
use JSON::PP;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy ssi/);

# writes to /dev/full fail, as on a full disk
my $full = $^O eq 'linux' && -c '/dev/full' ? '/dev/full' : 'off';

my $conf = <<'EOF';

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_http_version 1.1;
    proxy_buffering off;

    modsecurity on;
    modsecurity_rules_file %%TESTDIR%%/rules.conf;
    modsecurity_phase4_log %%TESTDIR%%/events.json;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            proxy_pass http://127.0.0.1:8081/;
        }

        location /safe/ {
            modsecurity_phase4_mode safe;
            modsecurity_use_error_log off;
            proxy_pass http://127.0.0.1:8081/;

            location /safe/off/ {
                modsecurity_phase4_log off;
                proxy_pass http://127.0.0.1:8081/;
            }

            location /safe/other/ {
                modsecurity_phase4_log other.json;
                proxy_pass http://127.0.0.1:8081/;
            }

            location /safe/full/ {
                modsecurity_phase4_log %%FULL%%;
                proxy_pass http://127.0.0.1:8081/;
            }

            location /safe/moved/ {
                error_page 404 =410 /safe/deny.txt;
                return 404;
            }
        }

        location /limit/ {
            modsecurity_rules '
                SecResponseBodyLimit 32768
                SecResponseBodyLimitAction Reject
            ';
            proxy_pass http://127.0.0.1:8081/;
        }

        # the response is cut short: phase 4 runs in the log phase
        location /cut/ {
            modsecurity_phase4_mode safe;
            proxy_pass http://127.0.0.1:8081/cut/;
        }

        # as above, and the post_action changes what the log phase sees
        location /cut/post/ {
            modsecurity_phase4_mode safe;
            proxy_pass http://127.0.0.1:8081/cut/;
            post_action /post;
        }

        location = /post {
            modsecurity_phase4_log other.json;
            return 204;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        modsecurity off;
        modsecurity_phase4_log off;

        # the ssi filter removes Content-Length: the response is chunked
        ssi on;
        ssi_types text/plain;

        location / {
            root %%TESTDIR%%;
            try_files $uri /deny.txt;
        }

        location /cut/ {
            modsecurity on;
            modsecurity_rules '
                SecRuleRemoveById 1
                SecResponseBodyLimit 65536
                SecResponseBodyLimitAction Reject
            ';
            alias %%TESTDIR%%/;
        }
    }
}
EOF

$conf =~ s/%%FULL%%/$full/;
$t->write_file_expand('nginx.conf', $conf);

$t->write_file_expand('rules.conf', <<'EOF');
SecRuleEngine On
SecResponseBodyAccess On
SecResponseBodyMimeType text/plain
SecRule REQUEST_HEADERS:X-Phase "@streq 3" "id:3,phase:3,deny,status:403,log"
SecRule RESPONSE_BODY "@contains LEAK" "id:1,phase:4,deny,status:403,log"
SecRule RESPONSE_BODY "@contains MOVE" "id:2,phase:4,redirect:http://example.com/,status:302,log"
SecRule RESPONSE_BODY "@rx FAKE.*" "id:4,phase:4,deny,status:404,log"
EOF

my $size = 128 * 1024;

$t->write_file('clean.txt', ('x' x $size) . 'NONE');
$t->write_file('deny.txt', ('x' x $size) . 'LEAK');
$t->write_file('early.txt', 'LEAK' . ('x' x $size));
$t->write_file('redirect.txt', ('x' x $size) . 'MOVE');
$t->write_file('fake.txt', 'FAKE [id "99"]');

$t->run()->plan(23);

###############################################################################

http_get('/deny.txt?token=secret');
http_get('/redirect.txt');
http_get('/safe/deny.txt?token=secret');
http_get('/safe/redirect.txt');
http_get('/safe/fake.txt');
http_get('/safe/moved/');
http_get("/safe/a%22\"\\\xff\xc3");
http_get('/safe/%5Bid%20%22');
http_get('/safe/other/deny.txt');
http_get('/cut/early.txt');
http_get('/cut/post/early.txt');

# no phase 4 rule intervenes in these, or there is no log

http_get('/clean.txt');
http_get('/limit/clean.txt');
http('GET /deny.txt?phase=3 HTTP/1.0' . CRLF . 'X-Phase: 3' . CRLF . CRLF);
http_get('/safe/off/deny.txt');

# a failure of the log does not affect the response

my $r = http_get('/safe/full/deny.txt');
like($r, qr/^HTTP\/1\.1 200 .*LEAK/s, 'write error - whole response');

$t->stop();

my $lines = $t->read_file('events.json');
my @events = map { decode_json($_) } split /\n/, $lines;
my %event = map { ($_->{uri} => $_) } @events;

is(@events, 10, 'number of events');

my $e = $event{'/deny.txt'};
like(delete $e->{time}, qr/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[+-]\d\d:\d\d$/,
	'time');
is_deeply($e, {
	client => '127.0.0.1', method => 'GET', uri => '/deny.txt',
	status => 200, result => 'aborted', action => 'deny',
	rule_status => 403, rule_id => '1'
}, 'deny');

fields('/redirect.txt', 'redirect',
	result => 'aborted', action => 'redirect', rule_status => 302,
	rule_id => '2');
fields('/safe/deny.txt', 'safe, deny',
	status => 200, result => 'logged', action => 'deny',
	rule_status => 403, rule_id => '1');
fields('/safe/redirect.txt', 'safe, redirect',
	status => 200, result => 'logged', action => 'redirect',
	rule_status => 302, rule_id => '2');

# the matched part of the response is in the message of the rule: an ID in it
# is not taken for the one of the rule (the result is empty with a
# libModSecurity that does not escape the quotes in it)

fields('/safe/fake.txt', 'ID in the response', rule_status => 404);
like($event{'/safe/fake.txt'}->{rule_id}, qr/^4?$/,
	'ID in the response - rule_id');

# so is the path of the request

fields('/safe/%5Bid%20%22', 'ID in the path', rule_status => 403);
like($event{'/safe/%5Bid%20%22'}->{rule_id}, qr/^1?$/,
	'ID in the path - rule_id');

# the request as the client sent it, the status as the client got it

fields('/safe/moved/', 'error_page', status => 410, result => 'logged');
ok($event{'/safe/a%22%22%5C%FF%C3'}, 'escaped path')
	or diag(join ' ', keys %event);
like($lines, qr/^[\x20-\x7e\x0a\x0d]+$/, 'only ASCII');
unlike($lines, qr/secret|LEAK|MOVE|FAKE/, 'no arguments, no response body');

# a response that was cut short

fields('/cut/early.txt', 'cut short', status => 200, result => 'logged',
	rule_status => 403, rule_id => '1');
fields('/cut/post/early.txt', 'cut short, post_action', status => 200,
	result => 'logged');

ok(!exists $event{$_}, "$_ - no event")
	for ('/clean.txt', '/limit/clean.txt', '/safe/off/deny.txt');

# a relative name starts at the prefix, other levels do not write to the file

my @other = map { decode_json($_) } split /\n/, $t->read_file('other.json');
is_deeply([ map { $_->{uri} } @other ], ['/safe/other/deny.txt'],
	'log of the location');

my $log = $t->read_file('error.log');

unlike($log, qr/\[id "1"\].*GET \/safe\//,
	'independent of modsecurity_use_error_log');

SKIP: {
	skip 'no /dev/full', 1 if $full eq 'off';

	like($log, qr/\[error\].*to "\/dev\/full" failed .*GET \/safe\/full\//,
		'write error - logged');
}

###############################################################################

sub fields {
	my ($uri, $name, %expected) = @_;

	my $e = $event{$uri} // {};
	is_deeply({ map { ($_ => $e->{$_}) } keys %expected }, \%expected, $name);
}

###############################################################################
