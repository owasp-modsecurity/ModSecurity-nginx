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


# Tests for ModSecurity-nginx connector (interventions that come after the
# response header has been sent, HTTP/2).
#
# As modsecurity-phase4-mode.t, over HTTP/2: such an intervention resets the
# stream, and the other streams of the connection are not affected.
#
# With "modsecurity_phase4_mode safe" the response is completed instead.
#
# The proxied server sends the first 16k of a response at once and the rest a
# second later, so the client has the header and data before the intervention.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v2 proxy ssi/);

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

        proxy_http_version 1.1;
        proxy_buffering off;

        modsecurity on;
        modsecurity_rules_file %%TESTDIR%%/rules.conf;
        modsecurity_phase4_log events.json;

        location / {
            proxy_pass http://127.0.0.1:8081/;
        }

        location /safe/ {
            modsecurity_phase4_mode safe;
            proxy_pass http://127.0.0.1:8081/;
        }

        location /limit/ {
            modsecurity_rules '
                SecResponseBodyLimit 20480
                SecResponseBodyLimitAction Reject
            ';
            proxy_pass http://127.0.0.1:8081/;
        }

        # a request that nginx rejects keeps its method here
        error_page 400 @rejected;

        location @rejected {
            modsecurity_phase4_log rejected.json;
            rewrite ^ /leak.txt break;
            proxy_method GET;
            proxy_pass http://127.0.0.1:8081;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        # the ssi filter removes Content-Length: the response is chunked
        location / {
            root %%TESTDIR%%;
            ssi on;
            ssi_types text/plain;
            limit_rate 16k;
        }
    }
}
EOF

$t->write_file('rules.conf', <<'EOF');
SecRuleEngine On
SecResponseBodyAccess On
SecResponseBodyMimeType text/plain
SecRule RESPONSE_BODY "@contains LEAK" "id:1,phase:4,deny,status:403,log"
SecRule RESPONSE_BODY "@contains MOVE" "id:2,phase:4,redirect:http://example.com/,status:302,log"
EOF

my $size = 24 * 1024;

$t->write_file('clean.txt', ('x' x $size) . 'NONE');
$t->write_file('deny.txt', ('x' x $size) . 'LEAK');
$t->write_file('redirect.txt', ('x' x $size) . 'MOVE');
$t->write_file('small.txt', 'SEE-THIS');
$t->write_file('leak.txt', 'LEAK');

$t->run()->plan(21);

###############################################################################

my $s = Test::Nginx::HTTP2->new();
$s->h2_window(1 << 20);

my $r = get($s, ['/clean.txt', '/safe/deny.txt'],
	['/deny.txt', '/redirect.txt', '/limit/clean.txt']);

is($r->{'/deny.txt'}{status}, 200, 'deny - status already sent');
cmp_ok(length($r->{'/deny.txt'}{body}), '>=', 16000, 'deny - body already sent');
is($r->{'/deny.txt'}{end}, 'reset', 'deny - stream reset');

is($r->{'/redirect.txt'}{status}, 200, 'redirect - status already sent');
is($r->{'/redirect.txt'}{location}, undef, 'redirect - no location');
is($r->{'/redirect.txt'}{end}, 'reset', 'redirect - stream reset');

is($r->{'/limit/clean.txt'}{status}, 200, 'limit - status already sent');
ok(length($r->{'/limit/clean.txt'}{body}) >= 16000
	&& length($r->{'/limit/clean.txt'}{body}) <= 20480, 'limit - body cut short');
is($r->{'/limit/clean.txt'}{end}, 'reset', 'limit - stream reset');

is($r->{'/clean.txt'}{status}, 200, 'other stream - status');
is(length($r->{'/clean.txt'}{body}), $size + 4, 'other stream - whole body');
is($r->{'/clean.txt'}{end}, 'complete', 'other stream - response completed');

is($r->{'/safe/deny.txt'}{status}, 200, 'safe - status');
is(length($r->{'/safe/deny.txt'}{body}), $size + 4, 'safe - whole body');
is($r->{'/safe/deny.txt'}{end}, 'complete', 'safe - response completed');

$r = get($s, ['/small.txt'], []);
is($r->{'/small.txt'}{body}, 'SEE-THIS', 'connection still usable');

# the method is in the line of the log, whatever the client sends

$s->read(all => [{ sid => $s->new_stream({ headers => [
	{ name => ':path', value => '/method' },
	{ name => ':scheme', value => 'http' },
	{ name => ':authority', value => 'localhost' },
	{ name => ':method', value => "GET\",\"rule_id\":\"9\\\xff" },
]}), type => 'RST_STREAM' }], wait => 1);

# or nginx waits for the client to close the connection

undef $s;
$t->stop();

like($t->read_file('error.log'), qr/\[id "1"\]/, 'deny - logged');
like($t->read_file('error.log'),
	qr/\[id "1"\].*\(not enforced: the response header.*GET \/safe\/deny\.txt /,
	'safe - logged');
unlike($t->read_file('error.log'),
	qr/header already sent|not enforced.*GET \/(?!safe)/, 'error log');

# modsecurity_phase4_log: a line for each rule, none for the limit

is(join(', ', sort map { /"uri":"([^"]+)","status":(\d+),"result":"(\w+)"/
	? "$1 $2 $3" : $_ } split /\n/, $t->read_file('events.json')),
	'/deny.txt 200 aborted, /redirect.txt 200 aborted, '
	. '/safe/deny.txt 200 logged', 'phase 4 log');

like($t->read_file('rejected.json'), qr/^\{"time":"[^"]+","client":"[^"]+",
	"method":"GET%22,%22rule_id%22:%229%5C%FF","uri":"\/method",
	"status":400,"result":"\w+","action":"deny",
	"rule_status":403,"rule_id":"1"\}\x0d?\x0a$/x, 'phase 4 log - rejected method');

###############################################################################

# Requests all URIs in @$complete, which are expected to complete, and in
# @$reset, which are expected to be reset, at the same time on the connection
# $s.  Returns for each the status, the location, the body, and how the
# response has ended: complete, reset, or undef if neither came.

sub get {
	my ($s, $complete, $reset) = @_;

	my %sid = map { $s->new_stream({ path => $_ }) => $_ } @$reset;
	my @fin;

	foreach my $uri (@$complete) {
		my $sid = $s->new_stream({ path => $uri });
		$sid{$sid} = $uri;
		push @fin, { sid => $sid, fin => 1 };
	}

	my %r = map { $_ => { body => '' } } @$complete, @$reset;
	my $frames = $s->read(all => \@fin, wait => 5);

	while (@$frames) {
		foreach my $frame (@$frames) {
			next unless defined $frame->{sid} && $sid{$frame->{sid}};

			my $r = $r{$sid{$frame->{sid}}};

			if ($frame->{type} eq 'HEADERS') {
				$r->{status} = $frame->{headers}->{':status'};
				$r->{location} = $frame->{headers}->{'location'};

			} elsif ($frame->{type} eq 'DATA') {
				$r->{body} .= $frame->{data};
				$r->{end} = 'complete' if $frame->{flags} & 0x1;

			} elsif ($frame->{type} eq 'RST_STREAM') {
				$r->{end} = 'reset';
			}
		}

		last unless grep { !defined $_->{end} } values %r;

		$frames = $s->read(all => [{ type => 'RST_STREAM' }], wait => 5);
	}

	return \%r;
}

###############################################################################
