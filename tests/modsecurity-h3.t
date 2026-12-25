#!/usr/bin/perl

# Tests for ModSecurity module (HTTP/3).
# Tests that the :authority pseudo-header is exposed to ModSecurity as
# REQUEST_HEADERS:Host, exactly once and with the value the client sent.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP3;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v3 cryptx/)
	->has_daemon('openssl');

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  localhost;

        error_page 400 /protocol-400;

        location / {
            modsecurity on;
            modsecurity_rules '
                SecRuleEngine On
                SecRule ARGS "@streq whee" "id:10,phase:2"
            ';
        }

        location /check-host {
            modsecurity on;
            modsecurity_rules '
                SecRuleEngine On
                SecRule &REQUEST_HEADERS:Host "@eq 0" "id:100,phase:1,deny,status:403,msg:Missing Host Header"
                SecRule &REQUEST_HEADERS:Host "@gt 1" "id:101,phase:1,deny,status:409,msg:Duplicate Host Header"
            ';
        }

        location /inspect-host {
            modsecurity on;
            modsecurity_rules '
                SecRuleEngine On
                SecRule REQUEST_HEADERS:Host "!@streq localhost" "id:102,phase:1,deny,status:400,msg:Host header mismatch"
            ';
        }

        location /inspect-port {
            modsecurity on;
            modsecurity_rules '
                SecRuleEngine On
                SecRule REQUEST_HEADERS:Host "!@streq Example.COM:8443" "id:103,phase:1,deny,status:400,msg:Host header not raw"
            ';
        }

        location = /protocol-400 {
            modsecurity on;
            modsecurity_rules '
                SecRuleEngine On
                SecRule REQUEST_PROTOCOL "!@streq HTTP/3.0" "id:104,phase:1,deny,status:403,msg:Wrong protocol"
                SecRule REQUEST_HEADERS:Host "@rx ^$" "id:105,phase:1,deny,status:409,msg:Empty Host Header"
                SecRule &REQUEST_HEADERS:Host "@gt 1" "id:107,phase:1,deny,status:409,msg:Duplicate Host Header"
                SecAction "id:108,phase:1,pass,log,msg:\'error_page host=%{REQUEST_HEADERS.host}\'"
            ';
        }
    }

    server {
        listen       127.0.0.1:%%PORT_8981_UDP%% quic;
        server_name  localhost;

        post_action  /post-action;

        # the transaction starts here, in the post_action request
        location = /post-action {
            modsecurity on;
            modsecurity_rules '
                SecRuleEngine On
                SecAction "id:106,phase:1,pass,log,msg:\'post_action %{REQUEST_PROTOCOL} host=%{REQUEST_HEADERS.host}\'"
            ';
        }
    }
}
EOF

$t->write_file('openssl.conf', <<EOF);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOF

my $d = $t->testdir();

foreach my $name ('localhost') {
	system('openssl req -x509 -new '
		. "-config $d/openssl.conf -subj /CN=$name/ "
		. "-out $d/$name.crt -keyout $d/$name.key "
		. ">>$d/openssl.out 2>&1") == 0
		or die "Can't create certificate for $name: $!\n";
}

$t->write_file('index.html', 'OK');
$t->write_file('check-host', 'OK');
$t->write_file('inspect-host', 'OK');
$t->write_file('inspect-port', 'OK');
$t->write_file('protocol-400', 'OK');
$t->write_file('post-action', 'OK');

$t->run();
$t->plan(17);

###############################################################################

is(get('/', 'localhost'), 200, 'basic HTTP/3 request');
is(get('/check-host', 'localhost'), 200,
	'Host header from :authority visible to ModSecurity');
is(get('/check-host', 'localhost', 'localhost'), 200,
	':authority and Host both sent, exactly one Host header');
is(get('/check-host', undef, 'localhost'), 200,
	'only Host sent, exactly one Host header');
# the connector passes a client-sent Host through instead of adding one from
# :authority; this relies on nginx rejecting requests where the two differ
# (before 1.28.1 and 1.29.1 nginx compares Host with the lowercased :authority
# without its port, so there the two may still differ in case and port)
is(get('/check-host', 'localhost', 'example.com'), 400,
	':authority and Host with different values rejected');
is(get('/inspect-host', 'localhost'), 200,
	'Host header value matches :authority');
is(get('/inspect-host', 'example.com'), 400,
	'Host header rule denies a non-matching :authority');
is(get('/inspect-port', 'Example.COM:8443'), 200,
	'Host header keeps :authority case and port');
is(get('/inspect-port', 'example.com:8443'), 400,
	'Host header is not normalized');
# without :method nginx rejects the request before it sets r->http_protocol
is(get_no_method('localhost'), 400,
	'rejected request inspected as HTTP/3.0 on its error page');
is(get('/', ''), 400, 'empty :authority, no Host header made up');
is(get('/'), 400, 'neither :authority nor Host, no Host header made up');
is(get('/', 'Bad/Host'), 400, 'invalid :authority rejected');
like(wait_log($t, qr/error_page host=Bad/), qr/"error_page host=Bad\/Host"/,
	'invalid :authority on the error page, Host header as sent');

# ngx_http_post_action() sets r->http_version to HTTP/0.9

is(get('/', 'Example.COM:8443', undef, port(8981, udp => 1)), 200,
	'request with a post_action');
like(wait_log($t, qr/host=Example/),
	qr/"post_action HTTP\/3\.0 host=Example\.COM:8443"/,
	'post_action sees HTTP/3.0 and the Host header');
get_no_method('rejected', port(8981, udp => 1));
like(wait_log($t, qr/host=rejected/),
	qr/"post_action HTTP\/3\.0 host=rejected"/,
	'post_action of a rejected request sees HTTP/3.0 and the Host header');

###############################################################################

sub get {
	my ($path, $authority, $host, $port) = @_;

	return request($port,
		{ name => ':method', value => 'GET', mode => 0 },
		{ name => ':scheme', value => 'https', mode => 0 },
		{ name => ':path', value => $path, mode => 4 },
		defined $authority
			? { name => ':authority', value => $authority, mode => 4 } : (),
		defined $host ? { name => 'host', value => $host, mode => 4 } : (),
	);
}

sub get_no_method {
	my ($authority, $port) = @_;

	return request($port,
		{ name => ':scheme', value => 'https', mode => 0 },
		{ name => ':path', value => '/', mode => 4 },
		{ name => ':authority', value => $authority, mode => 4 },
	);
}

sub request {
	my ($port, @headers) = @_;

	my $s = Test::Nginx::HTTP3->new($port);
	my $sid = $s->new_stream({ headers => \@headers });

	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	my ($frame) = grep { $_->{type} eq "HEADERS" } @$frames;
	return $frame->{headers}->{':status'};
}

# post_action runs after the response has been sent: wait for its log line

sub wait_log {
	my ($t, $re) = @_;

	for (1 .. 50) {
		my $log = $t->read_file('error.log');
		return $log if $log =~ $re;
		select undef, undef, undef, 0.1;
	}

	return $t->read_file('error.log');
}

###############################################################################
