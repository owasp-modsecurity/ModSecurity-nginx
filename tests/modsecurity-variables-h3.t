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


# Tests for ModSecurity-nginx connector (variables of the rules, HTTP/3).
#
# As modsecurity-variables.t.  SERVER_NAME is left out: the library takes it
# from the Host header, and nginx does not make one from :authority.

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

my $t = Test::Nginx->new()->has(qw/http http_v3 proxy rewrite cryptx/)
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

    log_format vars 'REQ <$remote_addr> <$remote_port> <$server_addr> '
                    '<$server_port> <$request_method> '
                    '<$request_uri> <$args> <$request> <$server_protocol> '
                    'RES <$status> <$sent_http_content_type>';

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  localhost;

        access_log %%TESTDIR%%/vars.log vars;

        modsecurity on;
        modsecurity_rules_file %%TESTDIR%%/rules.conf;

        location / {
            proxy_pass http://127.0.0.1:8081;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            add_header Set-Cookie one=1;
            add_header Set-Cookie two=2;
            default_type 'text/plain; charset=utf-8';
            return 200 SEE-THIS;
        }

        location /missing {
            return 404;
        }
    }
}
EOF

$t->write_file('rules.conf', <<'EOF');
SecRuleEngine On
SecAction "id:1,phase:1,pass,log,msg:'REQ <%{REMOTE_ADDR}> <%{REMOTE_PORT}> <%{SERVER_ADDR}> <%{SERVER_PORT}> <%{REQUEST_METHOD}> <%{REQUEST_URI_RAW}> <%{QUERY_STRING}> <%{REQUEST_LINE}> <%{REQUEST_PROTOCOL}>'"
SecAction "id:2,phase:3,pass,log,msg:'RES <%{RESPONSE_STATUS}> <%{RESPONSE_HEADERS.Content-Type}> %{QUERY_STRING}'"
SecRule REQUEST_HEADERS:X-Dup "@rx ." "id:3,phase:1,pass,log,multiMatch,msg:'DUP %{QUERY_STRING} %{MATCHED_VAR}'"
SecRule REQUEST_COOKIES "@rx ." "id:4,phase:1,pass,log,multiMatch,msg:'COOKIE %{QUERY_STRING} %{MATCHED_VAR_NAME}=%{MATCHED_VAR}'"
SecRule RESPONSE_HEADERS:Set-Cookie "@rx ." "id:6,phase:3,pass,log,multiMatch,msg:'SET-COOKIE %{QUERY_STRING} %{MATCHED_VAR}'"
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

$t->run()->plan(6);

###############################################################################

my $s = Test::Nginx::HTTP3->new();

my @sid = map { $s->new_stream($_) } (
	{ path => '/a%20b/../c?get&x=%41' },
	{ path => '/post?post', method => 'POST', body => 'a=b' },
	{ path => '/missing?missing' },
	{ headers => [
		{ name => ':method', value => 'GET' },
		{ name => ':scheme', value => 'https' },
		{ name => ':path', value => '/h%20/3?headers3' },
		{ name => ':authority', value => 'localhost' },
		{ name => 'x-dup', value => 'first' },
		{ name => 'x-dup', value => 'second' },
		{ name => 'cookie', value => 'a=1' },
		{ name => 'cookie', value => 'b=2' }]}
);

$s->read(all => [map { { sid => $_, fin => 1 } } @sid]);
undef $s;

$t->stop();

my $log = $t->read_file('error.log');

# the lines of the access log and of the rules

my (%nginx, %rules);

foreach (split /\n/, $t->read_file('vars.log')) {
	my ($req, $res) = /^(REQ .*) (RES .*)$/ or next;
	my ($id) = $req =~ /<([\w-]+)[^>]*> <[A-Z]+ \S+ HTTP/;
	$nginx{$id} = [$req, $res];
}

while ($log =~ /\[msg "(REQ [^"]*)"\]/g) {
	my $req = $1;
	my ($id) = $req =~ /<([\w-]+)[^>]*> <[A-Z]+ \S+ HTTP/;
	$rules{$id}[0] = $req;
}

while ($log =~ /\[msg "(RES [^"]*>) ([\w-]+)[^"]*"\]/g) {
	$rules{$2}[1] = $1;
}

same('get', 'GET');
same('post', 'POST');
same('missing', 'status 404');

is(messages('DUP headers3'), 'first second', 'repeated header');
is(messages('COOKIE headers3'),
	'REQUEST_COOKIES:a=1 REQUEST_COOKIES:b=2', 'repeated Cookie');
is(messages('SET-COOKIE headers3'), 'one=1 two=2', 'repeated Set-Cookie');

###############################################################################

sub same {
	my ($id, $name) = @_;

	is_deeply($rules{$id}, $nginx{$id} // 'no line in the access log', $name);
}

# what follows $prefix in the messages of the rules, sorted: the library does
# not keep the order of the headers

sub messages {
	my ($prefix) = @_;

	return join ' ', sort $log =~ /\[msg "\Q$prefix\E ([^"]*)"\]/g;
}

###############################################################################
