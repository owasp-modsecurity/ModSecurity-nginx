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


# Tests for ModSecurity-nginx connector (variables of the rules).
#
# What the rules see of the connection, the request and the response is what
# nginx itself has in its variables, over HTTP/1.x and HTTP/2: for each
# request, a rule logs its variables, and the access log has the same line
# with the ones of nginx.  See modsecurity-variables-h3.t for HTTP/3.

###############################################################################

use warnings;
use strict;

use Test::More;
use Socket qw/ CRLF /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v2 proxy rewrite/);

plan(skip_all => 'no "http2" directive before nginx 1.25.1')
	unless $t->has_version('1.25.1');

my $unix = $t->has_feature('unix');
my $ipv6 = eval {
	require IO::Socket::IP;
	IO::Socket::IP->new(LocalAddr => '::1', Proto => 'tcp', Listen => 1);
};

my $conf = <<'EOF';

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    log_format vars 'REQ <$remote_addr> <$remote_port> <$server_addr> '
                    '<$server_port> <$host> <$request_method> '
                    '<$request_uri> <$args> <$request> <$server_protocol> '
                    'RES <$status> <$sent_http_content_type>';

    server {
        listen       127.0.0.1:8080;
        listen       %%PORT_8082%%;
        %%IPV6%%
        %%UNIX%%
        http2 on;
        server_name  localhost;

        access_log %%TESTDIR%%/vars.log vars;

        modsecurity on;
        modsecurity_rules_file %%TESTDIR%%/rules.conf;

        location / {
            proxy_pass http://127.0.0.1:8081;
        }

        location /underscores {
            proxy_pass http://127.0.0.1:8081;
        }
    }

    # a server of its own: nginx reads the setting before it has a location
    server {
        listen       127.0.0.1:8083;
        server_name  localhost;

        underscores_in_headers on;

        modsecurity on;
        modsecurity_rules_file %%TESTDIR%%/rules.conf;

        location / {
            proxy_pass http://127.0.0.1:8081;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        underscores_in_headers on;

        location / {
            add_header Set-Cookie one=1;
            add_header Set-Cookie two=2;
            add_header X-Got-Under $http_x_under;
            default_type 'text/plain; charset=utf-8';
            return 200 SEE-THIS;
        }

        location /missing {
            return 404;
        }
    }
}
EOF

my $d = $t->testdir();
$conf =~ s/%%UNIX%%/$unix ? "listen unix:$d\/unix.sock;" : ''/e;
$conf =~ s/%%IPV6%%/$ipv6 ? 'listen [::1]:%%PORT_8080%%;' : ''/e;
$t->write_file_expand('nginx.conf', $conf);

$t->write_file('rules.conf', <<'EOF');
SecRuleEngine On
SecAction "id:1,phase:1,pass,log,msg:'REQ <%{REMOTE_ADDR}> <%{REMOTE_PORT}> <%{SERVER_ADDR}> <%{SERVER_PORT}> <%{SERVER_NAME}> <%{REQUEST_METHOD}> <%{REQUEST_URI_RAW}> <%{QUERY_STRING}> <%{REQUEST_LINE}> <%{REQUEST_PROTOCOL}>'"
SecAction "id:2,phase:3,pass,log,msg:'RES <%{RESPONSE_STATUS}> <%{RESPONSE_HEADERS.Content-Type}> %{QUERY_STRING}'"
SecRule REQUEST_HEADERS:X-Dup "@rx ." "id:3,phase:1,pass,log,multiMatch,msg:'DUP %{QUERY_STRING} %{MATCHED_VAR}'"
SecRule REQUEST_COOKIES "@rx ." "id:4,phase:1,pass,log,multiMatch,msg:'COOKIE %{QUERY_STRING} %{MATCHED_VAR_NAME}=%{MATCHED_VAR}'"
SecRule &REQUEST_HEADERS:X_Under "@gt 0" "id:5,phase:1,pass,log,msg:'UNDER %{QUERY_STRING}'"
SecRule RESPONSE_HEADERS:Set-Cookie "@rx ." "id:6,phase:3,pass,log,multiMatch,msg:'SET-COOKIE %{QUERY_STRING} %{MATCHED_VAR}'"
EOF

$t->run()->plan(17);

###############################################################################

http_get('/a%20b/../c?get&x=%41');
http('POST /post?post HTTP/1.1' . CRLF
	. 'Host: localhost' . CRLF
	. 'Content-Length: 3' . CRLF
	. 'Connection: close' . CRLF . CRLF . 'a=b');
http_get('/missing?missing');

# the client has another address than the server, where the system allows it

my @peer = (Proto => 'tcp', PeerAddr => '127.0.0.1:' . port(8082));
http_get('/?wildcard', socket => connected(IO::Socket::INET->new(@peer,
	LocalAddr => '127.0.0.2') || IO::Socket::INET->new(@peer)));

http(<<EOF);
GET /?headers1 HTTP/1.0
Host: localhost
X-Dup: first
x-dup: second
Cookie: a=1
Cookie: b=2

EOF

http_get('/?ipv6', socket => connected(IO::Socket::IP->new(
	Proto => 'tcp', PeerAddr => '::1', PeerPort => port(8080)))) if $ipv6;
http_get('/?unix', socket => connected(IO::Socket::UNIX->new(
	Peer => "$d/unix.sock"))) if $unix;

my $s = Test::Nginx::HTTP2->new();
my $sid = $s->new_stream({ headers => [
	{ name => ':method', value => 'GET' },
	{ name => ':scheme', value => 'http' },
	{ name => ':path', value => '/h%20/2?headers2' },
	{ name => ':authority', value => 'localhost' },
	{ name => 'x-dup', value => 'first', mode => 2 },
	{ name => 'x-dup', value => 'second', mode => 2 },
	{ name => 'cookie', value => 'a=1', mode => 2 },
	{ name => 'cookie', value => 'b=2', mode => 2 }]});
$s->read(all => [{ sid => $sid, fin => 1 }]);
undef $s;

# nginx ignores a header with an underscore unless it is told not to: the
# rules see the header if the proxied server gets it

my $under = "GET /?%s HTTP/1.0\nHost: localhost\nX_Under: 1\n\n";

unlike(http(sprintf $under, 'under-off'), qr/^X-Got-Under/m,
	'header with underscore ignored - not sent');
like(http(sprintf($under, 'under-on'), socket => connected(
	IO::Socket::INET->new(
		Proto => 'tcp', PeerAddr => '127.0.0.1:' . port(8083)))),
	qr/^X-Got-Under: 1/m, 'header with underscore - sent');

$t->stop();

my $log = $t->read_file('error.log');

unlike($log, qr/msg "UNDER under-off"/, 'header with underscore ignored - not seen');
like($log, qr/msg "UNDER under-on"/, 'header with underscore - seen');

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
same('wildcard', 'listen without an address');
same('headers1', 'HTTP/1.0');
same('headers2', 'HTTP/2');

SKIP: {
	skip 'no IPv6', 1 unless $ipv6;

	same('ipv6', 'IPv6');
}

SKIP: {
	skip 'no unix sockets', 1 unless $unix;

	# there are no ports: the library has a number

	$nginx{unix}[0] =~ s/<>/<0>/g if $nginx{unix};
	same('unix', 'unix socket');
}

# repeated headers

foreach my $n (1, 2) {
	is(messages("DUP headers$n"), 'first second', "HTTP/$n - repeated header");
	is(messages("COOKIE headers$n"),
		'REQUEST_COOKIES:a=1 REQUEST_COOKIES:b=2',
		"HTTP/$n - repeated Cookie");
}

is(messages('SET-COOKIE headers1'), 'one=1 two=2', 'repeated Set-Cookie');

###############################################################################

# http() without a socket connects to port 8080 over IPv4, and the test would
# pass without what it is for

sub connected {
	my ($s) = @_;

	die "Can't connect to nginx: $!\n" unless $s;
	return $s;
}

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
