#!/usr/bin/perl

# (C) Tom Sommer

# Tests for ModSecurity module (range requests and the slice module with
# modsecurity_response_body).
#
# The slice module starts at the offset of the client's range, before any
# response header exists, so the range has to be gone before the content phase
# of a location that inspects the body.  The "satisfy any" case needs the test
# access module of modsecurity-satisfy-access-module.t and is skipped without
# it.

###############################################################################

use warnings;
use strict;

use Test::More;
use File::Spec;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $module = $ENV{TEST_NGINX_ACCESS_MODULE};

if (!defined $module) {
	($module = $Test::Nginx::NGINX) =~ s![^/\\]*$!!;
	$module .= 'ngx_http_modsecurity_test_access_module.so';
}

$module = File::Spec->rel2abs($module);
$module =~ s!\\!/!g;

my $access = -f $module;
my $load = $access ? "load_module $module;" : '';
my $grant = $access ? 'modsecurity_test_access on;' : '';

my $t = Test::Nginx->new()->has(qw/http proxy cache slice/);

$t->write_file_expand('nginx.conf', <<"EOF");

$load

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    default_type text/plain;

    proxy_cache_path %%TESTDIR%%/cache levels=1:2 keys_zone=range:1m;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecResponseBodyAccess On
            SecResponseBodyMimeType text/plain
            SecRule RESPONSE_BODY "\@contains SECRET-LEAK" "id:911,phase:4,pass,log"
        ';

        slice 64;
        proxy_set_header Range \$slice_range;

        location /off/ {
            modsecurity_response_body off;
            proxy_pass http://127.0.0.1:8081/files/;
            proxy_cache range;
            proxy_cache_key \$uri\$slice_range;
            proxy_cache_valid 200 206 1h;
        }

        location /on/ {
            proxy_pass http://127.0.0.1:8081/files/;
        }

        location /off-to-on/ {
            modsecurity_response_body off;
            try_files /nonexistent /on/file;
        }

        # the transaction is kept in a location with "modsecurity off", and the
        # response is inspected there

        location /off-to-msoff/ {
            modsecurity_response_body off;
            try_files /nonexistent /msoff/file;
        }

        location /msoff/ {
            modsecurity off;
            proxy_pass http://127.0.0.1:8081/files/;
        }

        # without a transaction nothing is inspected

        location /untouched/ {
            modsecurity off;
            proxy_pass http://127.0.0.1:8081/files/;
        }

        # the test access module ends the access phase of /granted/ before the
        # handler of this module runs there

        location /off-to-granted/ {
            modsecurity_response_body off;
            try_files /nonexistent /granted/file;
        }

        location /granted/ {
            satisfy any;
            $grant
            proxy_pass http://127.0.0.1:8081/files/;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
        }
    }
}
EOF

# the string that the rule matches is at bytes 100-110
my $body = ('a' x 100) . 'SECRET-LEAK' . ('b' x 100);
mkdir($t->testdir() . '/files');
$t->write_file('files/file', $body);

$t->run();
$t->plan(9);

###############################################################################

sub get_range {
	my ($uri, $range) = @_;
	return http(<<EOF);
GET $uri HTTP/1.0
Host: localhost
Range: bytes=$range

EOF
}

my $full = qr/^HTTP\/1\.1 200.*\r\n\r\na{100}SECRET-LEAKb{100}$/s;

like(get_range('/off/file', '90-109'),
	qr/^HTTP\/1\.1 206.*\r\n\r\na{10}SECRET-LEA$/s, 'off: 206');
like(get_range('/on/file', '120-130'), $full, 'on: full response');
like(get_range('/off-to-on/x', '120-130'), $full, 'off to on: full response');
like(get_range('/off-to-msoff/x', '120-130'), $full,
	'off to "modsecurity off": full response');
like(get_range('/untouched/file', '90-109'),
	qr/^HTTP\/1\.1 206.*\r\n\r\na{10}SECRET-LEA$/s,
	'"modsecurity off" without a transaction: 206');

SKIP: {
skip "no test access module ($module)", 1 unless $access;

like(get_range('/off-to-granted/x', '190-200'), $full,
	'off to on, access granted by another module: full response');

}

$t->stop();

my $log = $t->read_file('error.log');
like($log, qr/\[id "911"\][^\n]*\[uri "\/off-to-on\/x"\]/, 'off to on: body inspected');
like($log, qr/\[id "911"\][^\n]*\[uri "\/off-to-msoff\/x"\]/,
	'off to "modsecurity off": body inspected');

SKIP: {
skip "no test access module ($module)", 1 unless $access;

like($log, qr/\[id "911"\][^\n]*\[uri "\/off-to-granted\/x"\]/,
	'off to on, access granted by another module: body inspected');

}

###############################################################################
