#!/usr/bin/perl

#
# ModSecurity, http://www.modsecurity.org/
# Copyright (c) 2015 Trustwave Holdings, Inc. (http://www.trustwave.com/)
#
# You may not use this file except in compliance with
# the License.  You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# If any of the files related to licensing are missing or if you have any
# other questions related to licensing please contact Trustwave Holdings, Inc.
# directly using the email address security@modsecurity.org.
#


# Tests for ModSecurity module, logging in a thread pool: a transaction whose
# post the pool refuses is logged inline.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http threads/);

$t->write_file_expand('nginx.conf', <<'EOF2');

%%TEST_GLOBALS%%

daemon off;

# an idle thread counts as -1 waiting tasks: with max_queue=0 the pool takes
# a task only while its thread is idle
thread_pool refuse threads=1 max_queue=0;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        modsecurity on;
        modsecurity_log_thread_pool refuse;
        modsecurity_rules '
            SecRuleEngine On
            SecRule ARGS:what "@streq p5" "id:72,phase:5,log,auditlog,pass"
            SecRule ARGS:what "@streq slow" "id:74,phase:5,pass,nolog,chain"
                SecRule REQUEST_URI "@inspectFile %%TESTDIR%%/sleep.sh" "t:none"
            SecAuditEngine RelevantOnly
            SecAuditLogParts ABH
            SecAuditLog %%TESTDIR%%/audit.txt
            SecAuditLogType Serial
            SecAuditLogStorageDir %%TESTDIR%%/
        ';

        location / {
        }
    }
}

EOF2

$t->write_file('index.html', 'INDEX');
$t->write_file('sleep.sh', "#!/bin/sh\nsleep 1\n");
chmod(0755, $t->testdir() . '/sleep.sh');
$t->try_run('no modsecurity_log_thread_pool')->plan(5);

###############################################################################

# the first request keeps the pool's only thread busy for a second, so the
# pool refuses the post of the second one

like(http_get('/index.html?what=slow'), qr/INDEX/, 'first request passes');
select undef, undef, undef, 0.3;
like(http_get('/index.html?what=p5'), qr/INDEX/, 'second request passes');

my $audit = '';
for (1 .. 30) {
	$audit = $t->read_file('audit.txt') if -e $t->testdir() . '/audit.txt';
	last if $audit =~ /\[id "72"\]/;
	select undef, undef, undef, 0.1;
}

like($audit, qr/\[id "72"\]/, 'refused post logged inline');

my $log = $t->read_file('error.log');
like($log, qr/queue overflow/, 'post refused by the pool');
like($log, qr/processing inline/, 'inline fallback warned');

###############################################################################
