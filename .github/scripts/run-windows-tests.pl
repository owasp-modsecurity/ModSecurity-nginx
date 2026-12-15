#!/usr/bin/perl
#
# Runs nginx test files on Windows one at a time, each with a time limit:
#
#   perl run-windows-tests.pl modsecurity*.t
#
# The patterns are expanded here (cmd does not expand wildcards). Each file
# runs as "perl <file>"; its output goes to a log file that is copied here
# as it grows, so its TAP output and the name of the file appear in the log
# as they happen (under prove they came in blocks, and a job that stopped
# did not show which file it stopped in).
#
# A file that has not finished after TEST_FILE_TIMEOUT seconds (default 120)
# is killed together with the nginx processes it started, and the next file
# runs. Before the kill the perl and nginx processes (with their thread
# counts) and the TCP sockets on 127.0.0.1 are listed, after it the end of
# the file's error.log.
#
# Files that start a daemon with run_daemon() have now and then stopped on
# the Windows runners before their first test, and passed when run again.
# So a file killed before it printed any test result runs again, up to
# TEST_FILE_RETRIES more times (default 1), if the rerun can end within
# TEST_RETRY_BUDGET seconds (default 420) from the start of the script,
# which leaves the remaining files time within the step's limit. A file
# that passes on a later run is reported as a warning and does not fail the
# job; it is listed under "retried" in the summary. A file that fails, is
# killed after a test result, or exits while it is being killed, is not run
# again. The script exits with 1 if any file failed or was still killed on
# its last run.

use strict;
use warnings;

use File::Spec;
use POSIX qw(WNOHANG);
use Time::HiRes qw(sleep time);

$| = 1;

my $timeout = $ENV{TEST_FILE_TIMEOUT} || 120;
my $budget = number('TEST_RETRY_BUDGET', 420);
my $retries = number('TEST_FILE_RETRIES', 1);

my @files = sort map { glob } @ARGV;
die "usage: $0 <test file or pattern>...\n" unless @files;

my (@failed, @killed, @retried);
my $started = time;
my $runs = 0;

for my $file (@files) {
	for my $run (1 .. $retries + 1) {
		print "=== $file", ($run > 1 ? " (run $run)" : ""), "\n";

		my $result = run_file($file, $run <= $retries);

		if ($result eq 'rerun') {
			next;

		} elsif ($result eq 'killed') {
			push @killed, $file;

		} elsif ($result eq 'failed') {
			push @failed, $file;

		} elsif ($run > 1) {
			print "::warning::$file: passed on run $run, killed"
				. " before its first test result on the earlier"
				. " run(s)\n";
			push @retried, $file;
		}

		last;
	}
}

printf "\n%d files in %.0fs: %d failed, %d killed after %ds,"
	. " %d passed only on a later run\n",
	scalar @files, time - $started, scalar @failed, scalar @killed,
	$timeout, scalar @retried;
print "failed: $_\n" for @failed;
print "killed: $_\n" for @killed;
print "retried: $_\n" for @retried;

exit(@failed || @killed ? 1 : 0);

# Runs one file and returns 'ok', 'failed', 'killed', or 'rerun' for a
# file killed before its first test result while $again (a rerun is left)
# is true and the budget allows a rerun: that kill is a warning, any other
# an error (also when the file prints a result or exits during the kill).

sub run_file {
	my ($file, $again) = @_;

	# one name per run: a killed process may still hold the last one
	my $log = File::Spec->catfile(File::Spec->tmpdir,
		"run-windows-tests-$$-" . ++$runs . ".log");

	open my $stdout, '>&', \*STDOUT or die "cannot dup STDOUT: $!\n";
	open my $stderr, '>&', \*STDERR or die "cannot dup STDERR: $!\n";
	open STDOUT, '>', $log or die "cannot write $log: $!\n";
	open STDERR, '>&', \*STDOUT or die "cannot dup STDOUT: $!\n";

	# returns the process id without waiting for it (perlport, system)
	my $pid = system(1, $^X, $file);
	my $error = $!;

	open STDOUT, '>&', $stdout or die "cannot restore STDOUT: $!\n";
	open STDERR, '>&', $stderr or die "cannot restore STDERR: $!\n";
	$| = 1;
	die "cannot start $file: $error\n" if $pid <= 0;

	open my $out, '<', $log or die "cannot read $log: $!\n";

	my $start = time;
	my $tested = 0;
	my $status;
	my $line = '';

	# copies what the file has printed since the last call; a line is
	# checked for a test result once it is complete
	my $copy = sub {
		while (defined(my $part = <$out>)) {
			print $part;
			$line .= $part;
			next unless $line =~ /\n\z/;
			$tested = 1 if $line =~ /^(?:not )?ok \d/;
			$line = '';
		}
		seek $out, 0, 1;
	};

	while (time - $start < $timeout) {
		if (waitpid($pid, WNOHANG) == $pid) {
			$status = $?;
			last;
		}
		$copy->();
		sleep 0.2;
	}

	# it may have ended during the last sleep
	$status = $? if !defined $status && waitpid($pid, WNOHANG) == $pid;

	$copy->();

	if (!defined $status) {
		# about 20 seconds for the kill and the listings below
		my $retry = $again && !$tested
			&& time - $started + 20 + $timeout <= $budget;

		printf "::%s::%s: not finished after %ds%s, killing it and"
			. " its nginx processes%s\n",
			$retry ? 'warning' : 'error', $file, $timeout,
			$tested ? ' (after a test result)' : '',
			$retry ? ', it runs again'
			: $again && !$tested ? ', no time left to run it again'
			: '';
		show_processes();
		my $exited = waitpid($pid, WNOHANG) == $pid;
		# a reaped pid may already belong to another process
		system("taskkill /F /T /PID $pid") unless $exited;
		my $end = time + 10;
		my $gone = $exited;
		sleep 0.2 until $gone
			|| ($gone = waitpid($pid, WNOHANG) == $pid)
			|| time >= $end;
		print "::warning::$file: perl process $pid still there\n"
			unless $gone;
		# an nginx that the test file did not start as its own child
		system("taskkill /F /IM nginx.exe >NUL 2>&1");
		$copy->();
		$tested = 1 if $line =~ /^(?:not )?ok \d/;
		close $out;
		remove($log);
		show_error_log();

		# a test result printed, or an exit, between the warning and
		# the kill
		if ($retry && ($tested || $exited)) {
			printf "::error::%s: %s before the kill, not run"
				. " again\n", $file, $tested
				? 'printed a test result' : 'exited';
			$retry = 0;
		}

		return $retry ? 'rerun' : 'killed';
	}

	close $out;
	remove($log);

	my $elapsed = time - $start;

	if ($status != 0) {
		printf "::error::%s: FAILED, exit status %d (%.1fs)\n",
			$file, $status >> 8, $elapsed;
		return 'failed';
	}

	printf "=== %s: ok (%.1fs)\n", $file, $elapsed;
	return 'ok';
}

# Removes a log file; a process that still holds it keeps it there.

sub remove {
	my ($log) = @_;
	unlink $log or print "::warning::cannot remove $log: $!\n";
}

# A whole number from the environment, or the default if it is not set.

sub number {
	my ($name, $default) = @_;
	my $value = $ENV{$name};
	return $default unless defined $value && length $value;
	die "$name must be a whole number\n" unless $value =~ /^\d+$/;
	return $value;
}

# What a stopped file is doing: its perl and nginx processes (on Windows
# perl's fork() makes a thread, so the daemons that run_daemon() starts and
# the waits for nginx are threads of the test's perl), and which test
# sockets are listening or connected.

sub show_processes {
	print "--- perl and nginx processes\n";
	system('tasklist /V /FI "IMAGENAME eq perl.exe"');
	system('tasklist /V /FI "IMAGENAME eq nginx.exe"');
	system('powershell -NoProfile -Command "Get-Process perl,nginx'
		. ' -ErrorAction SilentlyContinue | Format-Table -AutoSize'
		. ' Id,ProcessName,@{n=\'Threads\';e={$_.Threads.Count}},'
		. 'HandleCount,CPU"');

	print "--- TCP sockets on 127.0.0.1\n";
	print grep { /127\.0\.0\.1:/ } `netstat -ano -p TCP`;
	print "---\n";
}

# The error.log of the newest Test::Nginx directory, which a killed file
# leaves behind (its cleanup did not run), from where TEMP points.

sub show_error_log {
	my $tmp = $ENV{TEMP} || $ENV{TMP} || '.';
	my ($dir) = sort { -M $a <=> -M $b } grep { -d } glob("$tmp/nginx-test-*");
	return unless defined $dir && open my $fh, '<', "$dir/error.log";

	my @lines = <$fh>;
	close $fh;
	splice @lines, 0, @lines - 100 if @lines > 100;
	print "--- last lines of $dir/error.log\n", @lines, "---\n";
}
