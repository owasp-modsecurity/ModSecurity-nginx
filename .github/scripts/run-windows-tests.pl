#!/usr/bin/perl
#
# Runs nginx test files on Windows one at a time, each with a time limit:
#
#   perl run-windows-tests.pl modsecurity*.t
#
# The patterns are expanded here (cmd does not expand wildcards). Each file
# runs as "perl <file>", so its TAP output (Test::Builder flushes it) and the
# name of the file appear in the log as they happen; under prove they came in
# blocks, and a job that stopped did not show which file it stopped in.
#
# A file that has not finished after TEST_FILE_TIMEOUT seconds (default 120)
# is killed together with the nginx processes it started (they are listed
# before, and the end of its error.log after), and the next file runs. The
# script exits with 1 if any file failed or was killed.

use strict;
use warnings;

use POSIX qw(WNOHANG);
use Time::HiRes qw(sleep time);

$| = 1;

my $timeout = $ENV{TEST_FILE_TIMEOUT} || 120;
my @files = sort map { glob } @ARGV;
die "usage: $0 <test file or pattern>...\n" unless @files;

my (@failed, @killed);
my $started = time;

for my $file (@files) {
	print "=== $file\n";

	my $start = time;

	# returns the process id without waiting for it (perlport, system)
	my $pid = system(1, $^X, $file);
	die "cannot start $file: $!\n" if $pid <= 0;

	my $status;

	while (time - $start < $timeout) {
		if (waitpid($pid, WNOHANG) == $pid) {
			$status = $?;
			last;
		}
		sleep 0.2;
	}

	if (!defined $status) {
		print "::error::$file: not finished after ${timeout}s,"
			. " killing it and its nginx processes\n";
		system('tasklist /FI "IMAGENAME eq nginx.exe"');
		system("taskkill /F /T /PID $pid");
		my $end = time + 10;
		sleep 0.2 while waitpid($pid, WNOHANG) != $pid && time < $end;
		# an nginx that the test file did not start as its own child
		system("taskkill /F /IM nginx.exe >NUL 2>&1");
		show_error_log();
		push @killed, $file;
		next;
	}

	my $elapsed = time - $start;

	if ($status != 0) {
		printf "=== %s: FAILED, exit status %d (%.1fs)\n",
			$file, $status >> 8, $elapsed;
		push @failed, $file;
		next;
	}

	printf "=== %s: ok (%.1fs)\n", $file, $elapsed;
}

printf "\n%d files in %.0fs: %d failed, %d killed after %ds\n",
	scalar @files, time - $started, scalar @failed, scalar @killed, $timeout;
print "failed: $_\n" for @failed;
print "killed: $_\n" for @killed;

exit(@failed || @killed ? 1 : 0);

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
