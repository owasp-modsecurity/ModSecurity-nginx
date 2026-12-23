"""Offline tests for pinned-asset verification and automated PR lifecycle.

Uses local Git repositories, a mocked gh CLI and synthetic archives; never
contacts the public GitHub API and needs no credentials.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = Path("win32/docker/Dockerfile")
README = Path("win32/README.md")
UPDATER = Path(".github/scripts/update-pinned-versions.sh")
PUBLISHER = Path(".github/scripts/update-pinned-versions-pr.sh")
PINS = Path(".github/scripts/resolve-nginx-ref.sh")
ISSUE = "https://github.com/PCRE2Project/pcre2/releases/tag/pcre2-99.99"

GH_DOUBLE = r'''
import json
import os
from pathlib import Path
import subprocess
import sys

root = Path(os.environ["UPDATE_FIXTURES"])
args = sys.argv[1:]
with (root / "gh-calls.jsonl").open("a") as log:
    log.write(json.dumps(args) + "\n")

def output(value):
    if "--jq" in args:
        query = args[args.index("--jq") + 1]
        proc = subprocess.run(["jq", "-r", query], input=json.dumps(value), text=True)
        raise SystemExit(proc.returncode)
    print(json.dumps(value))

def pull_requests():
    """The pull requests that GitHub's list endpoint returns for the -f fields"""
    fields = dict(args[i + 1].split("=", 1) for i, arg in enumerate(args) if arg == "-f")
    owner, _, branch = fields.get("head", ":").partition(":")
    pulls = json.loads((root / "pulls.json").read_text()) if (root / "pulls.json").exists() else []
    return [pull for pull in pulls
            if pull["state"] == fields.get("state", "open")
            and pull["base"]["ref"] == fields.get("base", pull["base"]["ref"])
            and (not branch or pull["head"]["ref"] == branch
                 and pull["head"]["repo"]["full_name"].split("/")[0] == owner)]

if args[0] == "api" and "PATCH" in args:
    if (root / "fail-patch").exists():
        raise SystemExit(1)
    if "-F" in args:
        body = args[args.index("-F") + 1]
        if body.startswith("body=@"):
            (root / "patched-body.md").write_text(Path(body[len("body=@"):]).read_text())
    print("https://example.invalid/local-test/pull/17")
elif args[0] == "api":
    endpoint = next((arg for arg in args if arg.startswith("repos/")), "")
    if endpoint.endswith("/releases?per_page=100"):
        if (root / "fail-releases").exists():
            raise SystemExit(1)
        releases = root / (endpoint.split("/")[2] + "-releases.json")
        output(json.loads(releases.read_text()) if releases.exists() else [])
    elif endpoint == "repos/local-test/repository/pulls":
        if (root / "fail-pr-list").exists():
            raise SystemExit(1)
        output(pull_requests())
    elif endpoint.startswith("repos/local-test/repository/pulls/") and endpoint.endswith("/commits?per_page=100"):
        if (root / "fail-commits").exists():
            raise SystemExit(1)
        output(json.loads((root / "commits.json").read_text()))
    elif endpoint.startswith("repos/local-test/repository/pulls/"):
        if (root / "fail-pr-read").exists():
            raise SystemExit(1)
        output(next(pull for pull in json.loads((root / "pulls.json").read_text())
                    if pull["number"] == int(endpoint.rsplit("/", 1)[1])))
    elif endpoint.startswith("repos/local-test/repository/issues/") and endpoint.endswith("/events?per_page=100"):
        if (root / "fail-events").exists():
            raise SystemExit(1)
        output(json.loads((root / "events.json").read_text()))
    else:
        raise SystemExit("unexpected API request " + repr(args))
elif args[:2] == ["attestation", "verify"]:
    if not Path(args[2]).is_file() or (root / "fail-attestation").exists():
        raise SystemExit(1)
elif args[:2] == ["pr", "create"]:
    print("https://example.invalid/local-test/pull/17")
else:
    raise SystemExit("unexpected gh command " + repr(args))
'''

class PinnedAutomationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        missing = [command for command in ("bash", "git", "jq", "tar", "sha256sum")
                   if not shutil.which(command)]
        if missing:
            raise RuntimeError("Missing test tools: " + ", ".join(missing))

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="modsecurity-pinned-")
        self.addCleanup(temporary.cleanup)
        self.temp = Path(temporary.name)
        self.repo = self.temp / "repo"
        self.fixtures = self.temp / "fixtures"
        self.runner_temp = self.temp / "runner"
        for folder in (self.repo, self.fixtures, self.runner_temp, self.temp / "bin"):
            folder.mkdir()
        for relative in (UPDATER, PUBLISHER, PINS, DOCKERFILE, README):
            dest = self.repo / relative
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / relative, dest)
        gh = self.temp / "bin" / "gh"
        gh.write_text("#!" + sys.executable + "\n" + textwrap.dedent(GH_DOUBLE))
        gh.chmod(0o755)
        self.env = os.environ.copy()
        self.env.update({
            "PATH": str(gh.parent) + os.pathsep + self.env["PATH"],
            "UPDATE_FIXTURES": str(self.fixtures),
            "TMPDIR": str(self.runner_temp),
            "RUNNER_TEMP": str(self.runner_temp),
            "UPDATE": "pinned-versions",
            "BASE": "master",
            "BRANCH": "bot/update-pinned-versions/master",
            "GITHUB_SERVER_URL": "https://example.invalid",
            "GITHUB_REPOSITORY": "local-test/repository",
            "GITHUB_RUN_ID": "1",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_ALLOW_PROTOCOL": "file",
        })
        self.changes = self.runner_temp / "changes.md"
        self.rejected = self.runner_temp / "rejected.txt"
        self.bot_head = "0" * 40
        self._commits("github-actions[bot]")
        self.pins_before = (self.repo / PINS).read_text()
        self.pcre_version = re.search(
            r'^PCRE2_VERSION="([^"]+)"', self.pins_before, re.M
        ).group(1)
        self.archive = self.fixtures / "pcre2-99.99.tar.gz"
        self._archive("pcre2-99.99/")
        curl = self.temp / "bin" / "curl"
        curl.write_text(
            "#!" + sys.executable + "\n"
            "from pathlib import Path\nimport os, shutil, sys\n"
            "args = sys.argv[1:]\n"
            "asset = args[-1].rsplit('/', 1)[1]\n"
            "shutil.copyfile(Path(os.environ['UPDATE_FIXTURES']) / asset, args[args.index('-o') + 1])\n"
        )
        curl.chmod(0o755)
        self._release(hashlib.sha256(self.archive.read_bytes()).hexdigest())

    def _archive(self, directory):
        with tarfile.open(self.archive, "w:gz") as archive:
            item = tarfile.TarInfo(directory)
            item.type = tarfile.DIRTYPE
            archive.addfile(item)

    def _release(self, sha):
        self._fixture("pcre2-releases.json", [
            self._published("pcre2-99.99", {"pcre2-99.99.tar.gz": sha})])

    @staticmethod
    def _published(tag, assets):
        """A release of GitHub's REST API; assets: SHA-256 sums by file name"""
        return {
            "tag_name": tag, "draft": False, "prerelease": False,
            "assets": [{"name": name, "digest": "sha256:" + sha} for name, sha in assets.items()],
        }

    def _asset(self, name):
        """A file that curl finds under this name; returns its SHA-256 sum"""
        (self.fixtures / name).write_text("content of " + name)
        return hashlib.sha256((self.fixtures / name).read_bytes()).hexdigest()

    def _run(self, *args, check=True):
        result = subprocess.run(args, cwd=self.repo, env=self.env, text=True, capture_output=True)
        if check:
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result

    def _git(self):
        self._run("git", "init", "-q", "-b", "master")
        self._run("git", "config", "user.name", "Pinned automation fixture")
        self._run("git", "config", "user.email", "pinned@example.invalid")
        self._run("git", "add", ".")
        self._run("git", "commit", "-qm", "Fixture base")
        remote = self.temp / "remote.git"
        self._run("git", "init", "-q", "--bare", str(remote))
        self._run("git", "remote", "add", "origin", str(remote))
        base = self._run("git", "rev-parse", "HEAD").stdout.strip()
        # the branch of an earlier proposal
        self._run("git", "commit", "-q", "--allow-empty", "-m", "Earlier proposal")
        self._run("git", "push", "-q", "origin", "HEAD:refs/heads/" + self.env["BRANCH"])
        self.bot_head = self._run("git", "rev-parse", "HEAD").stdout.strip()
        self._run("git", "reset", "-q", "--hard", base)
        return base

    def _remote_head(self):
        return self._run("git", "ls-remote", "origin", "refs/heads/" + self.env["BRANCH"]).stdout.split()[0]

    def _commits(self, *authors, committer="github-actions[bot]"):
        """The commits of the open pull request; None: GitHub knows no user"""
        self._fixture("commits.json", [
            {"sha": str(i) * 40, "author": author and {"login": author}, "committer": {"login": committer}}
            for i, author in enumerate(authors, 1)])

    def _update(self):
        """Both steps of the workflow before the last one"""
        result = self._run("bash", str(PUBLISHER), str(self.rejected), "rejected", check=False)
        if result.returncode != 0:
            return result
        return self._run("bash", str(UPDATER), str(self.changes), str(self.rejected), check=False)

    def _publish(self, outcome="success", expected=0):
        result = self._run("bash", str(PUBLISHER), str(self.changes), outcome, check=False)
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        return result

    def _fixture(self, name, data):
        (self.fixtures / name).write_text(json.dumps(data))

    def _pull(self, number=17, source="local-test/repository", author="github-actions[bot]",
              state="open", title="ci: update the pinned versions to PCRE2 99.99",
              body="Existing proposal", mergeable=True):
        """A pull request from the update branch, as GitHub's REST API describes it"""
        return {
            "number": number, "state": state, "title": title, "body": body, "merged_at": None,
            "user": {"login": author}, "mergeable": mergeable,
            "head": {"ref": self.env["BRANCH"], "sha": self.bot_head, "repo": {"full_name": source}},
            "base": {"ref": self.env["BASE"], "repo": {"full_name": "local-test/repository"}},
        }

    def _pulls(self, *pulls):
        self._fixture("pulls.json", pulls)

    @staticmethod
    def _line(name="PCRE2", version="99.99"):
        return f"- {name} 10.1 → {version} (https://github.com/example/example/releases/tag/{version})\n"

    def _closed(self, marker=True, manually_reclosed=False):
        body = "Original body\n\n" + self._line()
        if marker:
            body += "\n<!-- modsecurity-nginx-update:pinned-versions:withdrawn -->"
        self._pulls(self._pull(state="closed", body=body))
        events = [{
            "event": "closed", "created_at": "2026-01-01T10:00:00Z",
            "actor": {"login": "github-actions[bot]"},
        }]
        if manually_reclosed:
            events.append({
                "event": "closed", "created_at": "2026-01-02T10:00:00Z",
                "actor": {"login": "maintainer"},
            })
        self._fixture("events.json", [events])

    def _patched(self):
        """The pull request paths that the script changed"""
        return [arg for call in self._calls() if "PATCH" in call
                for arg in call if arg.startswith("repos/")]

    def _created(self):
        return any(call[:2] == ["pr", "create"] for call in self._calls())

    def _calls(self):
        path = self.fixtures / "gh-calls.jsonl"
        return [json.loads(row) for row in path.read_text().splitlines()] if path.exists() else []

    def test_digest_verified_before_pin_changes(self):
        result = self._update()
        self.assertEqual(result.returncode, 1)
        self.assertIn('PCRE2_VERSION="99.99"', (self.repo / PINS).read_text())
        self.assertIn('PCRE2_SHA256="' + hashlib.sha256(self.archive.read_bytes()).hexdigest() + '"',
                      (self.repo / PINS).read_text())

    def test_mismatched_sha256_never_updates(self):
        self._release("0" * 64)
        result = self._update()
        self.assertEqual(result.returncode, 1)
        self.assertIn("does not match the digest", result.stdout)
        self.assertEqual((self.repo / PINS).read_text(), self.pins_before)
        self.assertEqual(self.changes.read_text(), "")

    def test_wrong_archive_layout_never_updates(self):
        self._archive("wrong-folder/")
        self._release(hashlib.sha256(self.archive.read_bytes()).hexdigest())
        result = self._update()
        self.assertEqual(result.returncode, 1)
        self.assertIn("does not hold only", result.stdout)
        self.assertEqual((self.repo / PINS).read_text(), self.pins_before)

    def test_release_api_failure_preserves_pins(self):
        (self.fixtures / "fail-releases").touch()
        result = self._update()
        self.assertEqual(result.returncode, 1)
        self.assertEqual((self.repo / PINS).read_text(), self.pins_before)

    def test_new_pull_request_for_verified_partial_update(self):
        base = self._git()
        self.assertEqual(self._update().returncode, 1)
        self._publish(outcome="failure")
        self.assertNotEqual(base, self._run("git", "rev-parse", "HEAD").stdout.strip())
        names = self._run("git", "diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD").stdout
        self.assertEqual(names.strip(), str(PINS))
        self.assertTrue(any(x[:2] == ["pr", "create"] for x in self._calls()))

    def _changed_lines(self):
        """The lines that the update added, by file"""
        added = {}
        for line in self._run("git", "diff", "-U0").stdout.splitlines():
            if line.startswith("+++ b/"):
                lines = added.setdefault(line[len("+++ b/"):], [])
            elif line.startswith("+"):
                lines.append(line[1:])
        return added

    def test_libmodsecurity_package_of_the_docker_image(self):
        self._git()
        (self.fixtures / "pcre2-releases.json").unlink()
        package = "libmodsecurity-v3.99.0-windows-x64.zip"
        sha = self._asset(package)
        other = "0" * 64
        # v2.9 releases are newer at times, and have no such package
        self._fixture("ModSecurity-releases.json", [
            self._published("v4.0.0", {"libmodsecurity-v4.0.0-windows-x64.zip": other}),
            self._published("v2.99.0", {"modsecurity-v2.99.0.tar.gz": other}),
            self._published("v3.99.0", {
                "libmodsecurity-v3.99.0-windows-x64-debug.zip": other,
                package: sha,
                "libmodsecurity-v3.99.0-windows-x86.zip": other,
                "modsecurity-v3.99.0.tar.gz": other,
            }),
        ])
        self.assertEqual(self._update().returncode, 1)
        self.assertEqual(self._changed_lines(), {str(DOCKERFILE): [
            "ARG MOD_SECURITY_VERSION=3.99.0", "ARG MOD_SECURITY_SHA256=" + sha]})
        self.assertRegex(self.changes.read_text(), r"^- libModSecurity [0-9.]+ → 3\.99\.0 "
                         r"\(https://github\.com/owasp-modsecurity/ModSecurity/releases/tag/v3\.99\.0\)\n$")
        verified = [call for call in self._calls() if call[0] == "attestation"]
        self.assertEqual([[Path(call[2]).name, *call[3:]] for call in verified], [[
            package, "-R", "owasp-modsecurity/ModSecurity",
            "--signer-workflow", "owasp-modsecurity/ModSecurity/.github/workflows/release-windows.yml",
            "--source-ref", "refs/tags/v3.99.0"]])
        self._publish(outcome="failure")
        self.assertTrue(self._created())
        self.assertIn("raise `LIBMODSECURITY_VERSION`", (self.runner_temp / "body.md").read_text())

    def test_libmodsecurity_package_without_an_attestation_is_rejected(self):
        self._git()
        package = "libmodsecurity-v3.99.0-windows-x64.zip"
        self._fixture("ModSecurity-releases.json", [self._published("v3.99.0", {package: self._asset(package)})])
        (self.fixtures / "fail-attestation").touch()
        result = self._update()
        self.assertEqual(result.returncode, 1)
        self.assertIn("has no build provenance attestation of the release workflow for v3.99.0", result.stdout)
        # the other updates are still proposed, without the note for test.yml
        self.assertEqual(list(self._changed_lines()), [str(PINS)])
        self.assertNotIn("libModSecurity", self.changes.read_text())
        self._publish(outcome="failure")
        self.assertNotIn("LIBMODSECURITY_VERSION", (self.runner_temp / "body.md").read_text())

    def test_conan_link_without_a_sum_in_the_repository(self):
        self._git()
        (self.fixtures / "pcre2-releases.json").unlink()
        major = re.search(r"\[Conan package manager ([0-9]+)\.", (self.repo / README).read_text()).group(1)
        version = major + ".999.0"
        installer = f"conan-{version}-windows-x86_64-installer.exe"
        releases = [self._published(version, {installer: self._asset(installer)})]
        self._fixture("conan-releases.json", releases)
        self.assertEqual(self._update().returncode, 1)
        self.assertEqual(self._changed_lines(), {str(README): [
            f" * [Conan package manager {version}]"
            f"(https://github.com/conan-io/conan/releases/download/{version}/{installer})"]})
        self._publish(outcome="failure")
        self.assertTrue(self._created())

    def test_conan_link_must_be_unique(self):
        readme = self.repo / README
        link = re.search(r"^ \* \[Conan package manager .*\n", readme.read_text(), re.M).group(0)
        readme.write_text(readme.read_text().replace(link, link + link))
        result = self._update()
        self.assertEqual(result.returncode, 1)
        self.assertIn("no single version and SHA-256 line for CONAN", result.stdout)

    def test_commits_of_others_are_kept(self):
        for updated in (False, True):
            self.setUp()
            self._git()
            self._pulls(self._pull())
            if updated:
                self._update()
            for authors, committer in (
                (("github-actions[bot]", "maintainer"), "github-actions[bot]"),
                (("github-actions[bot]", None), "github-actions[bot]"),
                (("github-actions[bot]",), "maintainer"),
            ):
                with self.subTest(authors=authors, committer=committer, updated=updated):
                    self._commits(*authors, committer=committer)
                    self.assertIn("has commits of others", self._publish().stdout)
                    self.assertEqual(self._remote_head(), self.bot_head)
                    self.assertEqual(self._patched(), [])

    def test_branch_that_moves_during_the_run_is_kept(self):
        self._git()
        self._pulls({**self._pull(), "head": {**self._pull()["head"], "sha": "1" * 40}})
        self._update()
        self.assertIn("Could not push", self._publish(expected=1).stdout)
        self.assertEqual(self._remote_head(), self.bot_head)

    def test_unreadable_commits_change_nothing(self):
        for updated in (True, False):
            with self.subTest(updated=updated):
                self.setUp()
                self._git()
                self._pulls(self._pull())
                (self.fixtures / "fail-commits").touch()
                if updated:
                    self._update()
                self._publish(expected=1)
                self.assertEqual(self._remote_head(), self.bot_head)
                self.assertEqual(self._patched(), [])

    def test_failed_check_keeps_the_updates_of_the_open_proposal(self):
        # the other pins have no release in the fixtures: their checks fail
        two = self._line() + self._line("Git for Windows", "2.99.0")
        for body, outcome, kept in ((two, "failure", True), (two, "success", False),
                                    (self._line(), "failure", False),
                                    (self._line(version="99.98"), "failure", False)):
            with self.subTest(body=body, outcome=outcome):
                self.setUp()
                self._git()
                self._pulls(self._pull(body=body.replace("\n", "\r\n")))
                self._update()
                output = self._publish(outcome=outcome).stdout
                self.assertEqual("also proposes Git for Windows: leaving it alone" in output, kept)
                self.assertEqual(self._remote_head() == self.bot_head, kept)
                self.assertEqual(self._patched() == [], kept)

    def test_unreadable_list_of_rejected_updates_stops_the_update(self):
        self._git()
        result = self._run("bash", str(UPDATER), str(self.changes), str(self.rejected), check=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn("cannot read the rejected updates", result.stdout)
        self.assertEqual(self._run("git", "diff", "--name-only").stdout, "")

    def test_failed_check_tells_the_openssl_series_apart(self):
        for proposed, kept in (("4.99.0", True), ("3.5.98", False)):
            with self.subTest(proposed=proposed):
                self.setUp()
                self._git()
                self._pulls(self._pull(body=self._line("OpenSSL", proposed)))
                pins = self.repo / PINS
                pins.write_text(re.sub(r'(OPENSSL3_SHA256=")[0-9a-f]+', r"\g<1>" + "a" * 64, pins.read_text()))
                self.changes.write_text(self._line("OpenSSL", "3.5.99"))
                output = self._publish(outcome="failure").stdout
                self.assertEqual("also proposes OpenSSL 4: leaving it alone" in output, kept)
                self.assertEqual(self._patched() == [], kept)

    def test_branch_with_the_same_update_is_rebuilt_only_after_a_conflict(self):
        base = self._git()
        self._update()
        self._publish(outcome="failure")
        self.bot_head = self._remote_head()
        self.assertEqual(self.bot_head, self._run("git", "rev-parse", "HEAD").stdout.strip())
        # master has moved on, in another file
        self._run("git", "switch", "-q", "master")
        self._run("git", "branch", "-q", "-D", self.env["BRANCH"])
        self._run("git", "commit", "-q", "--allow-empty", "-m", "Next commit of master")
        self.assertNotEqual(base, self._run("git", "rev-parse", "HEAD").stdout.strip())
        for mergeable, rebuilt in ((True, False), (None, False), (False, True)):
            with self.subTest(mergeable=mergeable):
                self._pulls(self._pull(body=self._line(), mergeable=mergeable))
                self._update()
                self._publish()
                self.assertEqual(self._remote_head() != self.bot_head, rebuilt)
                self._run("git", "switch", "-q", "master")
                self._run("git", "branch", "-q", "-D", self.env["BRANCH"])

    def test_no_changes_after_failed_check_does_not_close(self):
        self._git()
        self._pulls(self._pull())
        self._publish(outcome="failure")
        self.assertFalse(any("state=closed" in x for row in self._calls() for x in row))

    def test_successful_no_change_withdraws_bot_pr(self):
        self._git()
        self._pulls(self._pull())
        self._publish()
        body = (self.fixtures / "patched-body.md").read_text()
        self.assertIn("modsecurity-nginx-update:pinned-versions:withdrawn", body)
        self.assertTrue(any("state=closed" in x for row in self._calls() for x in row))

    def test_no_change_without_existing_pr(self):
        self._git()
        self._publish()
        self.assertFalse(any(x[:2] == ["pr", "create"] for x in self._calls()))

    def test_other_authors_and_repositories_are_protected(self):
        for author, source in (
            ("maintainer", "local-test/repository"),
            ("github-actions[bot]", "someone-else/repository"),
        ):
            with self.subTest(author=author, source=source):
                self._git() if not (self.repo / ".git").exists() else None
                self._pulls(self._pull(author=author, source=source))
                self._publish()
                self.assertFalse((self.fixtures / "patched-body.md").exists())

    # A branch of the same name in a fork, or in another repository of the
    # same owner: GitHub lists the newest pull request first.
    FORKS = ("someone-else/repository", "local-test/renamed-fork")

    def test_fork_pr_does_not_hold_back_the_update_of_the_bot_pr(self):
        self._git()
        self._pulls(*(self._pull(number=18 + i, source=source)
                      for i, source in enumerate(self.FORKS)), self._pull())
        self.assertEqual(self._update().returncode, 1)
        self._publish(outcome="failure")
        self.assertEqual(self._patched(), ["repos/local-test/repository/pulls/17"])
        self.assertFalse(self._created())

    def test_fork_pr_does_not_hold_back_the_withdrawal_of_the_bot_pr(self):
        self._git()
        self._pulls(*(self._pull(number=18 + i, source=source)
                      for i, source in enumerate(self.FORKS)), self._pull())
        self._publish()
        self.assertEqual(self._patched(), ["repos/local-test/repository/pulls/17"])
        self.assertTrue(any("state=closed" in call for call in self._calls()))

    def test_fork_pr_is_not_the_bot_pr(self):
        for state in ("open", "closed"):
            for source in self.FORKS:
                with self.subTest(state=state, source=source):
                    self.setUp()
                    self._git()
                    self._pulls(self._pull(state=state, source=source, author="someone-else"))
                    self.assertEqual(self._update().returncode, 1)
                    self._publish(outcome="failure")
                    self.assertTrue(self._created())
                    self.assertEqual(self._patched(), [])

    def test_pull_request_of_a_maintainer_is_not_overwritten(self):
        base = self._git()
        self._pulls(self._pull(author="maintainer"))
        self.assertEqual(self._update().returncode, 1)
        result = self._publish(outcome="failure", expected=1)
        self.assertIn("refusing to overwrite it", result.stdout)
        self.assertEqual(base, self._run("git", "rev-parse", "HEAD").stdout.strip())
        self.assertEqual(self._patched(), [])

    def test_github_pr_read_error_does_not_close(self):
        self._git()
        self._pulls(self._pull())
        (self.fixtures / "fail-pr-read").touch()
        self._publish(expected=1)

    def test_github_pr_list_error_does_not_close(self):
        self._git()
        (self.fixtures / "fail-pr-list").touch()
        self._publish(expected=1)

    def test_github_patch_error_does_not_complete_withdrawal(self):
        self._git()
        self._pulls(self._pull())
        (self.fixtures / "fail-patch").touch()
        self._publish(expected=1)

    def test_manual_rejection_prevents_new_proposal(self):
        base = self._git()
        self._closed(marker=False)
        self.assertIn("99.99 was rejected in a closed pull request", self._update().stdout)
        self.assertEqual(self.changes.read_text(), "")
        self._publish(outcome="failure")
        self.assertEqual(base, self._run("git", "rev-parse", "HEAD").stdout.strip())

    def test_rejection_holds_for_each_update_whatever_the_title(self):
        for lines, rejected in (
            (self._line("OpenSSL", "4.2.0") + self._line(), ["OpenSSL 4.2.0", "PCRE2 99.99"]),
            (self._line("Git for Windows", "2.99.0"), ["Git for Windows 2.99.0"]),
            (self._line(version="99.98"), ["PCRE2 99.98"]),
            ("No list, but PCRE2 99.99\n", []),
        ):
            with self.subTest(rejected=rejected):
                self.setUp()
                self._git()
                self._pulls(self._pull(state="closed", title="Another title", body=lines.replace("\n", "\r\n")),
                            {**self._pull(number=16, state="closed", body=self._line("zlib", "1.4.1")),
                             "merged_at": "2026-01-01T10:00:00Z"})
                self._update()
                self.assertEqual(self.rejected.read_text().splitlines(), rejected)
                self.assertEqual(self.changes.read_text() == "", "PCRE2 99.99" in rejected)

    def test_open_proposal_without_the_rejected_update_is_withdrawn(self):
        # master has the zlib of the open proposal by now, and PCRE2 99.99 was
        # rejected before: nothing is left to propose
        self._git()
        self._pulls(self._pull(body=self._line("zlib", "1.4.1")),
                    self._pull(number=16, state="closed", body=self._line()))
        self._update()
        self._publish()
        self.assertEqual(self._patched(), ["repos/local-test/repository/pulls/17"])
        self.assertTrue(any("state=closed" in call for call in self._calls()))

    def test_automatically_withdrawn_proposal_can_be_recreated(self):
        base = self._git()
        self._closed()
        self.assertEqual(self._update().returncode, 1)
        self._publish(outcome="failure")
        self.assertNotEqual(base, self._run("git", "rev-parse", "HEAD").stdout.strip())

    def test_reopened_then_manually_rejected_is_not_recreated(self):
        base = self._git()
        self._closed(manually_reclosed=True)
        self.assertEqual(self._update().returncode, 1)
        self._publish(outcome="failure")
        self.assertEqual(base, self._run("git", "rev-parse", "HEAD").stdout.strip())

    def test_event_api_failure_stops_publication(self):
        base = self._git()
        self._closed()
        (self.fixtures / "fail-events").touch()
        result = self._update()
        self.assertEqual(result.returncode, 1)
        self.assertIn("Could not read the close events", result.stdout)
        self.assertFalse(self.changes.exists())
        self.assertEqual(base, self._run("git", "rev-parse", "HEAD").stdout.strip())

    def test_unrelated_file_change_is_rejected(self):
        unrelated = self.repo / "unrelated.txt"
        unrelated.write_text("before\n")
        base = self._git()
        self.assertEqual(self._update().returncode, 1)
        unrelated.write_text("after\n")
        self._publish(outcome="failure", expected=1)
        self.assertEqual(base, self._run("git", "rev-parse", "HEAD").stdout.strip())


if __name__ == "__main__":
    unittest.main()
