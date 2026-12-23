"""Offline tests for the test matrix: validator, weekly updater, pull request.

Run from the repository root with Python 3, Bash, Git, jq and Mike Farah's yq:

    python3 -m unittest discover -s tests -p test_update_automation.py -v

The scripts and the step of test.yml that reads the matrix run in temporary
repositories. The gh double of test_pinned_automation.py, which covers the life
cycle of the pull requests, also answers for nginx and runner-images here.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

import test_pinned_automation as pinned

ROOT = Path(__file__).resolve().parents[1]
MATRIX = Path(".github/test-matrix.yml")
UPDATER = Path(".github/scripts/update-test-matrix.sh")
VALIDATOR = Path(".github/scripts/validate-test-matrix.sh")
RESOLVER = Path(".github/scripts/resolve-nginx-ref.sh")
WORKFLOWS = Path(".github/workflows")
ISSUE = "https://github.com/actions/runner-images/issues/12345"
IMAGE_README = "https://github.com/actions/runner-images/blob/main/"
NGINX_TAG = "https://github.com/nginx/nginx/releases/tag/"

BASE_MATRIX = """\
os:
  - ubuntu-24.04
  - ubuntu-26.04
windows_os:
  - windows-2022
  - windows-2025
windows_experimental:
  - windows-2025
nginx_version:
  - "master"
  - "1.31.x"  # mainline
  - "1.30.x"  # stable
  - "1.29.x"
"""

# The rows of the "Available Images" table, by the labels they name
IMAGES = (
    ("ubuntu-latest", "ubuntu-26.04"),
    ("ubuntu-24.04",),
    ("windows-2025", "windows-2025-vs2026"),
    ("windows-2022",),
)
NEW_UBUNTU = (("ubuntu-28.04",),) + IMAGES

# The announcement of actions/runner-images#15373, up to its check lists
VS2026_TITLE = ("[Windows] Visual Studio 2027 are now available; "
                "Visual Studio 2026 labels begin deprecation in December")
VS2026_BODY = """\
### Breaking changes

Windows Server 2025 and Windows 11 Arm64 images have been upgraded to Visual Studio 2027 and are now available.

The Visual Studio 2026 image labels `windows-2025-vs2026` and `windows-11-vs2026-arm` will begin deprecation on December 1, 2026. No label updates required to use the corresponding Visual Studio 2027 images\x20

### Target date

Visual Studio 2027 for Windows images are now available. Deprecation of the Visual Studio 2026 labels begins December 1, 2026.

### The motivation for the changes

The Windows images are moving to Visual Studio 2027. The version-specific Visual Studio 2026 labels are being deprecated as part of this transition.

### Possible impact

Workflows that continue to use `windows-2025-vs2026` or `windows-11-vs2026-arm` will be affected by the deprecation.\x20
Migrate to the corresponding Visual Studio 2027 label before the deprecation begins:

`windows-latest`
`windows-2025`
`windows-11-arm`
"""

# Answers the requests for nginx and runner-images from the fixture files, and
# leaves every other one to the double of test_pinned_automation.py below it.
GH_DOUBLE = r'''
import os
from pathlib import Path
import subprocess
import sys

fixture = {
    "repos/nginx/nginx/releases?per_page=100": "releases.json",
    "repos/actions/runner-images/readme": "runner-images.md",
    "repos/actions/runner-images/issues?labels=Announcement&state=open&per_page=100": "announcements.json",
}.get(next((arg for arg in sys.argv if arg.startswith("repos/")), ""))
if fixture:
    path = Path(os.environ["UPDATE_FIXTURES"]) / fixture
    if not path.exists():
        raise SystemExit(1)
    if "--jq" not in sys.argv:
        print(path.read_text(), end="")
        raise SystemExit(0)
    query = sys.argv[sys.argv.index("--jq") + 1]
    raise SystemExit(subprocess.run(["jq", "-r", query], input=path.read_text(), text=True).returncode)
''' + pinned.GH_DOUBLE


def release(version, kind):
    tag = "release-" + version
    return {
        "tag_name": tag, "html_url": NGINX_TAG + tag, "draft": False, "prerelease": False,
        "body": f"nginx-{version} {kind} version has been released." if kind else "Release notes",
    }


CURRENT_RELEASES = (release("1.31.0", "mainline"), release("1.30.0", "stable"))


class MatrixFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        missing = [tool for tool in ("bash", "git", "jq", "yq") if not shutil.which(tool)]
        if missing:
            raise RuntimeError("Missing test tools: " + ", ".join(missing))

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="modsecurity-matrix-")
        self.addCleanup(temporary.cleanup)
        self.temp = Path(temporary.name)
        self.repo = self.temp / "repo"
        self.fixtures = self.temp / "fixtures"
        self.bin = self.temp / "bin"
        for folder in (self.repo, self.fixtures, self.bin):
            folder.mkdir()
        for relative in (UPDATER, VALIDATOR, RESOLVER, pinned.PUBLISHER):
            (self.repo / relative).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / relative, self.repo / relative)
        (self.repo / WORKFLOWS).mkdir()
        self._workflow("runs-on: ubuntu-latest")
        self._double("gh", GH_DOUBLE)
        self.changes = self.temp / "changes.md"
        self.rejected = self.temp / "rejected.txt"
        self.rejected.write_text("")
        self.outputs = self.temp / "outputs"
        self.env = {
            **os.environ,
            "PATH": str(self.bin) + os.pathsep + os.environ["PATH"],
            "UPDATE_FIXTURES": str(self.fixtures),
            "RUNNER_TEMP": str(self.temp),
            "UPDATE": "test-matrix",
            "BASE": "master",
            "BRANCH": "bot/update-test-matrix/master",
            "GITHUB_SERVER_URL": "https://example.invalid",
            "GITHUB_REPOSITORY": "local-test/repository",
            "GITHUB_RUN_ID": "1",
            "GITHUB_OUTPUT": str(self.outputs),
            "GITHUB_ENV": str(self.temp / "environment"),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_ALLOW_PROTOCOL": "file",
        }
        self._matrix(BASE_MATRIX)
        self._releases(*CURRENT_RELEASES)
        self._images()
        self._announcements()

    def _double(self, name, code):
        (self.bin / name).write_text(f"#!{sys.executable}\n{code}")
        (self.bin / name).chmod(0o755)

    def _run(self, *args, expected=0):
        result = subprocess.run(args, cwd=self.repo, env=self.env, text=True, capture_output=True)
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        return result.stdout

    def _workflow(self, runner):
        (self.repo / WORKFLOWS / "other.yml").write_text(f"on: push\njobs:\n  build:\n    {runner}\n")

    def _matrix(self, text):
        (self.repo / MATRIX).write_text(text)

    def _matrix_text(self):
        return (self.repo / MATRIX).read_text()

    def _list(self, key):
        return json.loads(self._run("yq", "-o=json", "-I=0", ".", str(MATRIX)))[key]

    def _releases(self, *releases):
        (self.fixtures / "releases.json").write_text(json.dumps(releases))

    def _announcements(self, *announcements):
        (self.fixtures / "announcements.json").write_text(json.dumps([
            {"html_url": ISSUE, "title": title, "body": body} for title, body in announcements]))

    def _images(self, images=IMAGES, badges=None, badge_column=False):
        """The README of runner-images, with the badges of the given labels
        beside the name of their image or, as in 2025, in a column at the end"""
        rollout = "![Endpoint Badge](https://img.shields.io/endpoint?url=https%3A%2F%2Fx.json)"
        lines = ["## Available Images", "", "| Image | Architecture | YAML Label | Included Software |",
                 "| --- | --- | --- | --- |"]
        for labels in images:
            badge = next((badge for label, badge in (badges or {}).items() if label in labels), "")
            cells = [labels[-1], "x64", " or ".join(f"`{label}`" for label in labels), f"[{labels[-1]}]"]
            if badge_column:
                cells.append(badge or rollout)
            else:
                cells[0] += f" {badge}<br>{rollout}"
            lines.append("| " + " | ".join(cells) + " |")
        lines += ["", "## Other", ""] + [f"[{labels[-1]}]: {IMAGE_README}{labels[-1]}.md" for labels in images]
        (self.fixtures / "runner-images.md").write_text("\n".join(lines) + "\n")

    def _update(self, expected=0):
        return self._run("bash", str(UPDATER), str(self.changes), str(self.rejected), expected=expected)

    def _assert_unchanged(self, text=BASE_MATRIX):
        self.assertEqual(self._matrix_text(), text)
        self.assertEqual(self.changes.read_text(), "")


class ValidatorTests(MatrixFixture):
    def _validate(self, expected=0):
        return self._run("bash", str(VALIDATOR), str(MATRIX), expected=expected)

    def test_matrix_of_the_repository_is_valid(self):
        shutil.copyfile(ROOT / MATRIX, self.repo / MATRIX)
        self._validate()

    def test_rejected_lists_are_named(self):
        for old, new, problem in (
            ("  - ubuntu-26.04\n", "  - ubuntu-24.04\n", 'os lists "ubuntu-24.04" more than once'),
            ("  - ubuntu-26.04\n", "  - 'ubuntu-24.04'\n", 'os lists "ubuntu-24.04" more than once'),
            ("  - ubuntu-26.04\n", "  - ubuntu-26.04-arm\n", 'os does not accept "ubuntu-26.04-arm"'),
            ("  - ubuntu-26.04\n", "  - ubuntu-latest\n", 'os does not accept "ubuntu-latest"'),
            ("  - ubuntu-24.04\n  - ubuntu-26.04\n", "  # - ubuntu-24.04\n", "os is empty"),
            ("  - windows-2022\n", "  - windows-2022-vs20\n", 'windows_os does not accept "windows-2022-vs20"'),
            ("windows_os:\n  - windows-2022\n  - windows-2025\n", "", "windows_os is missing"),
            ("windows_os:\n  - windows-2022\n  - windows-2025\n", "windows_os: []\n", "windows_os is empty"),
            ("windows_experimental:\n  - windows-2025\n", "windows_experimental:\n",
             "windows_experimental is not a list"),
            ("windows_experimental:\n  - windows-2025\n", "windows_experimental: [windows-2030]\n",
             'windows_experimental names "windows-2030", which windows_os does not list'),
            ("nginx_version:\n", "nginx_versions:\n", "unknown key nginx_versions"),
            ('  - "1.29.x"\n', "  - 1.29\n", "nginx_version does not accept 1.29"),
            # a line feed at the end of the name
            ("  - ubuntu-26.04\n", '  - "ubuntu-26.04\\n"\n', r'os does not accept "ubuntu-26.04\n"'),
            ("  - windows-2022\n", '  - "windows-2022\\n"\n', r'windows_os does not accept "windows-2022\n"'),
            ('"1.29.x"', r'"1.29.x\n"', r'nginx_version does not accept "1.29.x\n"'),
            (BASE_MATRIX, "", "the file is not one mapping of lists"),
            ("os:\n", "{}\n---\nos:\n", "the file is not one mapping of lists"),
            ("os:\n", "os: [\n", "the file could not be parsed"),
        ):
            with self.subTest(problem=problem):
                self._matrix(BASE_MATRIX.replace(old, new, 1))
                self.assertIn("Invalid matrix: " + problem, self._validate(expected=1))

    def test_second_list_of_a_key_is_rejected(self):
        # jq alone would read only the last of the two lists
        for second in ("os:\n  - ubuntu-24.04\n", "os: [ubuntu-24.04]\n", '"os": [ubuntu-24.04]\n',
                       "'os' :  # again\n  - ubuntu-24.04\n"):
            with self.subTest(second=second):
                self._matrix(BASE_MATRIX + second)
                self.assertIn("more than one list for os\n", self._validate(expected=1))
        self._matrix(BASE_MATRIX + BASE_MATRIX)
        self.assertIn("more than one list for nginx_version, os, windows_experimental, windows_os\n",
                      self._validate(expected=1))
        for matrix, problem in (
            ("{os: [ubuntu-22.04], os: [ubuntu-24.04], windows_os: [windows-2022], "
             "windows_experimental: [], nginx_version: [master]}\n", "os does not start a line of its own"),
            (BASE_MATRIX.replace("nginx_version:", r'"nginx\x5fversion":'),
             "nginx_version does not start a line of its own"),
        ):
            with self.subTest(problem=problem):
                self._matrix(matrix)
                self.assertIn("Invalid matrix: " + problem, self._validate(expected=1))

    def test_nginx_versions_are_those_that_the_build_resolves(self):
        # ls-remote finds 1.30.9 and 1.30.10 for each series; no network
        self._double("git", "import sys\nassert sys.argv[1] == 'ls-remote'\nfor patch in ('9', '10'):\n"
                            "    print('0' * 40 + '\\t' + sys.argv[-1].replace('*', patch))\n")
        for form, ref in (
            ("master", "master"), ("1.30.x", "release-1.30.10"), ("release-1.28.0", "release-1.28.0"),
            ("main", None), ("1.30", None), ("1.30.1", None), ("release-1.30", None),
            ("release-1.30.x", None), ("release-1.30.1-rc1", None), ("v1.30.1", None), ("1.30.X", None),
        ):
            with self.subTest(form=form):
                self._matrix(BASE_MATRIX.split("nginx_version:")[0] + f'nginx_version:\n  - "{form}"\n')
                self._validate(expected=0 if ref else 1)
                self.outputs.write_text("")
                self.env["NGINX_VERSION"] = form
                self._run("bash", str(RESOLVER), expected=0 if ref else 1)
                self.assertEqual(self.outputs.read_text(), f"ref={ref}\n" if ref else "")

    def test_workflow_exports_the_lists(self):
        step = self._run("yq", "-r", '.jobs.matrix.steps[] | select(.id == "read") | .run',
                         str(ROOT / WORKFLOWS / "test.yml"))
        for experimental in (BASE_MATRIX, BASE_MATRIX.replace(":\n  - windows-2025\n", ": []\n")):
            with self.subTest(experimental=experimental):
                self._matrix(experimental)
                self.outputs.write_text("")
                self._run("bash", "-e", "-o", "pipefail", "-c", step)
                lists = dict(line.split("=", 1) for line in self.outputs.read_text().splitlines())
                self.assertEqual(set(lists), {"os", "windows_os", "windows_experimental", "nginx_version"})
                for key, value in lists.items():
                    self.assertEqual(json.loads(value), self._list(key))


class NginxTests(MatrixFixture):
    def test_current_lists_stay(self):
        self._releases(*CURRENT_RELEASES, release("1.29.0", None))
        self._update()
        self._assert_unchanged()

    def test_new_series_is_added_and_marked(self):
        self._releases(release("1.32.0", "stable"), *CURRENT_RELEASES)
        self._update()
        self.assertEqual(self._matrix_text(), BASE_MATRIX.replace(
            '  - "1.31.x"  # mainline\n  - "1.30.x"  # stable\n',
            '  - "1.32.x"  # stable\n  - "1.31.x"  # mainline\n  - "1.30.x"\n'))
        self.assertEqual(self.changes.read_text(), f"- add nginx 1.32.x (stable): {NGINX_TAG}release-1.32.0\n")

    def test_series_is_taken_from_its_highest_release(self):
        series = [release("1.32.2", "stable"), release("1.32.9", None), release("1.32.10", "stable")]
        for releases in (series, series[::-1]):
            with self.subTest(first=releases[0]["tag_name"]):
                self._matrix(BASE_MATRIX)
                self._releases(*releases, *CURRENT_RELEASES)
                self._update()
                self.assertIn("release-1.32.10\n", self.changes.read_text())

    def test_series_without_a_kind_is_not_added_but_ubuntu_is_updated(self):
        self._releases(release("1.32.0", None), *CURRENT_RELEASES)
        self._images(badges={"ubuntu-24.04": f"[deprecated]({ISSUE})"})
        self.assertIn("does not name its kind", self._update(expected=1))
        self.assertEqual(self._matrix_text(), BASE_MATRIX.replace("  - ubuntu-24.04\n", ""))
        self.assertEqual(self.changes.read_text(), f"- drop ubuntu-24.04 (deprecated): {ISSUE}\n")

    def test_pinned_release_counts_as_its_series(self):
        # a list without master, with a pinned release of the newest series
        before = BASE_MATRIX.split("nginx_version:")[0] + "nginx_version:\n"
        matrix = before + "  - 'release-1.31.2'  # mainline\n  - \"release-1.30.1\"  # stable\n"
        self._matrix(matrix)
        self._update()
        self._assert_unchanged(matrix)
        self._releases(release("1.32.0", "stable"), *CURRENT_RELEASES)
        self._update()
        self.assertEqual(self._matrix_text(), before + '  - "1.32.x"  # stable\n'
                         "  - 'release-1.31.2'  # mainline\n  - \"release-1.30.1\"\n")

    def test_list_without_a_series_stays(self):
        matrix = BASE_MATRIX.split('  - "1.31.x"')[0]
        self._matrix(matrix)
        self.assertIn("::notice::the nginx_version: list", self._update())
        self._assert_unchanged(matrix)

    def test_rejected_series_is_left_out_but_later_ones_are_added(self):
        self.rejected.write_text("add nginx 1.32.x\n")
        # without its kind, which only a series that is added must name
        self._releases(release("1.32.0", None), *CURRENT_RELEASES)
        self.assertIn('"add nginx 1.32.x" was rejected', self._update())
        self._assert_unchanged()
        self._releases(release("1.33.0", "mainline"), release("1.32.0", "stable"), *CURRENT_RELEASES)
        self._update()
        self.assertEqual(self._list("nginx_version")[:3], ["master", "1.33.x", "1.31.x"])
        self.assertEqual(self.changes.read_text(), f"- add nginx 1.33.x (mainline): {NGINX_TAG}release-1.33.0\n")

    def test_unreadable_releases_change_nothing(self):
        (self.fixtures / "releases.json").unlink()
        self.assertIn("could not list the releases", self._update(expected=1))
        self._assert_unchanged()


class LayoutTests(MatrixFixture):
    def test_every_way_to_write_a_name_is_read(self):
        for written in ("ubuntu-24.04", '"ubuntu-24.04"', "'ubuntu-24.04'", "ubuntu-24.04  # old",
                        "'ubuntu-24.04' # old"):
            with self.subTest(written=written):
                self._matrix(BASE_MATRIX.replace("os:\n  - ubuntu-24.04\n", f"os:  # images\n  - {written}\n", 1))
                self._images(badges={"ubuntu-24.04": "`deprecated`"})
                self._update()
                self.assertEqual(self._list("os"), ["ubuntu-26.04"])

    def test_other_layouts_are_reported_not_edited(self):
        block = "os:\n  - ubuntu-24.04\n  - ubuntu-26.04\n"
        for layout in ("os: [ubuntu-24.04, ubuntu-26.04]\n", "os:\n  -\n    ubuntu-24.04\n  - ubuntu-26.04\n"):
            with self.subTest(layout=layout):
                matrix = BASE_MATRIX.replace(block, layout, 1)
                self._matrix(matrix)
                self._images(badges={"ubuntu-24.04": "`deprecated`"})
                self.assertIn("cannot edit the os: list", self._update(expected=1))
                self._assert_unchanged(matrix)


class UbuntuTests(MatrixFixture):
    def test_new_images_are_added_in_order(self):
        self._images((("ubuntu-30.04",),) + NEW_UBUNTU + (("ubuntu-22.04",), ("ubuntu-28.04-arm",)))
        self._update()
        self.assertEqual(self._list("os"), ["ubuntu-24.04", "ubuntu-26.04", "ubuntu-28.04", "ubuntu-30.04"])
        self.assertEqual(self.changes.read_text(), f"- add ubuntu-28.04: {IMAGE_README}ubuntu-28.04.md\n"
                                                   f"- add ubuntu-30.04: {IMAGE_README}ubuntu-30.04.md\n")

    def test_new_image_replaces_the_last_listed_ones(self):
        retired = {"ubuntu-24.04": "`deprecated`", "ubuntu-26.04": "`deprecated`"}
        self._images(NEW_UBUNTU, badges=retired)
        self._update()
        self.assertEqual(self._list("os"), ["ubuntu-28.04"])
        self.assertEqual([line.split(":")[0] for line in self.changes.read_text().splitlines()],
                         ["- add ubuntu-28.04", "- drop ubuntu-24.04 (deprecated)", "- drop ubuntu-26.04 (deprecated)"])

    def test_list_is_never_left_empty(self):
        self._images(badges={"ubuntu-24.04": "`deprecated`", "ubuntu-26.04": "`deprecated`"})
        self.assertIn("would leave the os: list empty", self._update(expected=1))
        self._assert_unchanged()

    def test_rejected_images_are_left_out(self):
        self.rejected.write_text("add ubuntu-28.04\ndrop ubuntu-24.04 (deprecated)\n")
        self._images(NEW_UBUNTU, badges={"ubuntu-24.04": "`deprecated`"})
        output = self._update()
        self.assertIn('"add ubuntu-28.04" was rejected', output)
        self.assertIn('"drop ubuntu-24.04 (deprecated)" was rejected', output)
        self._assert_unchanged()
        # another reason is another change
        self._images((("ubuntu-30.04",),) + tuple(row for row in NEW_UBUNTU if row != ("ubuntu-24.04",)))
        self._update()
        self.assertEqual(self._list("os"), ["ubuntu-26.04", "ubuntu-30.04"])
        self.assertIn("- drop ubuntu-24.04 (removed): ", self.changes.read_text())

    def test_unreadable_list_of_rejected_changes_stops_the_update(self):
        self.rejected.unlink()
        self._images(NEW_UBUNTU)
        self.assertIn("cannot read the rejected changes", self._update(expected=1))
        self.assertEqual(self._matrix_text(), BASE_MATRIX)

    def test_status_badges(self):
        # every form that the README has used, each on an image of its own: the
        # retired ones are listed here, the unfinished ones are newer
        shield = "https://img.shields.io/badge/-{0}-red"
        forms = (f"[{{0}}]({ISSUE})", "<sup>{0}</sup>", "[{0}]", "`{0}`", f"![{{0}}]({shield})",
                 f"[![{{0}}]({shield})]({ISSUE})")
        retired = {f"ubuntu-{10 + i}.04": badge for i, badge in enumerate(
            form.format(word) for form in forms for word in ("deprecated", "Deprecated"))}
        unfinished = {f"ubuntu-{30 + i}.04": badge for i, badge in enumerate(
            form.format(word) for form in forms for word in ("beta", "Beta", "preview"))}
        badges = {**retired, **unfinished}
        self._matrix(BASE_MATRIX.replace("os:\n", "os:\n" + "".join(f"  - {label}\n" for label in retired), 1))
        matrix = self._matrix_text()
        for badge_column in (False, True):
            with self.subTest(badge_column=badge_column):
                self._matrix(matrix)
                self._images(IMAGES + tuple((label,) for label in badges), badges, badge_column)
                self._update()
                self.assertEqual({label: badges.get(label) for label in self._list("os")},
                                 {"ubuntu-24.04": None, "ubuntu-26.04": None})
                self.assertEqual(self.changes.read_text().splitlines(), [
                    f"- drop {label} (deprecated): {ISSUE if ISSUE in badge else f'{IMAGE_README}{label}.md'}"
                    for label, badge in retired.items()])

    def test_target_of_a_link_is_no_status(self):
        self._images(badges={"ubuntu-24.04": "[notes](https://example.invalid/deprecated/beta)"})
        self._update()
        self._assert_unchanged()

    def test_announced_image_is_dropped(self):
        for title, body in (
            ("[Ubuntu] The Ubuntu 24 based runner images will begin deprecation on September 17th", None),
            ("The `Ubuntu 24.04` Actions runner image will begin deprecation on 2028-02-01", ""),
            ("Changes to the Ubuntu images", "Text.\n\nGitHub Actions announcing the deprecation process for "
                                             "`ubuntu-24.04` and `ubuntu-24.04-arm`. Use `ubuntu-26.04`."),
            ("The `ubuntu-22.04` and `ubuntu-24.04` labels will be retired", ""),
            ("[Ubuntu] Ubuntu 24.04 runner images are going to be deprecated", None),
            ("[Ubuntu] Ubuntu 24.04 will be retired", "`ubuntu-24.04` is retiring on December 1."),
            ("[Ubuntu] Ubuntu 24.04", "`ubuntu-24.04` will be retiring December 1."),
            ("[Ubuntu] Ubuntu 24.04", "`ubuntu-24.04` will retire.\n\nUse `ubuntu-26.04`."),
            ("[Ubuntu] Ubuntu 24.04", "`ubuntu-24.04` has now been deprecated."),
            ("[Ubuntu] Ubuntu 24.04", "`ubuntu-24.04` will retire within 60 days."),
            ("[Ubuntu] Ubuntu 24.04", "`ubuntu-24.04` is retiring over the next months."),
        ):
            with self.subTest(title=title, body=body):
                self._matrix(BASE_MATRIX)
                self._announcements((title, body))
                self._update()
                self.assertEqual(self._list("os"), ["ubuntu-26.04"])
                self.assertEqual(self.changes.read_text(), f"- drop ubuntu-24.04 (deprecation announced): {ISSUE}\n")

    def test_announcement_about_something_else_is_ignored(self):
        for title, body in (
            ("[Ubuntu] Deprecation of Clang 14 on Ubuntu 24.04 based runner images", None),
            ("[Ubuntu] Clang 14", "Clang 14 on `ubuntu-24.04` will be deprecated."),
            ("[Ubuntu] Clang 14", "`ubuntu-24.04` will begin the deprecation of Clang 14."),
            ("[Ubuntu] Clang 14 on Ubuntu 24.04 runner images will be deprecated", None),
            ("[Ubuntu] Ubuntu 24.04 runner images will begin deprecation of Clang 14", None),
            ("[Ubuntu] Python 3.8", "`ubuntu-24.04` will be retiring Python 3.8 in March."),
            ("[Ubuntu] MariaDB", "`ubuntu-24.04` will retire MariaDB."),
            ("[Ubuntu] .NET 6", "`ubuntu-24.04` has deprecated .NET 6."),
            ("[Ubuntu] Ubuntu 24.04 runner images are now generally available and replace the deprecated "
             "Ubuntu 22.04 images", None),
            ("`ubuntu-latest` label will use Ubuntu 26.04", "`ubuntu-24.04` is still available."),
        ):
            with self.subTest(title=title, body=body):
                self._announcements((title, body))
                self._update()
                self._assert_unchanged()

    def test_unreadable_images_change_nothing(self):
        for fixture in ("runner-images.md", "announcements.json"):
            with self.subTest(fixture=fixture):
                self.setUp()
                (self.fixtures / fixture).unlink()
                self.assertIn("::error::could not", self._update(expected=1))
                self._assert_unchanged()


class ManualRunnerTests(MatrixFixture):
    """Runners that are only reported: the Windows list and the fixed jobs"""

    def _enable_vs2026(self):
        matrix = BASE_MATRIX.replace("  - windows-2025\n", "  - windows-2025\n  - windows-2025-vs2026\n", 1)
        self._matrix(matrix)
        return matrix

    def test_retired_windows_image_is_reported_not_removed(self):
        announcement = ("The Windows Server 2022 runner image will begin deprecation soon", None)
        for status, images, badges, announcements in (
            ("deprecated", IMAGES, {"windows-2022": "`deprecated`"}, ()),
            ("no longer hosted", IMAGES[:-1], None, ()),
            ("to be deprecated", IMAGES, None, (announcement,)),
        ):
            with self.subTest(status=status):
                self._images(images, badges)
                self._announcements(*announcements)
                self.assertIn(f"windows_os: list names windows-2022, which is {status}", self._update(expected=1))
                self._assert_unchanged()

    def test_label_announcement_names_only_the_retired_labels(self):
        self._announcements((VS2026_TITLE, VS2026_BODY))
        self._update()  # windows-2025 is what the announcement suggests instead
        self._assert_unchanged()
        matrix = self._enable_vs2026()
        output = self._update(expected=1)
        self.assertIn(f"names windows-2025-vs2026, which is to be deprecated ({ISSUE})", output)
        self.assertNotIn("names windows-2025,", output)
        self._assert_unchanged(matrix)

    def test_windows_announcement_covers_the_aliases_of_the_image(self):
        self._announcements(("The Windows Server 2025 runner image will begin deprecation soon", None))
        matrix = self._enable_vs2026()
        separate = (("windows-2025",), ("windows-2025-vs2026",)) + IMAGES[:2] + IMAGES[3:]
        for images, alias_announced in ((IMAGES, True), (separate, False)):
            with self.subTest(alias_announced=alias_announced):
                self._images(images)
                output = self._update(expected=1)
                self.assertIn("names windows-2025, which is to be deprecated", output)
                self.assertEqual("names windows-2025-vs2026, which" in output, alias_announced)
                self._assert_unchanged(matrix)

    def test_windows_report_keeps_the_nginx_update(self):
        self._images(badges={"windows-2022": "`deprecated`"})
        self._releases(release("1.32.0", "stable"), *CURRENT_RELEASES)
        self._update(expected=1)
        self.assertEqual(self._list("nginx_version")[:2], ["master", "1.32.x"])
        self.assertEqual(self._list("windows_os"), ["windows-2022", "windows-2025"])

    def test_jobs_that_name_a_retired_image_are_reported(self):
        for runner, reported in (
            ("runs-on: windows-2019", True),
            ("runs-on: [self-hosted, 'windows-2019']", True),
            ("runs-on: ${{ inputs.old && 'windows-2019' || 'windows-2022' }}", True),
            ("runs-on: x\n    strategy:\n      matrix:\n        os:\n          - windows-2019", True),
            ("runs-on: x\n    strategy:\n      matrix:\n        include:\n          - os: windows-2019", True),
            ("runs-on: windows-2022  # replacing windows-2019", False),
            ("runs-on: windows-2022\n    # os: windows-2019", False),
            ("runs-on: windows-2022\n    name: not on windows-2019", False),
        ):
            with self.subTest(runner=runner):
                self._workflow(runner)
                output = self._update(expected=1 if reported else 0)
                self.assertEqual("a job of .github/workflows/other.yml runs on windows-2019, which is no longer hosted"
                                 in output, reported)
                self._assert_unchanged()


class PullRequestTests(MatrixFixture):
    """What the pull request script checks for this update; its other rules are
    tested in test_pinned_automation.py"""

    def setUp(self):
        super().setUp()
        for command in (("init", "-q", "-b", "master"), ("config", "user.name", "Matrix fixture"),
                        ("config", "user.email", "matrix@example.invalid")):
            self._run("git", *command)
        self._run("git", "init", "-q", "--bare", str(self.temp / "remote.git"))
        self._run("git", "remote", "add", "origin", str(self.temp / "remote.git"))

    def _commit(self):
        self._run("git", "add", ".")
        self._run("git", "commit", "-qm", "Fixture base")

    def _publish(self, outcome="success", expected=0):
        return self._run("bash", str(pinned.PUBLISHER), str(self.changes), outcome, expected=expected)

    def _created_titles(self):
        calls = [json.loads(line) for line in (self.fixtures / "gh-calls.jsonl").read_text().splitlines()]
        return [call[call.index("--title") + 1] for call in calls if call[:2] == ["pr", "create"]]

    def test_update_is_published(self):
        for written in ("ubuntu-24.04", '"ubuntu-24.04"', "ubuntu-24.04  # old"):
            with self.subTest(written=written):
                self.setUp()
                self._matrix(BASE_MATRIX.replace("- ubuntu-24.04\n", f"- {written}\n"))
                self._commit()
                self._releases(release("1.32.0", "stable"), *CURRENT_RELEASES)
                self._images(NEW_UBUNTU, badges={"ubuntu-24.04": f"[deprecated]({ISSUE})"})
                self._update()
                self._publish()
                self.assertEqual(self._created_titles(),
                                 ["ci: update the test matrix: add nginx 1.32.x, add ubuntu-28.04, drop ubuntu-24.04"])
                self.assertEqual(self._run("git", "diff", "--name-only", "HEAD^", "HEAD").strip(), str(MATRIX))

    def test_valid_part_of_a_failed_update_is_published(self):
        self._commit()
        self._releases(release("1.32.0", None), *CURRENT_RELEASES)
        self._images(badges={"ubuntu-24.04": "`deprecated`"})
        self._update(expected=1)
        self._publish(outcome="failure")
        self.assertEqual(self._created_titles(), ["ci: update the test matrix: drop ubuntu-24.04"])

    def _pull(self, state, body):
        (self.fixtures / "pulls.json").write_text(json.dumps([{
            "number": 17, "state": state, "title": "Old", "body": body, "merged_at": None,
            "user": {"login": "github-actions[bot]"},
            "head": {"ref": self.env["BRANCH"], "sha": self._run("git", "rev-parse", "HEAD").strip(),
                     "repo": {"full_name": "local-test/repository"}},
            "base": {"ref": "master", "repo": {"full_name": "local-test/repository"}},
        }]))
        (self.fixtures / "commits.json").write_text(json.dumps([{
            "sha": "0" * 40, "author": {"login": "github-actions[bot]"},
            "committer": {"login": "github-actions[bot]"}}]))

    def test_closed_proposal_rejects_each_of_its_changes(self):
        self._commit()
        self._releases(release("1.32.0", "stable"), *CURRENT_RELEASES)
        self._images(NEW_UBUNTU, badges={"ubuntu-24.04": f"[deprecated]({ISSUE})"})
        self._update()
        self._pull("closed", "Changes:\r\n\r\n" + self.changes.read_text().replace("\n", "\r\n") + "\r\nNotes\r\n")
        self._run("bash", str(pinned.PUBLISHER), str(self.rejected), "rejected")
        self.assertEqual(self.rejected.read_text(),
                         "add nginx 1.32.x\nadd ubuntu-28.04\ndrop ubuntu-24.04 (deprecated)\n")
        self._matrix(BASE_MATRIX)
        self._update()
        self._assert_unchanged()

    def test_failed_check_updates_the_reason_of_a_drop(self):
        self._commit()
        self._run("git", "push", "-q", "origin", "HEAD:refs/heads/" + self.env["BRANCH"])
        self._images(badges={"ubuntu-24.04": "`deprecated`"})
        self._releases(release("1.32.0", None), *CURRENT_RELEASES)
        self._update(expected=1)
        announced = f"- drop ubuntu-24.04 (deprecation announced): {ISSUE}\n"
        self._pull("open", announced + f"- add nginx 1.32.x (stable): {NGINX_TAG}release-1.32.0\n")
        self.assertIn("also proposes add nginx 1.32.x: leaving it alone", self._publish(outcome="failure"))
        self.assertFalse((self.fixtures / "patched-body.md").exists())
        self._pull("open", announced)
        self._publish(outcome="failure")
        self.assertIn("- drop ubuntu-24.04 (deprecated): ", (self.fixtures / "patched-body.md").read_text())

    def test_changes_that_the_list_does_not_name_are_rejected(self):
        self._commit()
        self._images(badges={"ubuntu-24.04": "`deprecated`"})
        self._update()
        base = self._run("git", "rev-parse", "HEAD")
        updated, listed = self._matrix_text(), self.changes.read_text()
        for matrix, changes in (
            (updated, listed.replace("24.04", "22.04")),
            (updated, listed + listed),
            (updated.replace("  - windows-2022\n", ""), listed),
            (updated.replace('  - "1.29.x"\n', ""), listed),
            (updated.replace('"1.29.x"', '"1.29"'), listed),
            (updated.replace("  - ubuntu-26.04\n", "  - ubuntu-26.04\n" * 2), listed),
        ):
            with self.subTest(matrix=matrix, changes=changes):
                self._matrix(matrix)
                self.changes.write_text(changes)
                self.assertIn("not committing", self._publish(expected=1))
                self.assertEqual(self._run("git", "rev-parse", "HEAD"), base)

    def test_obsolete_proposal_is_withdrawn(self):
        self._commit()
        self._pull("open", "Old proposal")
        self._update()
        self.assertIn("Withdrew obsolete test-matrix update #17", self._publish())
        self.assertIn("modsecurity-nginx-update:test-matrix:withdrawn",
                      (self.fixtures / "patched-body.md").read_text())


if __name__ == "__main__":
    unittest.main()
