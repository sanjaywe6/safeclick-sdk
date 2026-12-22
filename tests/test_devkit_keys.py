"""
The release-signing key stays out of an extension's tree and its workflows only read it from the GitHub secret:
the private-key scan of `check`, `build` and `check --release`; the template's .gitignore; the template's workflows.
(PEM headers are assembled at run time so this public repository contains none.)
"""

import io
import json
import re
import shlex
import shutil
import subprocess
import tempfile
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from .devkit_support import ProjectCase
from safeclick_sdk.devkit import cli, compat, keyfiles, scaffold
from safeclick_sdk.devkit.project import find_project
from safeclick_sdk.devkit.wheel import write_release

DASHES = "-" * 5
BODY = "MC4CAQAwBQYDK2VwBCIEIBpmdW5ueSBub3QtYS1yZWFsLWtleSBmb3IgdGVzdHM="  # not a key; only the header matters


def pem(label: str) -> str:
    return f"{DASHES}BEGIN {label}{DASHES}\n{BODY}\n{DASHES}END {label}{DASHES}\n"


PRIVATE = pem("PRIVATE KEY")
CERTIFICATE = pem("CERTIFICATE")
PUBLIC = pem("PUBLIC KEY")
COMMIT = "a" * 40
GIT = shutil.which("git")


def run_cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(list(argv))
    return code, out.getvalue() + err.getvalue()


class KeyScanTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="sc-keys-"))
        self.addCleanup(shutil.rmtree, self.root, True)

    def put(self, relative, text=""):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def test_found_by_name_or_by_content_anywhere_in_the_tree(self):
        self.put("safeclick-release-key.pem")  # keygen's default name, even empty
        self.put("deploy/server.KEY", "anything")
        self.put("notes/old.txt", "kept for later:\n" + PRIVATE)
        self.put("dist/inside-dist.pem", PRIVATE)
        self.put("src/pkg/data.json", json.dumps({"k": pem("ENCRYPTED PRIVATE KEY")}))
        self.put("ssh/id", pem("OPENSSH PRIVATE KEY"))
        self.put("legacy/rsa.pem", pem("RSA PRIVATE KEY"))
        self.assertEqual(sorted(keyfiles.private_key_files(self.root)), [
            "deploy/server.KEY", "dist/inside-dist.pem", "legacy/rsa.pem", "notes/old.txt", "safeclick-release-key.pem",
            "src/pkg/data.json", "ssh/id",
        ])

    def test_certificates_public_keys_and_git_internals_are_not_private_keys(self):
        self.put("certs/bundle.pem", CERTIFICATE + CERTIFICATE)
        self.put("keys/release-public.pem", PUBLIC)
        self.put(".git/objects/aa/loose", PRIVATE)  # git's own store is not scanned (compressed anyway)
        self.put("README.md", "Run `safeclick-ext keygen`; never commit a private key.")
        self.assertEqual(keyfiles.private_key_files(self.root), [])

    def test_an_unreadable_file_is_reported_not_skipped(self):
        self.put("blob.bin", "x")
        with mock.patch.object(Path, "read_bytes", side_effect=PermissionError("denied")):
            found = keyfiles.private_key_files(self.root)
        self.assertEqual(found, ["blob.bin (couldn't be read to rule out a private key)"])

    def test_large_files_are_checked_by_name_only(self):
        self.put("big.bin", PRIVATE + "x" * 64)
        with mock.patch.object(keyfiles, "MAX_SCANNED_BYTES", 16):
            self.assertEqual(keyfiles.private_key_files(self.root), [])
        self.assertEqual(keyfiles.private_key_files(self.root), ["big.bin"])

    def test_wheel_entries(self):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("pkg/__init__.py", "")
            archive.writestr("pkg/signing.key", "x")
            archive.writestr("pkg/data/blob.txt", PRIVATE)
            archive.writestr("pkg/ca.pem", CERTIFICATE)
        self.assertEqual(keyfiles.private_keys_in_wheel(buffer.getvalue()), ["pkg/signing.key", "pkg/data/blob.txt"])

    def test_refusals_name_the_file_and_never_its_content(self):
        [message] = keyfiles.refusals(["notes/old.txt"], "the project folder")
        self.assertIn("notes/old.txt", message)
        self.assertIn("[private_key_file]", message)
        self.assertIn("SAFECLICK_RELEASE_SIGNING_KEY", message)
        self.assertNotIn(BODY, message)

    def test_a_key_made_by_keygen_is_found_under_any_name(self):
        from safeclick_sdk.devkit import signing

        try:
            signing._crypto()
        except signing.SigningError:
            self.skipTest("the dev extra (cryptography) is not installed")
        signing.keygen(self.root / "renamed.txt")
        self.assertEqual(keyfiles.private_key_files(self.root), ["renamed.txt"])


class CheckAndBuildRefuseKeysTests(ProjectCase):
    def test_the_template_passes_the_key_scan(self):
        report = compat.run_checks(find_project(self.root))
        self.assertEqual([s.name for s in report.sections][0], "keys")
        self.assertTrue(report.sections[0].ok, report.sections[0].errors)

    def test_check_refuses_a_private_key_anywhere_in_the_project(self):
        for relative in ("safeclick-release-key.pem", "src/mail_servers/notes.txt", "fixtures/old/key.pem", "dist/x.key"):
            with self.subTest(relative):
                path = self.write(relative, PRIVATE)
                report = compat.run_checks(find_project(self.root))
                keys = report.sections[0]
                self.assertFalse(report.ok)
                self.assertEqual(len(keys.errors), 1, keys.errors)
                self.assertIn(relative, keys.errors[0])
                self.assertIn("[private_key_file]", keys.errors[0])
                code, out = run_cli("check", "--project", str(self.root))
                self.assertEqual(code, cli.PROBLEMS)
                self.assertIn("private_key_file", out)
                self.assertNotIn(BODY, out)
                path.unlink()

    def test_build_refuses_a_private_key_even_without_the_check(self):
        self.write("safeclick-release-key.pem", PRIVATE)
        out_dir = self.tmp / "out"
        for extra in ([], ["--skip-check"], ["--skip-check", "--allow-dirty", "--commit", COMMIT, "--branch", "main"]):
            with self.subTest(extra):
                code, out = run_cli("build", "--project", str(self.root), "--out", str(out_dir), *extra)
                self.assertEqual(code, cli.PROBLEMS, out)
                self.assertIn("private_key_file", out)
                self.assertIn("nothing built", out)
                self.assertNotIn(BODY, out)
                self.assertFalse(out_dir.exists())

    def test_check_release_refuses_a_key_in_the_release_folder_or_the_wheel(self):
        out_dir = self.tmp / "dist"
        write_release(find_project(self.root), out_dir, branch="main", commit=COMMIT)
        self.assertTrue(compat.check_built_release(out_dir).sections[0].ok)
        (out_dir / "release.key").write_text("x", encoding="utf-8")
        keys = compat.check_built_release(out_dir).sections[0]
        self.assertEqual(len(keys.errors), 1)
        self.assertIn("release.key", keys.errors[0])
        (out_dir / "release.key").unlink()
        self.write("src/mail_servers/leftover.txt", PRIVATE)  # built into the wheel
        write_release(find_project(self.root), out_dir, branch="main", commit=COMMIT)
        report = compat.check_built_release(out_dir)
        self.assertFalse(report.ok)
        self.assertTrue(any("mail_servers/leftover.txt" in e and "the wheel" in e for e in report.sections[0].errors))


class TemplateGitignoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="sc-tmpl-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.root = scaffold.create(self.tmp / "mail-servers", "mail-servers")

    def test_the_gitignore_covers_the_key_file_keygen_writes_and_every_pem_and_key(self):
        lines = (self.root / ".gitignore").read_text(encoding="utf-8").splitlines()
        for pattern in (keyfiles.DEFAULT_KEY_FILE, "*.pem", "*.key"):
            self.assertIn(pattern, lines)
        default_out = cli.parser().parse_args(["keygen"]).out
        self.assertEqual(default_out, keyfiles.DEFAULT_KEY_FILE)

    @unittest.skipUnless(GIT, "git is not installed")
    def test_git_ignores_them(self):
        subprocess.run([GIT, "init", "-q"], cwd=self.root, check=True, timeout=30)
        names = [keyfiles.DEFAULT_KEY_FILE, "nested/release.pem", "deploy/server.key"]
        for name in names:
            (self.root / name).parent.mkdir(parents=True, exist_ok=True)
            (self.root / name).write_text("x", encoding="utf-8")
        result = subprocess.run([GIT, "check-ignore", *names], cwd=self.root, capture_output=True, text=True, timeout=30)
        self.assertEqual(sorted(result.stdout.split()), sorted(names))

    def test_the_readme_says_keep_the_key_in_the_secret_and_delete_the_local_copy(self):
        text = (self.root / "README.md").read_text(encoding="utf-8")
        self.assertIn("## Keep the key in the secret, delete the local copy", text)
        self.assertIn("SAFECLICK_RELEASE_SIGNING_KEY", text)
        self.assertIn("Delete the local file", text)


def steps(text: str) -> list[str]:
    """The workflow's steps, each as its block of lines (steps start with '      - ')."""
    blocks, current = [], None
    for line in text.splitlines():
        if line.startswith("      - "):
            current = [line]
            blocks.append(current)
        elif current is not None and (line.startswith("        ") or not line.strip()):
            current.append(line)
        else:
            current = None
    return ["\n".join(b) for b in blocks]


def top_level_block(text: str, key: str) -> list[str]:
    lines = text.splitlines()
    start = lines.index(f"{key}:")
    block = []
    for line in lines[start + 1:]:
        if line and not line.startswith(" "):
            break
        if line.strip():
            block.append(line.strip())
    return block


class TemplateWorkflowTests(unittest.TestCase):
    SECRET = "SAFECLICK_RELEASE_SIGNING_KEY"

    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="sc-wf-"))
        root = scaffold.create(cls.tmp / "mail-servers", "mail-servers")
        cls.release = (root / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        cls.check = (root / ".github" / "workflows" / "check.yml").read_text(encoding="utf-8")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, True)

    def test_release_runs_only_on_version_tags(self):
        self.assertEqual(top_level_block(self.release, "on"), ["push:", "tags:", '- "v*"'])
        self.assertIn("    if: github.ref_type == 'tag'\n", self.release)

    def test_release_stops_unless_the_tagged_commit_is_on_the_default_branch(self):
        self.assertIn("      DEFAULT_BRANCH: ${{ github.event.repository.default_branch }}\n", self.release)
        names = [re.search(r"name: (.+)", s).group(1) if "name: " in s else s.splitlines()[0] for s in steps(self.release)]
        guard = next(i for i, s in enumerate(steps(self.release))
                     if 'git merge-base --is-ancestor "$GITHUB_SHA" "refs/remotes/origin/$DEFAULT_BRANCH"' in s)
        self.assertIn("exit 1", steps(self.release)[guard])
        self.assertLess(guard, names.index("Install the SDK"))
        self.assertLess(guard, names.index("Sign"))
        self.assertLess(names.index("Compatibility check"), names.index("Build"))
        self.assertLess(names.index("Build"), names.index("Sign"))
        self.assertLess(names.index("Sign"), names.index("Publish the GitHub release"))
        self.assertIn("fetch-depth: 0", self.release)

    def test_the_key_is_read_only_from_the_secret_only_by_the_sign_step(self):
        self.assertEqual(self.release.count("secrets."), 1)
        [sign] = [s for s in steps(self.release) if "secrets." in s]
        self.assertEqual(sign.splitlines(), [
            "      - name: Sign",
            "        env:",
            f"          {self.SECRET}: ${{{{ secrets.{self.SECRET} }}}}",
            f"        run: safeclick-ext sign --dist dist --key-env {self.SECRET}",
        ])
        self.assertNotIn("secrets.", self.check)

    def test_the_key_is_never_printed(self):
        mentions = [line.strip() for line in self.release.splitlines() if self.SECRET in line and not line.lstrip().startswith("#")]
        self.assertEqual(mentions, [f"{self.SECRET}: ${{{{ secrets.{self.SECRET} }}}}",
                                    f"run: safeclick-ext sign --dist dist --key-env {self.SECRET}"])
        for text in (self.release, self.check):
            code = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
            for risky in ("set -x", "set -o xtrace", "ACTIONS_STEP_DEBUG", "ACTIONS_RUNNER_DEBUG", "printenv", "env |",
                          "toJSON(secrets)", "${{ secrets }}"):
                self.assertNotIn(risky, code)
            # Expressions only as plain environment values, never inside a script (no injection, nothing echoed).
            for line in code.splitlines():
                if "${{" in line:
                    self.assertRegex(line, r"^ +[A-Z_]+: \$\{\{ [a-z_.]+(\.[A-Z_]+)? \}\}$")

    def test_least_privilege_and_pinned_actions(self):
        for text in (self.release, self.check):
            self.assertEqual(top_level_block(text, "permissions"), ["contents: read"])
            uses = re.findall(r"uses: (\S+)", text)
            self.assertTrue(uses)
            for action in uses:
                self.assertRegex(action, r"^actions/(checkout|setup-python)@[0-9a-f]{40}$")
            self.assertIn("persist-credentials: false", text)
        self.assertEqual(self.release.count("contents: write"), 1)
        self.assertEqual(top_level_block(self.check, "on"), ["push:", "pull_request:"])

    def test_every_dev_kit_command_in_the_workflows_parses(self):
        for text in (self.release, self.check):
            for command in re.findall(r"run: (safeclick-ext .+)", text):
                argv = [a.replace("$DEFAULT_BRANCH", "main").replace("$GITHUB_SHA", COMMIT) for a in shlex.split(command)[1:]]
                cli.parser().parse_args(argv)  # raises SystemExit on an unknown option


if __name__ == "__main__":
    unittest.main()
