"""The dev kit's release tools: the installer's checks (layout), the wheel build, signing and the compatibility check."""

import base64
import hashlib
import io
import json
import os
import subprocess
import sys
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from safeclick_sdk.devkit import compat, layout
from safeclick_sdk.devkit.project import ProjectError, find_project
from safeclick_sdk.devkit.wheel import build_wheel, release_json, write_release

from .devkit_support import ProjectCase

try:
    import cryptography  # noqa: F401
    HAVE_CRYPTOGRAPHY = True
except ImportError:  # the dev extra is not installed
    HAVE_CRYPTOGRAPHY = False

COMMIT = "c" * 40


def rezip(wheel: bytes, *, drop=(), add=None, rename=None, attrs=None) -> bytes:
    """A copy of a wheel with entries dropped, added or renamed (RECORD is not updated; the installer doesn't read it)."""
    source = zipfile.ZipFile(io.BytesIO(wheel))
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as target:
        for info in source.infolist():
            if info.filename in drop:
                continue
            name = (rename or {}).get(info.filename, info.filename)
            new = zipfile.ZipInfo(name, date_time=info.date_time)
            new.external_attr = (attrs or {}).get(name, info.external_attr)
            target.writestr(new, source.read(info.filename))
        for name, data in (add or {}).items():
            target.writestr(name, data)
    return out.getvalue()


class LayoutTests(ProjectCase):
    def setUp(self):
        super().setUp()
        self.project = find_project(self.root)
        self.name, self.wheel = build_wheel(self.project)
        self.dist_info = "mail_servers-0.1.0.dist-info"

    def release(self, wheel_bytes=None, name=None, **overrides) -> bytes:
        data = json.loads(release_json(self.project, wheel_name=name or self.name, wheel=wheel_bytes or self.wheel, branch="main", commit=COMMIT))
        data.update(overrides)
        return json.dumps(data, sort_keys=True).encode()

    def refusal(self, *, wheel=None, meta=None, name=None, **kwargs) -> str:
        wheel = self.wheel if wheel is None else wheel
        meta = meta if meta is not None else self.release(wheel, name)
        with self.assertRaises(layout.Refusal) as caught:
            layout.check_release(meta, name or self.name, wheel, **kwargs)
        return caught.exception.code

    def test_the_built_release_passes(self):
        release, info, manifest = layout.check_release(self.release(), self.name, self.wheel, branch="main")
        self.assertEqual((info.package, manifest.id, info.django_app), ("mail_servers", "mail_servers", False))
        self.assertEqual(release["tag"], "v0.1.0")

    def test_release_file_refusals(self):
        self.assertEqual(self.refusal(meta=b"not json"), "bad_release_file")
        self.assertEqual(self.refusal(meta=self.release(format="safeclick-release/2")), "bad_release_file")
        self.assertEqual(self.refusal(meta=self.release(commit="abc")), "bad_release_file")
        self.assertEqual(self.refusal(meta=self.release(wheel_sha256="0" * 63)), "bad_release_file")
        self.assertEqual(self.refusal(meta=self.release(branch="")), "bad_release_file")
        self.assertEqual(self.refusal(meta=self.release(wheel="x-0.1.0-cp312-win_amd64.whl"), name="x-0.1.0-cp312-win_amd64.whl"), "bad_wheel")
        self.assertEqual(self.refusal(meta=self.release(wheel="other-0.1.0-py3-none-any.whl")), "bad_release_file")
        self.assertEqual(self.refusal(meta=self.release(wheel_sha256="0" * 64)), "wheel_hash_mismatch")
        self.assertEqual(self.refusal(meta=self.release(tag="0.2.0")), "tag_mismatch")
        self.assertEqual(self.refusal(meta=self.release(tag="release-0.1.0")), "tag_mismatch")
        self.assertEqual(self.refusal(branch="develop"), "wrong_branch")

    def test_wheel_refusals(self):
        cases = {
            "not a zip": b"PK not really",
            "duplicate": rezip(self.wheel, add={"mail_servers/checks.py": b"again"}),
            "absolute": rezip(self.wheel, add={"/etc/x": b""}),
            "dot dot": rezip(self.wheel, add={"mail_servers/../../x.py": b""}),
            "colon": rezip(self.wheel, add={"c:/x.py": b""}),
            "symlink": rezip(self.wheel, attrs={"mail_servers/views.py": 0xA1FF << 16}),
            "data dir": rezip(self.wheel, add={"mail_servers-0.1.0.data/scripts/x": b""}),
            "two dist-info": rezip(self.wheel, add={"other-1.0.dist-info/METADATA": b""}),
            "no entry points": rezip(self.wheel, drop={f"{self.dist_info}/entry_points.txt"}),
            "two entry points": rezip(self.wheel, drop={f"{self.dist_info}/entry_points.txt"}, add={
                f"{self.dist_info}/entry_points.txt": b"[safeclick.extensions]\na = mail_servers.entry:X\nb = mail_servers.entry:Y\n"}),
            "malformed entry": rezip(self.wheel, drop={f"{self.dist_info}/entry_points.txt"}, add={
                f"{self.dist_info}/entry_points.txt": b"[safeclick.extensions]\nnot an entry\n"}),
            "entry outside": rezip(self.wheel, drop={f"{self.dist_info}/entry_points.txt"}, add={
                f"{self.dist_info}/entry_points.txt": b"[safeclick.extensions]\na = elsewhere.entry:X\n"}),
        }
        for label, wheel in cases.items():
            with self.subTest(label):
                self.assertEqual(self.refusal(wheel=wheel), "bad_wheel")
        with zipfile.ZipFile(io.BytesIO(self.wheel)) as archive:
            manifest = archive.read("mail_servers/safeclick.json")
        manifest_cases = {
            "no manifest": rezip(self.wheel, drop={"mail_servers/safeclick.json"}),
            "too large": rezip(self.wheel, drop={"mail_servers/safeclick.json"}, add={"mail_servers/safeclick.json": b" " * 65537}),
            "not json": rezip(self.wheel, drop={"mail_servers/safeclick.json"}, add={"mail_servers/safeclick.json": b"{"}),
            "repeated key": rezip(self.wheel, drop={"mail_servers/safeclick.json"}, add={
                "mail_servers/safeclick.json": manifest.replace(b'"id": "mail_servers",', b'"id": "mail_servers", "id": "x",')}),
            "not an object": rezip(self.wheel, drop={"mail_servers/safeclick.json"}, add={"mail_servers/safeclick.json": b"[]"}),
        }
        for label, wheel in manifest_cases.items():
            with self.subTest(label):
                self.assertEqual(self.refusal(wheel=wheel), "bad_manifest")
        self.assertEqual(self.refusal(wheel=rezip(self.wheel, add={"mail_servers/migrations/__init__.py": b""})), "migrations_not_allowed")
        # A Django-app extension (apps.py) may ship migrations: that refusal is for SDK-based extensions only.
        with_app = rezip(self.wheel, add={"mail_servers/apps.py": b"", "mail_servers/migrations/__init__.py": b""})
        self.assertTrue(layout.check_release(self.release(with_app), self.name, with_app)[1].django_app)

    def test_wheel_version_must_match(self):
        name = "mail_servers-0.2.0-py3-none-any.whl"
        self.assertEqual(self.refusal(name=name, meta=self.release(name=name)), "bad_wheel")

    def test_manifest_refusals(self):
        def with_manifest(data):
            wheel = rezip(self.wheel, drop={"mail_servers/safeclick.json"}, add={"mail_servers/safeclick.json": json.dumps(data).encode()})
            return self.refusal(wheel=wheel)

        base = self.manifest()
        self.assertEqual(with_manifest({**base, "depends_on": ["other_ext"]}), "extension_dependency")
        self.assertEqual(with_manifest({**base, "icon": "rocket"}), "bad_manifest")
        self.assertEqual(with_manifest({**base, "version": "0.1.1"}), "bad_manifest")
        self.assertEqual(with_manifest({**base, "id": "other_ext"}), "bad_manifest")
        self.assertEqual(with_manifest({**base, "authorisation": ["PUBLIC_AUDIT"]}), "bad_manifest")
        self.assertEqual(with_manifest({**base, "sdk": ">=9.0.0,<10.0.0"}), "sdk_incompatible")


class WheelTests(ProjectCase):
    def test_the_wheel_is_reproducible_and_holds_only_the_package(self):
        project = find_project(self.root)
        (self.pkg / "__pycache__").mkdir()
        (self.pkg / "__pycache__" / "checks.cpython-312.pyc").write_bytes(b"x")
        (self.pkg / ".hidden").write_text("x", encoding="utf-8")
        first, second = build_wheel(project), build_wheel(project)
        self.assertEqual(first, second)
        names = zipfile.ZipFile(io.BytesIO(first[1])).namelist()
        self.assertTrue(all(n.startswith(("mail_servers/", "mail_servers-0.1.0.dist-info/")) for n in names), names)
        self.assertFalse(any("__pycache__" in n or n.endswith(".hidden") for n in names))
        self.assertEqual(names[-1], "mail_servers-0.1.0.dist-info/RECORD")

    def test_record_hashes_every_file(self):
        archive = zipfile.ZipFile(io.BytesIO(build_wheel(find_project(self.root))[1]))
        rows = archive.read("mail_servers-0.1.0.dist-info/RECORD").decode().splitlines()
        for row in rows:
            name, digest, size = row.split(",")
            if name.endswith("RECORD"):
                self.assertEqual((digest, size), ("", ""))
                continue
            data = archive.read(name)
            expected = "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
            self.assertEqual((digest, int(size)), (expected, len(data)), name)
        self.assertIn(b"[safeclick.extensions]\nmail_servers = mail_servers.entry:SAFECLICK_EXTENSION\n",
                      archive.read("mail_servers-0.1.0.dist-info/entry_points.txt"))
        self.assertIn(b"License: Apache-2.0", archive.read("mail_servers-0.1.0.dist-info/METADATA"))

    def test_the_versions_must_agree_and_compiled_code_is_refused(self):
        self.edit("pyproject.toml", 'version = "0.1.0"', 'version = "0.2.0"')
        with self.assertRaisesRegex(ProjectError, "keep them equal"):
            build_wheel(find_project(self.root))
        self.edit("pyproject.toml", 'version = "0.2.0"', 'version = "0.1.0"')
        (self.pkg / "native.so").write_bytes(b"\0")
        with self.assertRaisesRegex(ProjectError, "compiled code"):
            build_wheel(find_project(self.root))

    def test_a_symlink_in_the_package_is_refused(self):
        try:
            (self.pkg / "link.py").symlink_to(self.pkg / "checks.py")
        except (OSError, NotImplementedError):
            self.skipTest("this system can't create symlinks")
        with self.assertRaisesRegex(ProjectError, "symlink"):
            build_wheel(find_project(self.root))

    def test_write_release_writes_the_four_files_with_checksums(self):
        paths = write_release(find_project(self.root), self.tmp / "dist", branch="main", commit=COMMIT)
        sums = (self.tmp / "dist" / "SHA256SUMS").read_text(encoding="ascii").splitlines()
        self.assertEqual(len(sums), 3)
        for line in sums:
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((self.tmp / "dist" / name).read_bytes()).hexdigest(), digest)
        meta = json.loads(paths["release"].read_bytes())
        self.assertEqual(sorted(meta), ["branch", "commit", "extension", "format", "tag", "version", "wheel", "wheel_sha256"])
        self.assertEqual(paths["release"].read_bytes(), json.dumps(meta, sort_keys=True).encode())


@unittest.skipUnless(HAVE_CRYPTOGRAPHY, "needs the dev extra (cryptography)")
class SigningTests(ProjectCase):
    def setUp(self):
        super().setUp()
        from safeclick_sdk.devkit import signing

        self.signing = signing

    def test_keygen_writes_the_private_key_once_and_returns_only_the_public_key(self):
        path = self.tmp / "key.pem"
        public = self.signing.keygen(path)
        self.assertEqual(len(base64.b64decode(public)), 32)
        text = path.read_text(encoding="ascii")
        self.assertIn("PRIVATE KEY", text)
        self.assertNotIn(public, text)
        if os.name == "posix":
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        with self.assertRaisesRegex(self.signing.SigningError, "not overwritten"):
            self.signing.keygen(path)
        self.assertEqual(path.read_text(encoding="ascii"), text)

    def test_the_keygen_command_prints_no_key_material(self):
        out = self.tmp / "cli.pem"
        done = subprocess.run([sys.executable, "-m", "safeclick_sdk.devkit", "keygen", "--out", str(out)],
                              capture_output=True, text=True, timeout=60, check=True)
        body = "".join(out.read_text(encoding="ascii").splitlines()[1:-1])
        self.assertNotIn("BEGIN", done.stdout + done.stderr)
        self.assertNotIn(body, done.stdout + done.stderr)
        self.assertIn("SAFECLICK_RELEASE_SIGNING_KEY", done.stdout)
        self.assertIn("DELETE the file", done.stdout)

    def test_sign_and_verify_like_the_installer(self):
        key_path = self.tmp / "key.pem"
        public = self.signing.keygen(key_path)
        paths = write_release(find_project(self.root), self.tmp / "dist", branch="main", commit=COMMIT)
        key = self.signing.load_private_key(key_file=key_path)
        sig = self.signing.sign_release(paths["release"], key)
        signature, message = sig.read_bytes(), paths["release"].read_bytes()
        self.assertEqual(len(base64.b64decode(signature)), 64)
        self.assertTrue(self.signing.verify(public, signature, message))
        self.assertFalse(self.signing.verify(public, signature, message + b" "))
        other = self.signing.keygen(self.tmp / "other.pem")
        self.assertFalse(self.signing.verify(other, signature, message))
        report = compat.check_built_release(self.tmp / "dist", branch="main", public_key=public)
        self.assertTrue(report.ok, report.to_json())
        self.assertFalse(compat.check_built_release(self.tmp / "dist", public_key=other).ok)

    def test_the_key_can_come_from_the_environment_and_must_be_ed25519(self):
        key_path = self.tmp / "key.pem"
        self.signing.keygen(key_path)
        with mock.patch.dict(os.environ, {"SC_TEST_KEY": key_path.read_text(encoding="ascii")}):
            self.signing.load_private_key(env="SC_TEST_KEY")
        with mock.patch.dict(os.environ, {"SC_TEST_KEY": ""}), self.assertRaisesRegex(self.signing.SigningError, "empty"):
            self.signing.load_private_key(env="SC_TEST_KEY")
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec

        other = ec.generate_private_key(ec.SECP256R1()).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        (self.tmp / "ec.pem").write_bytes(other)
        with self.assertRaisesRegex(self.signing.SigningError, "not an Ed25519 key"):
            self.signing.load_private_key(key_file=self.tmp / "ec.pem")
        (self.tmp / "junk.pem").write_bytes(b"-----BEGIN" + b" PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")
        with self.assertRaises(self.signing.SigningError) as caught:
            self.signing.load_private_key(key_file=self.tmp / "junk.pem")
        self.assertNotIn("AAAA", str(caught.exception))
        with self.assertRaisesRegex(self.signing.SigningError, "exactly one"):
            self.signing.load_private_key()

    def test_importing_the_signing_module_loads_no_cryptography(self):
        code = "import sys, safeclick_sdk.devkit.signing, safeclick_sdk.devkit.cli; print('cryptography' in sys.modules)"
        done = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, timeout=60, check=True)
        self.assertEqual(done.stdout.strip(), "False")


class CompatTests(ProjectCase):
    def report(self):
        return compat.run_checks(find_project(self.root))

    def errors(self, section=None) -> str:
        report = self.report()
        return "\n".join(e for s in report.sections if section in (None, s.name) for e in s.errors)

    def test_the_template_passes(self):
        report = self.report()
        self.assertTrue(report.ok, json.dumps(report.to_json(), indent=1))

    def test_layout_rules(self):
        (self.pkg / "apps.py").write_text("", encoding="utf-8")
        (self.pkg / "migrations").mkdir()
        (self.pkg / "migrations" / "__init__.py").write_text("", encoding="utf-8")
        errors = self.errors("layout")
        self.assertIn("apps.py", errors)
        self.assertIn("migrations_not_allowed", errors)
        self.assertEqual(self.errors("release"), "")  # with apps.py the wheel is a Django app, which may ship migrations
        (self.pkg / "apps.py").unlink()
        self.assertIn("migrations_not_allowed", self.errors("release"))
        (self.pkg / "migrations" / "__init__.py").unlink()
        (self.pkg / "migrations").rmdir()
        (self.pkg / "entry.py").unlink()
        self.assertIn("entry.py is missing", self.errors("layout"))

    def test_manifest_rules(self):
        base = self.manifest()
        for change, expected in (({"depends_on": ["x_ext"]}, "extension_dependency"), ({"sdk": ">=1.0.0,<1.1.0"}, "sdk_incompatible"),
                                 ({"authorisation": ["PUBLIC_AUDIT"]}, "TESTING_AUTHORISATION"), ({"tier": "gold"}, "bad_manifest"),
                                 ({"scheduled_jobs": [{"command": "mail_servers_tidy", "interval_minutes": 60}]}, "scheduled_jobs")):
            with self.subTest(change=change):
                self.set_manifest({**base, **change})
                self.assertIn(expected, self.errors("manifest"))
        self.set_manifest({**base, "authorisation": ["TESTING_AUTHORISATION", "PUBLIC_AUDIT"], "statement_addon": {
            "version": "2026-12-22a", "text": "Reads public MX records.", "checks": [
                {"check": "MX", "operation": "DNS_QUERY", "target_scope": "attested_host"}]}})
        section = next(s for s in self.report().sections if s.name == "manifest")
        self.assertTrue(section.ok)
        self.assertIn("extra detail only. It grants nothing", " ".join(section.warnings))

    def test_code_rules(self):
        self.edit("src/mail_servers/entry.py", '.with_name("safeclick.json")))', '.with_name("safeclick.json")), app_config="x.apps.Y")')
        self.assertIn("leave app_config out", self.errors("code"))
        self.edit("src/mail_servers/entry.py", ', app_config="x.apps.Y")', ")")
        self.edit("src/mail_servers/rules.py", "class NoMailServersRule(FindingRule):", "class NoMailServersRule:")
        self.assertIn("not a subclass of safeclick_sdk FindingRule", self.errors("code"))
        data = self.manifest()
        data["check_types"][0]["adapter"] = "mail_servers.missing"
        self.set_manifest(data)
        self.assertIn("not a module file inside the package", self.errors("code"))

    def test_import_rules(self):
        cases = {
            "src/mail_servers/views.py": ("import socket\n", "socket is not allowed"),
            "src/mail_servers/rules.py": ("import yaml\n", "SafeClick installs a release without dependencies"),
            "src/mail_servers/checks.py": ("from safeclick_sdk.devkit import pretend\n", "development only"),
        }
        for path, (line, expected) in cases.items():
            with self.subTest(path=path):
                original = (self.root / path).read_text(encoding="utf-8")
                self.write(path, line + original)
                self.assertIn(expected, self.errors("imports"))
                self.write(path, original)
        original = (self.pkg / "adapter.py").read_text(encoding="utf-8")
        for line, expected in (("from . import checks\n", "no relative imports"), ("import safeclick_sdk\n", "standard library only"),
                               ("import os\n", "os is not allowed")):
            with self.subTest(line=line):
                self.write("src/mail_servers/adapter.py", line + original)
                self.assertIn(expected, self.errors("imports"))
        self.write("src/mail_servers/adapter.py", original + "\nDATA = open('x').read()\n")
        self.assertIn("open() is not allowed", self.errors("imports"))
        self.write("src/mail_servers/adapter.py", original)
        self.assertEqual(self.errors("imports"), "")

    def test_fixture_problems_are_errors(self):
        self.fixture("bad", [self.mx_response(status="weird")])
        self.assertIn("invalid_response", self.errors("fixtures"))
        self.fixture("bad", [], asset_type="SERVER", identifier="srv")
        self.assertIn("is not one of the extension's", self.errors("fixtures"))
        self.write("fixtures/bad.json", "{")
        self.assertIn("not JSON", self.errors("fixtures"))
