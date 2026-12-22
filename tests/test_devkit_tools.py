"""The dev kit's other tools (preview, record, new, the command line) and its separation from the runtime SDK."""

import ast
import http.client
import io
import json
import socket
import struct
import subprocess
import sys
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from safeclick_sdk.devkit import cli, preview, record, scaffold
from safeclick_sdk.gallery import valid

from .devkit_support import ProjectCase

SRC = Path(__file__).resolve().parent.parent / "src" / "safeclick_sdk"
DEVKIT = SRC / "devkit"
LOOPBACK = "127.0.0.1"


class PreviewRenderTests(unittest.TestCase):
    def test_every_gallery_view_renders_every_block(self):
        everything = preview.render_view(valid()["everything"])
        for block in ("summary_cards", "key_value", "table", "timeline", "checklist", "time_series", "empty_state", "notice"):
            self.assertIn(f'data-block="{block}"', everything)
        self.assertNotIn("<script", preview.gallery_page(theme="dark"))

    def test_text_is_escaped(self):
        data = {"schema_version": 1, "blocks": [
            {"type": "key_value", "items": [{"label": 'He said "hi" & left', "value": "1 < 2 > 0 'quoted'"}]}]}
        out = preview.render_view(data)
        self.assertIn("He said &quot;hi&quot; &amp; left", out)
        self.assertIn("1 &lt; 2 &gt; 0 &#x27;quoted&#x27;", out)

    def test_invalid_data_shows_the_neutral_box_and_nothing_else(self):
        out = preview.render_view({"schema_version": 1, "blocks": [{"type": "notice", "tone": "info", "text": "<img src=x>"}]})
        self.assertIn(preview.e(preview.VIEW_UNAVAILABLE), out)
        self.assertNotIn("img", out)

    def test_links_go_nowhere(self):
        data = {"schema_version": 1, "blocks": [{"type": "key_value", "items": [
            {"label": "a", "value": "b", "link": {"label": "Open", "to": "/dashboard/assets"}}]}]}
        out = preview.render_view(data)
        self.assertIn('title="SafeClick link: /dashboard/assets"', out)
        self.assertNotIn("href", out)

    def test_dates_and_numbers_read_as_in_safeclick(self):
        self.assertEqual(preview.format_at("2026-12-02T14:05:00Z"), "Dec 02, 2026, 14:05")
        self.assertEqual(preview.format_at("2026-12-20"), "Dec 20, 2026")
        self.assertEqual([preview.format_number(v) for v in (1234.5, 2, 0.125, -0.001)], ["1,234.5", "2", "0.13", "0"])
        self.assertEqual(preview.format_number(1.005), "1")  # 1.005 is 1.00499... as a double, as Intl rounds it
        self.assertEqual(preview._axis(0, 10), (0, 10, [0.0, 5.0, 10.0]))


class PreviewServerTests(ProjectCase):
    def setUp(self):
        super().setUp()
        self.server = preview.make_server(lambda theme: f"<p>{theme}</p>", 0)
        self.addCleanup(self.server.server_close)
        self.port = self.server.server_address[1]
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(self.server.shutdown)

    def get(self, path, host=None):
        conn = http.client.HTTPConnection(LOOPBACK, self.port, timeout=10)
        conn.request("GET", path, headers={"Host": host} if host else {})
        response = conn.getresponse()
        return response, response.read()

    def test_bound_to_loopback_only(self):
        self.assertEqual(self.server.server_address[0], LOOPBACK)
        self.assertEqual(preview.HOST, LOOPBACK)

    def test_pages_headers_and_refusals(self):
        with redirect_stdout(io.StringIO()):
            response, body = self.get("/?theme=dark")
            self.assertEqual((response.status, body), (200, b"<p>dark</p>"))
            self.assertIn("default-src 'none'", response.getheader("Content-Security-Policy"))
            self.assertEqual(response.getheader("X-Content-Type-Options"), "nosniff")
            self.assertEqual(self.get("/static/preview.css")[0].getheader("Content-Type"), "text/css; charset=utf-8")
            self.assertEqual(self.get("/gallery")[0].status, 200)
            self.assertEqual(self.get("/../etc/passwd")[0].status, 404)
            self.assertEqual(self.get("/", host=f"attacker.example:{self.port}")[0].status, 421)  # DNS rebinding
            self.assertEqual(self.get("/", host=f"localhost:{self.port}")[0].status, 200)


class FakeResolver:
    """A DNS server on the loopback address answering one canned MX response (with name compression)."""

    def __init__(self, rcode=0, answers=True):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((LOOPBACK, 0))
        self.port = self.sock.getsockname()[1]
        self.rcode, self.answers = rcode, answers
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        query, peer = self.sock.recvfrom(512)
        ident = query[:2]
        question = query[12:]
        an = 2 if self.answers else 0
        header = ident + struct.pack("!HHHHH", 0x8180 | self.rcode, 1, an, 0, 0)
        body = question
        if self.answers:
            for pref, label in ((20, b"\x03mx2"), (10, b"\x03mx1")):
                rdata = struct.pack("!H", pref) + label + b"\xc0\x0c"  # mxN.<the question name>
                body += b"\xc0\x0c" + struct.pack("!HHIH", 15, 1, 300, len(rdata)) + rdata
        self.sock.sendto(header + body, peer)

    def close(self):
        self.sock.close()


class RecordTests(unittest.TestCase):
    def test_dns_answers_are_parsed_into_the_reference_shape(self):
        server = FakeResolver()
        self.addCleanup(server.close)
        data = record.dns_query("example.com", "MX", LOOPBACK, port=server.port)
        self.assertEqual(data, {"name": "example.com", "type": "MX", "status": "present",
                                "records": ["10 mx1.example.com", "20 mx2.example.com"]})

    def test_nxdomain_and_nodata(self):
        for rcode, expected in ((3, "nxdomain"), (0, "no_records")):
            server = FakeResolver(rcode=rcode, answers=False)
            self.addCleanup(server.close)
            self.assertEqual(record.dns_query("example.com", "MX", LOOPBACK, port=server.port)["status"], expected)

    def test_bad_inputs_are_refused_before_any_query(self):
        with self.assertRaisesRegex(record.RecordError, "record_type"):
            record.dns_query("example.com", "ANY", LOOPBACK)
        with self.assertRaisesRegex(record.RecordError, "IP address"):
            record.dns_query("example.com", "MX", "resolver.example")
        with self.assertRaisesRegex(record.RecordError, "--resolver"):
            record.perform({"kind": "DNS_QUERY", "target_host": "example.com", "port": None, "path": None,
                            "params": {"record_type": "MX"}}, resolver=None)
        with self.assertRaisesRegex(record.RecordError, "not recorded"):
            record.perform({"kind": "WHOIS_QUERY", "target_host": "example.com", "port": None, "path": None, "params": {}}, resolver=None)

    def test_only_public_addresses_are_contacted(self):
        def answer(address):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 443))]

        for private in (LOOPBACK, "fd00::5", "fe80::1", "::1", "0.0.0.0"):  # loopback, private, link-local, unspecified
            with self.subTest(private=private), mock.patch.object(socket, "getaddrinfo", return_value=answer(private)):
                with self.assertRaisesRegex(record.RecordError, "non-public"):
                    record.public_addresses("example.com", 443)
        with mock.patch.object(socket, "getaddrinfo", return_value=answer("2a01:111::1")):  # a global (public) address
            self.assertEqual(record.public_addresses("example.com", 443), ["2a01:111::1"])

    def test_text_is_made_printable_and_bounded(self):
        self.assertEqual(record._text("a\u00e4\nb"), "a??b")
        self.assertEqual(len(record._text("x" * 5000)), 2048)


class CommandTests(ProjectCase):
    def cli(self, *args):
        out = io.StringIO()
        with redirect_stdout(out):
            code = cli.main(list(args))
        return code, out.getvalue()

    def test_run_and_check_exit_codes(self):
        self.assertEqual(self.cli("run", "--project", str(self.root), "--now", "2026-12-22T12:00:00Z")[0], 0)
        code, out = self.cli("check", "--project", str(self.root), "--json")
        self.assertEqual((code, json.loads(out)["ok"]), (0, True))
        self.fixture("broken", [self.mx_response(status="weird")])
        self.assertEqual(self.cli("run", "--project", str(self.root), "broken")[0], 1)
        self.assertEqual(self.cli("check", "--project", str(self.root))[0], 1)
        self.assertEqual(self.cli("run", "--project", str(self.tmp))[0], 2)  # not a project

    def test_record_needs_the_own_domain_confirmation(self):
        with redirect_stdout(io.StringIO()), mock.patch.object(record, "perform") as perform:
            self.assertEqual(cli.main(["record", "--project", str(self.root), "--domain", "example.com"]), 2)
        perform.assert_not_called()

    def test_record_writes_a_fixture_from_the_planned_operations(self):
        answer = ("ok", {"name": "example.com", "type": "MX", "status": "present", "records": ["10 mx.example.com"]})
        with mock.patch.object(record, "perform", return_value=answer) as perform:
            code, out = self.cli("record", "--project", str(self.root), "--domain", "Example.COM.", "--own-domain",
                                 "--resolver", "192.0.2.53")
        self.assertEqual(code, 0, out)
        self.assertIn("DEVELOPMENT ONLY", out)
        perform.assert_called_once()
        written = json.loads((self.root / "fixtures" / "recorded-example_com.json").read_text(encoding="utf-8"))
        self.assertEqual(written["responses"][0]["operation"]["target_host"], "example.com")
        self.assertEqual(self.cli("run", "--project", str(self.root), "recorded-example_com")[0], 0)
        self.assertEqual(self.cli("record", "--project", str(self.root), "--domain", "example.com", "--own-domain")[0], 2)  # exists

    def test_new_refuses_bad_names_and_non_empty_folders(self):
        for name in ("ab", "1abc", "Bad Name", "a" * 42):
            with self.subTest(name=name), self.assertRaises(scaffold.ScaffoldError):
                scaffold.names_for(name)
        with self.assertRaises(scaffold.ScaffoldError):
            scaffold.names_for("good_name", title='Bad "title"')
        self.assertEqual(self.cli("new", "mail-servers", "--dir", str(self.root))[0], 2)

    def test_the_template_is_data_only_and_fully_rendered(self):
        files = dict(scaffold.template_files())
        self.assertTrue(files)
        self.assertTrue(all(name.endswith(".tmpl") for name in files))
        self.assertFalse(list((DEVKIT / "template").rglob("*.py")))
        values = scaffold.names_for("mail-servers")

        def leftover(name, text):
            # No placeholder left; `{{` survives only as a GitHub Actions expression `${{ ` in a workflow file.
            if name.replace("\\", "/").split("/")[0] in ("dot-github", ".github"):
                text = text.replace("${{ ", "")
            return "{{" in text

        for name, text in files.items():
            self.assertFalse(leftover(name, scaffold.render(text, values)), name)
        for path in self.root.rglob("*"):
            if path.is_file():
                self.assertFalse(leftover(path.relative_to(self.root).as_posix(), path.read_text(encoding="utf-8")), path)
        self.assertTrue((self.root / ".github" / "workflows" / "release.yml").is_file())


def _imports(path: Path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield node, alias.name
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            yield node, node.module or ""
        elif isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("devkit"):
            yield node, "safeclick_sdk." + node.module


class SeparationTests(unittest.TestCase):
    """The runtime SDK never imports the dev kit; inside the dev kit, network, process and crypto code stays put."""

    NETWORK = {"socket", "ssl", "http", "urllib", "asyncio", "smtplib", "ftplib", "requests", "httpx", "urllib3"}

    def test_no_runtime_module_imports_the_dev_kit(self):
        for path in SRC.rglob("*.py"):
            if DEVKIT in path.parents:
                continue
            for node, name in _imports(path):
                self.assertFalse(name.startswith("safeclick_sdk.devkit") or ".devkit" in name or name == "devkit",
                                 f"{path.relative_to(SRC)}:{node.lineno}")

    def test_importing_the_sdk_loads_no_dev_kit_module(self):
        code = ("import sys, safeclick_sdk, safeclick_sdk.helpers.dns, safeclick_sdk.helpers.web, safeclick_sdk.gallery; "
                "print(sorted(m for m in sys.modules if m.startswith('safeclick_sdk.devkit')))")
        done = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, timeout=60, check=True)
        self.assertEqual(done.stdout.strip(), "[]")

    def test_network_process_and_crypto_code_live_only_where_documented(self):
        allowed = {
            "network": {"record.py", "preview.py"},
            "subprocess": {"gitinfo.py"},
            "cryptography": {"signing.py"},
        }
        for path in DEVKIT.rglob("*.py"):
            for node, name in _imports(path):
                root = name.split(".")[0]
                where = f"devkit/{path.name}:{node.lineno} imports {name}"
                if root in self.NETWORK and not (root == "urllib" and name == "urllib.parse"):
                    self.assertIn(path.name, allowed["network"], where)
                if root == "subprocess":
                    self.assertIn(path.name, allowed["subprocess"], where)
                if root == "cryptography":
                    self.assertIn(path.name, allowed["cryptography"], where)

    def test_cryptography_is_imported_only_inside_functions(self):
        tree = ast.parse((DEVKIT / "signing.py").read_text(encoding="utf-8"))
        for node in tree.body:
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                names = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""]
                self.assertFalse(any(n.startswith("cryptography") for n in names), f"module-level import at line {node.lineno}")
