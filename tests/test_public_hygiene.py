"""
This repository is public. Every text file is scanned for things that must never be in it: e-mail addresses (other
than reserved example domains), IP addresses outside the documentation ranges, absolute paths from a developer's
machine, private host names and deployment paths, and private keys. A match reports `path:line` only.
"""

import ipaddress
import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {".git", "__pycache__", ".venv", "dist", "build"}
TEXT_SUFFIXES = {".py", ".md", ".toml", ".txt", ".json", ".yml", ".yaml", ".cfg", ".ini", ".css", ".html", ""}

EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+\.)+[A-Za-z]{2,}")
EXAMPLE_DOMAINS = re.compile(r"@(?:[A-Za-z0-9-]+\.)*(example\.(com|org|net)|example|test|invalid|localhost)$", re.I)
IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
DOC_NETWORKS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "0.0.0.0/32")]
FORBIDDEN = {
    "absolute user path": re.compile(r"[A-Za-z]:[\\/]+Users[\\/]|/home/[a-z]|/Users/[A-Za-z]"),
    "deployment path": re.compile(r"/opt/safeclick|/etc/safeclick|/var/lib/safeclick"),
    "private host name": re.compile(r"\b[a-z0-9-]+\.(?:test|local|internal|lan)\b(?::\d+)?", re.I),
    "private key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
}
ALLOWED_HOSTS = {"health-check.invalid"}


def repository_files():
    try:
        listed = subprocess.run(["git", "ls-files", "-z", "-co", "--exclude-standard"], cwd=ROOT, capture_output=True,
                                check=True, timeout=30).stdout.decode("utf-8").split("\0")
        return [ROOT / name for name in listed if name]
    except (OSError, subprocess.SubprocessError):
        return [p for p in ROOT.rglob("*") if p.is_file() and not SKIP_DIRS & set(p.relative_to(ROOT).parts)]


class PublicHygieneTests(unittest.TestCase):
    def test_nothing_private_in_any_text_file(self):
        problems = []
        for path in repository_files():
            if not path.is_file() or path.suffix.lower() not in TEXT_SUFFIXES or path.name == "test_public_hygiene.py":
                continue
            for number, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                where = f"{path.relative_to(ROOT).as_posix()}:{number}"
                for match in EMAIL.finditer(line):
                    if not EXAMPLE_DOMAINS.search(match.group(0)):
                        problems.append(f"{where}: e-mail address")
                for match in IPV4.finditer(line):
                    try:
                        address = ipaddress.ip_address(match.group(1))
                    except ValueError:
                        continue
                    if not any(address in network for network in DOC_NETWORKS):
                        problems.append(f"{where}: IP address outside the documentation ranges")
                for label, pattern in FORBIDDEN.items():
                    for match in pattern.finditer(line):
                        if label == "private host name" and match.group(0).lower() in ALLOWED_HOSTS:
                            continue
                        problems.append(f"{where}: {label}")
        self.assertEqual(problems, [])

    def test_the_scanner_finds_what_it_must(self):
        samples = {
            "e-mail": "contact " + "someone" + "@" + "mail.co",
            "ip": "10" + ".1.2.3",
            "path": "C:" + "\\Users\\x",
            "host": "app." + "test",
            "key": "-----BEGIN " + "PRIVATE KEY-----",
        }
        self.assertTrue(EMAIL.search(samples["e-mail"]) and not EXAMPLE_DOMAINS.search(samples["e-mail"]))
        self.assertFalse(any(ipaddress.ip_address(IPV4.search(samples["ip"]).group(1)) in n for n in DOC_NETWORKS))
        self.assertTrue(FORBIDDEN["absolute user path"].search(samples["path"]))
        self.assertTrue(FORBIDDEN["private host name"].search(samples["host"]))
        self.assertTrue(FORBIDDEN["private key"].search(samples["key"]))
