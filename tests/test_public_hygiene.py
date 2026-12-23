"""
This repository is public. Every text file, in the working tree and in every commit of the history (every blob
reachable from any ref), is scanned for things that must never be in it: e-mail addresses (other than reserved example
domains), IP addresses outside the documentation ranges, absolute paths from a developer's machine, private host names
and deployment paths, private keys and access tokens. Every commit's author, committer and message are checked too. A
match reports where it is, never what it is.
"""

import ipaddress
import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {".git", "__pycache__", ".venv", "dist", "build"}
TEXT_SUFFIXES = {".py", ".md", ".toml", ".txt", ".json", ".yml", ".yaml", ".cfg", ".ini", ".css", ".html", ".tmpl", ""}

EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+\.)+[A-Za-z]{2,}")
EXAMPLE_DOMAINS = re.compile(r"@(?:[A-Za-z0-9-]+\.)*(example\.(com|org|net)|example|test|invalid|localhost)$", re.I)
IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
# Documentation ranges, plus the loopback address the dev kit's preview binds to (it names no machine).
DOC_NETWORKS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "0.0.0.0/32", "127.0.0.1/32")]
FORBIDDEN = {
    "absolute user path": re.compile(r"[A-Za-z]:[\\/]+Users[\\/]|/home/[a-z]|/Users/[A-Za-z]"),
    "deployment path": re.compile(r"/opt/safeclick|/etc/safeclick|/var/lib/safeclick"),
    "private host name": re.compile(r"\b[a-z0-9-]+\.(?:test|local|internal|lan)\b(?::\d+)?", re.I),
    "private key": re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    "access token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|AKIA[0-9A-Z]{16}|"
                               r"xox[abprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{32,})"),
}
ALLOWED_HOSTS = {"health-check.invalid"}
# The only addresses allowed in commit metadata: the publisher's GitHub no-reply address and co-author trailers.
COMMIT_EMAILS = {"81402506+sanjaywe6@users.noreply.github.com", "noreply@anthropic.com"}


def repository_files():
    try:
        listed = subprocess.run(["git", "ls-files", "-z", "-co", "--exclude-standard"], cwd=ROOT, capture_output=True,
                                check=True, timeout=30).stdout.decode("utf-8").split("\0")
        return [ROOT / name for name in listed if name]
    except (OSError, subprocess.SubprocessError):
        return [p for p in ROOT.rglob("*") if p.is_file() and not SKIP_DIRS & set(p.relative_to(ROOT).parts)]


def git(*args):
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, check=True, timeout=30).stdout.decode("utf-8")


def inside_a_git_checkout():
    try:
        return git("rev-parse", "--show-toplevel").strip() and (ROOT / ".git").exists()
    except (OSError, subprocess.SubprocessError):
        return False


def problems_in_text(where: str, text: str) -> list[str]:
    problems = []
    for number, line in enumerate(text.splitlines(), 1):
        at = f"{where}:{number}"
        for match in EMAIL.finditer(line):
            if not EXAMPLE_DOMAINS.search(match.group(0)):
                problems.append(f"{at}: e-mail address")
        for match in IPV4.finditer(line):
            try:
                address = ipaddress.ip_address(match.group(1))
            except ValueError:
                continue
            if not any(address in network for network in DOC_NETWORKS):
                problems.append(f"{at}: IP address outside the documentation ranges")
        for label, pattern in FORBIDDEN.items():
            for match in pattern.finditer(line):
                if label == "private host name" and match.group(0).lower() in ALLOWED_HOSTS:
                    continue
                problems.append(f"{at}: {label}")
    return problems


def scanned(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    suffix = "." + name.rsplit(".", 1)[-1].lower() if "." in name else ""
    return suffix in TEXT_SUFFIXES and name != "test_public_hygiene.py"


def commit_metadata_problems(repo: Path) -> list[str]:
    """Every commit's author, committer and message (all refs of `repo`): only the public addresses, nothing private.
    It reads the history only, so it gives the same answer in a fresh clone, whatever that clone's own git config."""
    log = subprocess.run(["git", "log", "--all", "--format=%H%x00%an <%ae>%x00%cn <%ce>%x00%B%x01"], cwd=repo,
                         capture_output=True, check=True, timeout=60).stdout.decode("utf-8")
    problems = []
    for record in filter(str.strip, log.split("\x01")):
        commit, author, committer, message = record.strip().split("\x00", 3)
        for role, value in (("author", author), ("committer", committer), ("message", message)):
            for match in EMAIL.finditer(value):
                if match.group(0).lower() not in COMMIT_EMAILS and not EXAMPLE_DOMAINS.search(match.group(0)):
                    problems.append(f"{commit[:9]}: {role} e-mail address")
            if role == "message":
                for label, pattern in FORBIDDEN.items():
                    if pattern.search(value):
                        problems.append(f"{commit[:9]}: {label} in the message")
    return problems


def history_problems(repo: Path) -> tuple[list[str], int]:
    """Problems in every text blob reachable from any ref of `repo`, and how many blobs were scanned."""
    def run(*args, data=None):
        return subprocess.run(["git", *args], cwd=repo, input=data, capture_output=True, check=True, timeout=120).stdout

    blobs = {}  # every object reachable from any ref, with one path it had
    for line in run("rev-list", "--all", "--objects").decode("utf-8").splitlines():
        sha, _, path = line.partition(" ")
        if path and sha not in blobs:
            blobs[sha] = path
    kinds = run("cat-file", "--batch-check", data="\n".join(blobs).encode() + b"\n").decode().splitlines()
    wanted = [r.split()[0] for r in kinds if r.split()[1] == "blob" and scanned(blobs[r.split()[0]])]
    data = run("cat-file", "--batch", data="\n".join(wanted).encode() + b"\n")
    problems, offset = [], 0
    for sha in wanted:  # each answer: "<sha> blob <size>\n" + content + "\n"
        header_end = data.index(b"\n", offset)
        got, _kind, size = data[offset:header_end].decode().split()
        assert got == sha
        content = data[header_end + 1:header_end + 1 + int(size)]
        offset = header_end + 1 + int(size) + 1
        problems += problems_in_text(f"{sha[:9]}:{blobs[sha]}", content.decode("utf-8", errors="replace"))
    return problems, len(wanted)


class PublicHygieneTests(unittest.TestCase):
    def test_commit_authors_committers_and_messages_carry_only_public_addresses(self):
        # The history is what is published, so the check is on it alone. A clone's own git config is not checked: a
        # fresh clone has none, and a wrong one shows up here as soon as it makes a commit.
        if not inside_a_git_checkout():
            self.skipTest("not a git checkout (for example an unpacked sdist)")
        self.assertEqual(commit_metadata_problems(ROOT), [])

    def test_nothing_private_in_any_text_file(self):
        problems = []
        for path in repository_files():
            relative = path.relative_to(ROOT).as_posix()
            if path.is_file() and scanned(relative):
                problems += problems_in_text(relative, path.read_text(encoding="utf-8", errors="replace"))
        self.assertEqual(problems, [])

    def test_nothing_private_in_any_file_of_any_commit(self):
        if not inside_a_git_checkout():
            self.skipTest("not a git checkout (for example an unpacked sdist)")
        problems, scanned_blobs = history_problems(ROOT)
        self.assertGreater(scanned_blobs, 0)
        self.assertEqual(problems, [])

    def test_the_history_scan_finds_what_was_deleted_later(self):
        import shutil
        import tempfile

        repo = Path(tempfile.mkdtemp(prefix="sc-hygiene-"))
        self.addCleanup(shutil.rmtree, repo, True)

        def run(*args):
            subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args], cwd=repo,
                           capture_output=True, check=True, timeout=30)

        try:
            run("init", "-q")
        except (OSError, subprocess.SubprocessError):
            self.skipTest("git is not available")
        (repo / "notes.md").write_text("ask " + "someone" + "@" + "mail.co" + "\n", encoding="utf-8")
        run("add", "notes.md")
        run("commit", "-q", "-m", "first")
        (repo / "notes.md").write_text("nothing here\n", encoding="utf-8")
        run("commit", "-q", "-am", "second")
        problems, scanned_blobs = history_problems(repo)
        self.assertEqual(scanned_blobs, 2)
        self.assertEqual(len(problems), 1)
        self.assertTrue(problems[0].endswith(":notes.md:1: e-mail address"), problems)

    def test_the_commit_check_reads_the_history_not_the_local_config(self):
        import shutil
        import tempfile

        repo = Path(tempfile.mkdtemp(prefix="sc-hygiene-"))
        self.addCleanup(shutil.rmtree, repo, True)

        def commit(email, message):
            subprocess.run(["git", "-c", "user.name=t", "-c", f"user.email={email}", "commit", "-q", "--allow-empty",
                            "-m", message], cwd=repo, capture_output=True, check=True, timeout=30)

        try:
            subprocess.run(["git", "init", "-q"], cwd=repo, capture_output=True, check=True, timeout=30)
        except (OSError, subprocess.SubprocessError):
            self.skipTest("git is not available")
        commit(sorted(COMMIT_EMAILS)[0], "public")  # no user.email in the repository's own config at any point
        self.assertEqual(commit_metadata_problems(repo), [])
        commit("someone" + "@" + "mail.co", "private author")
        problems = commit_metadata_problems(repo)
        self.assertEqual(len(problems), 2, problems)  # author and committer
        self.assertTrue(all(p.endswith(("author e-mail address", "committer e-mail address")) for p in problems))

    def test_the_scanner_finds_what_it_must(self):
        samples = {
            "e-mail": "contact " + "someone" + "@" + "mail.co",
            "ip": "10" + ".1.2.3",
            "path": "C:" + "\\Users\\x",
            "host": "app." + "test",
            "key": "-----BEGIN " + "PRIVATE KEY-----",
            "token": "gh" + "p_" + "A1b2C3d4" * 5,
        }
        self.assertTrue(EMAIL.search(samples["e-mail"]) and not EXAMPLE_DOMAINS.search(samples["e-mail"]))
        self.assertFalse(any(ipaddress.ip_address(IPV4.search(samples["ip"]).group(1)) in n for n in DOC_NETWORKS))
        self.assertTrue(FORBIDDEN["absolute user path"].search(samples["path"]))
        self.assertTrue(FORBIDDEN["private host name"].search(samples["host"]))
        self.assertTrue(FORBIDDEN["private key"].search(samples["key"]))
        self.assertTrue(FORBIDDEN["access token"].search(samples["token"]))
        self.assertTrue(problems_in_text("x", samples["e-mail"] + " " + samples["host"]))
