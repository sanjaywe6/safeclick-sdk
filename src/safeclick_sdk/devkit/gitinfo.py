"""
The commit and branch a release is built from, read from the project's git repository (dev kit only; the only
dev-kit module that starts a process). `git` runs with a fixed argument list, no shell, and a short timeout.
"""

from __future__ import annotations

import re
import subprocess  # noqa: S404 — dev kit only: runs `git` with fixed arguments, never a shell
from pathlib import Path

COMMIT = re.compile(r"^[0-9a-f]{40}$")
BRANCH = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$")


class GitError(Exception):
    pass


def _git(root: Path, *args: str) -> str:
    try:
        done = subprocess.run(  # noqa: S603, S607 — fixed argument list
            ["git", *args], cwd=str(root), capture_output=True, text=True, timeout=20, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise GitError(f"git could not run ({type(error).__name__})") from None
    if done.returncode != 0:
        raise GitError((done.stderr or done.stdout).strip().splitlines()[-1][:200] if (done.stderr or done.stdout).strip() else "git failed")
    return done.stdout.strip()


def head_commit(root: Path) -> str:
    commit = _git(root, "rev-parse", "HEAD")
    if not COMMIT.fullmatch(commit):
        raise GitError("HEAD is not a 40-character commit id")
    return commit


def current_branch(root: Path) -> str:
    try:
        branch = _git(root, "symbolic-ref", "--quiet", "--short", "HEAD")
    except GitError:
        raise GitError("HEAD is detached (a tag build?): give the release branch with --branch") from None
    return branch


def commit_on_branch(root: Path, commit: str, branch: str) -> bool:
    """Whether `commit` is reachable from `branch` (locally, or from origin/<branch>)."""
    for ref in (branch, f"origin/{branch}"):
        try:
            _git(root, "merge-base", "--is-ancestor", commit, ref)
            return True
        except GitError:
            continue
    return False


def is_dirty(root: Path) -> bool:
    try:
        return bool(_git(root, "status", "--porcelain"))
    except GitError:
        return False


def valid_branch(name: str) -> bool:
    return bool(BRANCH.fullmatch(name)) and ".." not in name and not name.endswith((".", "/", ".lock"))
