"""Everything the operator's `plugin add` command needs from GitHub, and nothing else.

Used only by that command. Running a task never contacts GitHub. The model has no way to reach
any of this. Rules enforced here:

  * https only, and only github.com, codeload.github.com, api.github.com, on every redirect hop
  * a plugin is pinned to a full 40-character commit, never a branch or tag, which can move
  * the commit must be in the history of the named repository (GitHub serves a fork's commit
    under the parent's URL, so "owner/repo@sha" alone proves nothing)
  * archives are extracted with path, symlink, size and file-count limits
  * the extracted tree is fingerprinted so later tampering is detected
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import stat
import urllib.error
import urllib.request
import zipfile
import zlib
from pathlib import Path, PurePosixPath
from urllib.parse import urlparse

HOSTS = {"github.com", "codeload.github.com", "api.github.com"}
MAX_ARCHIVE = 50_000_000
MAX_FILES, MAX_TOTAL, MAX_FILE = 5000, 100_000_000, 20_000_000

_OWNER = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})"
_REPO = r"[A-Za-z0-9_.-]{1,100}"
_SPEC = re.compile(rf"github:({_OWNER})/({_REPO})@([0-9a-f]{{40}})")


class GitHubError(RuntimeError):
    """Something the operator needs to know, in plain words."""


def parse_spec(spec: str) -> tuple[str, str, str]:
    m = _SPEC.fullmatch(spec.strip())
    if not m:
        raise ValueError(
            "the source must look like github:OWNER/REPO@<40-character commit SHA>. Only GitHub is supported, "
            "and a full commit SHA is required, because a branch or tag can be moved after you review the code."
        )
    return m.group(1), m.group(2), m.group(3)


def _check_url(url: str) -> None:
    u = urlparse(url)
    if u.scheme != "https" or u.hostname not in HOSTS or u.username or u.port not in (None, 443):
        raise GitHubError(f"refusing to contact {u.hostname or url}: only https to {', '.join(sorted(HOSTS))} is allowed")


class _Guard(urllib.request.HTTPRedirectHandler):
    """Every redirect hop must stay on GitHub, and a token never follows a request to another host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _check_url(newurl)
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and urlparse(newurl).hostname != "api.github.com":
            new.headers.pop("Authorization", None)
            new.unredirected_hdrs.pop("Authorization", None)
        return new


def fetch(url: str, *, limit: int = MAX_ARCHIVE) -> bytes:
    """GET with the host allowlist. COLD_WELD_GITHUB_TOKEN, if set, is sent to api.github.com only."""
    _check_url(url)
    headers = {"User-Agent": "cold-weld", "Accept": "application/vnd.github+json, application/zip"}
    token = os.environ.get("COLD_WELD_GITHUB_TOKEN")
    if token and urlparse(url).hostname == "api.github.com":
        headers["Authorization"] = f"Bearer {token}"
    try:
        with urllib.request.build_opener(_Guard).open(urllib.request.Request(url, headers=headers), timeout=60) as r:
            data = r.read(limit + 1)
    except urllib.error.HTTPError as exc:
        if exc.code in (403, 429):
            raise GitHubError("GitHub refused the request, most likely its rate limit. Set COLD_WELD_GITHUB_TOKEN "
                              "to a read-only token, or retry later.") from None
        raise GitHubError(f"GitHub answered {exc.code} for {url}") from None
    except (urllib.error.URLError, TimeoutError) as exc:
        raise GitHubError(f"could not reach GitHub: {getattr(exc, 'reason', exc)}") from None
    if len(data) > limit:
        raise GitHubError(f"download is larger than the {limit // 1_000_000} MB limit")
    return data


def _api(path: str, fetcher) -> dict:
    try:
        return json.loads(fetcher(f"https://api.github.com{path}", limit=5_000_000))
    except ValueError:
        raise GitHubError("GitHub returned something that is not JSON") from None


def check_history(owner: str, repo: str, sha: str, branch: str | None = None, fetcher=None) -> str:
    """Refuse a commit that is not in the repository's own history. Returns the branch checked."""
    fetcher = fetcher or fetch
    base = branch or _api(f"/repos/{owner}/{repo}", fetcher).get("default_branch")
    if not base or not re.fullmatch(r"[A-Za-z0-9._/-]{1,100}", base):
        raise GitHubError("could not determine the repository's default branch")
    try:
        status = _api(f"/repos/{owner}/{repo}/compare/{base}...{sha}", fetcher).get("status")
    except GitHubError as exc:
        if "404" in str(exc) or "422" in str(exc):
            status = "missing"
        else:
            raise
    if status not in ("behind", "identical"):
        raise GitHubError(
            f"commit {sha[:12]} is not in the history of {owner}/{repo}'s '{base}' branch (compare says '{status}'). "
            "It may come from a fork or an unmerged branch. Pin a commit that is on the branch, or name another "
            "branch with --branch after reviewing where it came from."
        )
    return base


def download(owner: str, repo: str, sha: str, fetcher=None) -> bytes:
    return (fetcher or fetch)(f"https://github.com/{owner}/{repo}/archive/{sha}.zip")


def extract_zip(data: bytes, dest: Path) -> tuple[int, int]:
    """Unpack a GitHub archive into dest. Returns (files, bytes). Raises on anything suspicious."""
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    root = dest.resolve()
    try:
        return _extract(data, dest, root)
    except GitHubError:
        raise
    except (zipfile.BadZipFile, zipfile.LargeZipFile, zlib.error, EOFError, ValueError, NotImplementedError,
            RuntimeError, OverflowError) as exc:  # truncated, corrupt, encrypted or exotic
        raise GitHubError(f"the archive is corrupt or uses features this tool refuses ({type(exc).__name__})") from None


def _extract(data: bytes, dest: Path, root: Path) -> tuple[int, int]:
    files = total = 0
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise GitHubError("the download is not a valid zip archive") from None
    with z:
        infos = z.infolist()
        if len(infos) > MAX_FILES:
            raise GitHubError(f"archive has more than {MAX_FILES} entries")
        tops = {PurePosixPath(i.filename).parts[0] for i in infos if PurePosixPath(i.filename).parts}
        if len(tops) != 1:
            raise GitHubError("unexpected archive layout (expected one top-level folder)")
        for info in infos:
            parts = PurePosixPath(info.filename).parts[1:]  # drop the repo-<sha> folder
            if not parts:
                continue
            if "\\" in info.filename or ".." in parts or PurePosixPath(info.filename).is_absolute() or ":" in parts[0]:
                raise GitHubError(f"unsafe path in archive: {info.filename!r}")
            mode = info.external_attr >> 16
            if stat.S_ISLNK(mode):
                raise GitHubError(f"archive contains a symbolic link ({info.filename!r}); refusing it")
            target = root.joinpath(*parts)
            if not target.resolve().is_relative_to(root):
                raise GitHubError(f"unsafe path in archive: {info.filename!r}")
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            if info.file_size > MAX_FILE:
                raise GitHubError(f"{info.filename} is larger than {MAX_FILE // 1_000_000} MB")
            target.parent.mkdir(parents=True, exist_ok=True)
            written = 0
            with z.open(info) as src, open(target, "wb") as out:  # count real bytes; the header can lie
                while chunk := src.read(65536):
                    written += len(chunk)
                    total += len(chunk)
                    if written > MAX_FILE or total > MAX_TOTAL:
                        raise GitHubError("archive expands beyond the size limit")
                    out.write(chunk)
            target.chmod(0o755 if mode & 0o100 else 0o644)
            files += 1
    return files, total


def tree_sha256(directory: Path) -> str:
    """A fingerprint of every file's path, content and executable bit. Compiled caches are ignored."""
    directory = Path(directory)
    entries = []
    for p in directory.rglob("*"):
        if "__pycache__" in p.parts or p.suffix == ".pyc" or p.is_dir() and not p.is_symlink():
            continue
        rel = p.relative_to(directory).as_posix()
        if p.is_symlink():
            entries.append((rel, f"L {os.readlink(p)}"))
        else:
            entries.append((rel, f"F {int(bool(p.stat().st_mode & 0o111))} {hashlib.sha256(p.read_bytes()).hexdigest()}"))
    h = hashlib.sha256()
    for rel, desc in sorted(entries):
        h.update(f"{rel}\0{desc}\n".encode())
    return h.hexdigest()
