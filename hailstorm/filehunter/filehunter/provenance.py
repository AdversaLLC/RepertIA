"""Which project did a file come from?

1. Find project roots on the drive (.git, package.json, pyproject.toml, Cargo.toml,
   go.mod, pom.xml ...), with name and GitHub/remote URL.
2. Exact match: every file git has ever stored has a "blob id" = SHA-1 of
   b"blob <size>\\0" + content. We hash each recovered file the same way and look
   it up in every local repository's full history (all branches, all commits), so
   a deleted source file is traced to repo + path even if it is gone from the
   working tree.
3. Fallback for files git never saw: same file name in a project, the project's
   package names in the file's imports, and text similarity to the project file.
"""
from __future__ import annotations

import configparser
import difflib
import hashlib
import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field

MARKERS = {"package.json": "node", "pyproject.toml": "python", "setup.py": "python", "setup.cfg": "python",
           "Cargo.toml": "rust", "go.mod": "go", "pom.xml": "java", "build.gradle": "java",
           "composer.json": "php", "Gemfile": "ruby", "CMakeLists.txt": "c/c++", "Makefile": "make"}
SKIP_DIRS = {"node_modules", ".venv", "venv", "__pycache__", "target", "dist", "build", ".tox", ".mypy_cache"}
CODE_EXT = {".py", ".js", ".ts", ".tsx", ".jsx", ".rs", ".go", ".java", ".kt", ".c", ".h", ".cpp", ".hpp", ".cs",
            ".rb", ".php", ".swift", ".sh", ".md", ".toml", ".json", ".yaml", ".yml", ".txt", ".html", ".css"}


def git_blob_id(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\x00" % len(data) + data).hexdigest()


def _remote_url(gitdir: str) -> str:
    cp = configparser.RawConfigParser()
    try:
        cp.read(os.path.join(gitdir, "config"), encoding="utf-8")
    except (configparser.Error, OSError):
        return ""
    for sec in cp.sections():
        if sec.startswith('remote "'):
            url = cp.get(sec, "url", fallback="")
            m = re.match(r"(?:git@|ssh://git@|https?://)(github\.com|gitlab\.com|bitbucket\.org)[:/](.+?)(?:\.git)?/?$", url)
            return f"https://{m.group(1)}/{m.group(2)}" if m else url
    return ""


def _project_name(root: str, kinds: list) -> str:
    try:
        if "node" in kinds:
            return json.load(open(os.path.join(root, "package.json"), encoding="utf-8")).get("name") or os.path.basename(root)
        for f in ("pyproject.toml", "Cargo.toml"):
            p = os.path.join(root, f)
            if os.path.exists(p):
                m = re.search(r'(?m)^\s*name\s*=\s*"([^"]+)"', open(p, encoding="utf-8", errors="ignore").read())
                if m:
                    return m.group(1)
        p = os.path.join(root, "go.mod")
        if os.path.exists(p):
            m = re.search(r"(?m)^module\s+(\S+)", open(p, encoding="utf-8", errors="ignore").read())
            if m:
                return m.group(1)
    except (OSError, ValueError):
        pass
    return os.path.basename(os.path.abspath(root))


@dataclass
class Project:
    root: str
    kinds: list
    name: str
    remote: str = ""
    is_git: bool = False
    packages: set = field(default_factory=set)   # importable top-level names
    files: dict = field(default_factory=dict)    # basename -> [relative paths] (current tree)


def find_projects(roots, max_files_per_project=20000) -> list[Project]:
    found = []
    for root in roots:
        for dp, dirs, files in os.walk(root):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not (d.startswith(".") and d != ".git")]
            is_git = ".git" in dirs or ".git" in files
            kinds = sorted({k for f, k in MARKERS.items() if f in files})
            if is_git or kinds:
                p = Project(dp, (["git"] if is_git else []) + kinds, _project_name(dp, kinds), is_git=is_git)
                if is_git:
                    gd = os.path.join(dp, ".git")
                    if os.path.isfile(gd):                     # worktree/submodule pointer
                        m = re.match(r"gitdir:\s*(.+)", open(gd).read().strip())
                        gd = os.path.join(dp, m.group(1)) if m else gd
                    p.remote = _remote_url(gd)
                n = 0
                for d2, ds2, fs2 in os.walk(dp):
                    ds2[:] = [d for d in ds2 if d not in SKIP_DIRS and not d.startswith(".")]
                    for f in fs2:
                        rel = os.path.relpath(os.path.join(d2, f), dp)
                        p.files.setdefault(f, []).append(rel)
                        if f == "__init__.py":
                            p.packages.add(os.path.basename(d2))
                        n += 1
                    if n > max_files_per_project:
                        break
                p.packages.add(re.sub(r"[^A-Za-z0-9_]", "_", p.name.split("/")[-1]).lower())
                found.append(p)
            if ".git" in dirs:
                dirs.remove(".git")
    return found


class BlobIndex:
    """blob id -> [(project, path, 'current'|'history')] across all local git repos."""

    def __init__(self, projects: list[Project]):
        self.map: dict[str, list] = {}
        self.has_git = shutil.which("git") is not None
        for p in projects:
            if p.is_git:
                self._index(p)

    def _add(self, sha, p, path, state):
        lst = self.map.setdefault(sha, [])
        if not any(x[0] is p and x[1] == path for x in lst):
            lst.append((p, path, state))

    def _index(self, p: Project):
        if not self.has_git:
            return self._index_file(p)
        g = ["git", "-C", p.root, "-c", "safe.directory=*"]
        cur = subprocess.run(g + ["ls-files", "-s"], capture_output=True, text=True, errors="replace")
        for line in cur.stdout.splitlines():
            meta, _, path = line.partition("\t")
            parts = meta.split()
            if len(parts) >= 2:
                self._add(parts[1], p, path, "current")
        hist = subprocess.run(g + ["rev-list", "--all", "--objects"], capture_output=True, text=True, errors="replace")
        for line in hist.stdout.splitlines():
            sha, _, path = line.partition(" ")
            if path:
                self._add(sha, p, path, "history")

    def _index_file(self, p: Project):
        """No git binary: parse .git/index (v2/v3) for the current tree."""
        try:
            data = open(os.path.join(p.root, ".git", "index"), "rb").read()
        except OSError:
            return
        if data[:4] != b"DIRC" or int.from_bytes(data[4:8], "big") not in (2, 3):
            return
        n, pos = int.from_bytes(data[8:12], "big"), 12
        for _ in range(n):
            sha = data[pos + 40:pos + 60].hex()
            flags = int.from_bytes(data[pos + 60:pos + 62], "big")
            extended = flags & 0x4000
            start = pos + 62 + (2 if extended else 0)
            end = data.index(b"\0", start)
            self._add(sha, p, data[start:end].decode("utf-8", "replace"), "current")
            pos += ((end - pos) // 8 + 1) * 8
        return

    def lookup(self, data: bytes):
        return self.map.get(git_blob_id(data), [])


_IMPORT = re.compile(r"(?m)^\s*(?:from\s+([A-Za-z_][\w]*)|import\s+([A-Za-z_][\w]*)|(?:const|let|var)\s+\w+\s*=\s*require\(['\"]([@\w./-]+)['\"]\)|import\s+.*?from\s+['\"]([@\w./-]+)['\"]|use\s+([a-z_][\w]*)::)")


def attribute(name: str, data: bytes, projects: list[Project], blobs: BlobIndex) -> dict:
    """{'project','root','remote','path','how','confidence','detail'} or {} when unknown."""
    hits = blobs.lookup(data)
    if hits:
        cur = [h for h in hits if h[2] == "current"]
        p, path, state = (cur or hits)[0]
        return {"project": p.name, "root": p.root, "remote": p.remote, "path": path, "how": "git blob match",
                "confidence": 1.0, "detail": "identical to the file in the working tree" if cur else
                "exists only in the repository's history (deleted or changed since)",
                "also_in": [f"{x[0].name}:{x[1]}" for x in hits[1:4]]}
    ext = os.path.splitext(name)[1].lower()
    if ext not in CODE_EXT or len(data) > 2_000_000:
        return {}
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return {}
    imports = {next(g for g in m.groups() if g).split("/")[0].lstrip("@").lower() for m in _IMPORT.finditer(text)}
    best = {}
    for p in projects:
        score, detail, path = 0.0, [], ""
        if name in p.files:
            score += 0.35
            path = p.files[name][0]
            detail.append(f"same file name as {path}")
            try:
                other = open(os.path.join(p.root, path), encoding="utf-8", errors="ignore").read(400_000)
                sim = difflib.SequenceMatcher(None, text[:200_000], other[:200_000], autojunk=False).quick_ratio()
                if sim > 0.5:
                    score += 0.5 * sim
                    detail.append(f"{sim:.0%} similar to it")
            except OSError:
                pass
        shared = imports & p.packages
        if shared:
            score += 0.3
            detail.append(f"imports {', '.join(sorted(shared)[:3])}")
        if score > best.get("confidence", 0.39):
            best = {"project": p.name, "root": p.root, "remote": p.remote, "path": path, "how": "heuristic",
                    "confidence": round(min(score, 0.95), 2), "detail": "; ".join(detail)}
    return best
