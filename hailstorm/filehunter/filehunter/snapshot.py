"""Folder snapshots and rule-based comparison (clean-room).

Ideas taken from Beyond Compare's documented behaviour (CLONE_SPEC C3, C7, C8):
  * a *snapshot* file records a folder's state so it can be compared later,
    even after the folder is gone or changed (offline --against);
  * comparison reports *orphans* (only on one side) and changed files;
  * *unimportant differences* (whitespace, case, line endings, blank lines)
    can be ignored so only real edits count.

What we add (not in the documented original):
  * content-hash move/rename detection: an orphan pair with equal SHA-256 is
    reported as "moved", not as one deletion plus one addition;
  * every file row carries its SHA-256, so a snapshot doubles as a hash set
    for the review UI and for `--known`.
"""
from __future__ import annotations

import csv
import datetime as _dt
import hashlib
import json
import os
import re
from dataclasses import dataclass

SCHEMA = "filehunter-snapshot/1"
# A text file also gets a hash of its rule-normalised lines, so "changed only
# in unimportant ways" can be decided later WITHOUT the old content.
NORM_RULES = ("eol", "ws", "blank")


def _sha256(path: str, chunk: int = 4 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(chunk), b""):
            h.update(b)
    return h.hexdigest()


def take(roots: list[str], follow_symlinks: bool = False) -> dict:
    """Walk `roots` and record relpath -> size, mtime_ns, sha256.
    Paths are stored relative to their root with forward slashes, keyed as
    `<root index>/<relpath>` when there is more than one root."""
    files: dict[str, dict] = {}
    errors: list[dict] = []
    for ri, root in enumerate(roots):
        root = os.path.abspath(root)
        for dp, dns, fns in os.walk(root, followlinks=follow_symlinks):
            dns.sort()
            for fn in sorted(fns):
                p = os.path.join(dp, fn)
                if os.path.islink(p) and not follow_symlinks:
                    continue
                rel = os.path.relpath(p, root).replace(os.sep, "/")
                key = rel if len(roots) == 1 else f"{ri}/{rel}"
                try:
                    st = os.stat(p)
                    rec = {"size": st.st_size, "mtime_ns": st.st_mtime_ns, "sha256": _sha256(p)}
                    t = _read_text(p)
                    if t is not None:
                        rec["norm_sha256"] = norm_hash(t, set(NORM_RULES))
                    files[key] = rec
                except OSError as e:
                    errors.append({"path": key, "error": str(e)})
    return {"schema": SCHEMA, "created_utc": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
            "roots": [os.path.abspath(r) for r in roots], "norm_rules": ",".join(NORM_RULES),
            "files": files, "errors": errors}


def save(snap: dict, path: str) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(snap, f, indent=1, sort_keys=True)
    os.replace(tmp, path)


def load(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        snap = json.load(f)
    if snap.get("schema") != SCHEMA:
        raise ValueError(f"{path}: not a {SCHEMA} file")
    return snap


# ------------------------------------------------------------------ rules
RULES = ("ws", "case", "eol", "blank")


def normalise(text: str, rules: set[str]) -> list[str]:
    """Apply unimportant-difference rules and return comparable lines.
    ws    : collapse runs of spaces/tabs, strip line ends
    case  : compare case-insensitively
    eol   : CRLF / CR / LF are equal (always applied when splitting lines)
    blank : drop blank lines"""
    if "eol" in rules:
        text = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = text.split("\n")
    out = []
    for ln in lines:
        if "ws" in rules:
            ln = re.sub(r"[ \t]+", " ", ln).strip()
        if "case" in rules:
            ln = ln.casefold()
        if "blank" in rules and not ln.strip():
            continue
        out.append(ln)
    return out


def norm_hash(text: str, rules: set[str]) -> str:
    return hashlib.sha256("\n".join(normalise(text, rules)).encode("utf-8")).hexdigest()


def _read_text(path: str, limit: int = 8 << 20) -> str | None:
    try:
        with open(path, "rb") as f:
            b = f.read(limit + 1)
    except OSError:
        return None
    if len(b) > limit or b"\x00" in b[:8192]:
        return None
    for enc in ("utf-8", "utf-16", "latin-1"):
        try:
            return b.decode(enc)
        except UnicodeDecodeError:
            continue
    return None


def text_verdict(a_path: str, b_path: str, rules: set[str]) -> str:
    """'unimportant' if the files differ only by the ignored rules,
    'important' if a real line differs, 'binary' if either is not text."""
    a, b = _read_text(a_path), _read_text(b_path)
    if a is None or b is None:
        return "binary"
    return "unimportant" if normalise(a, rules) == normalise(b, rules) else "important"


@dataclass
class Row:
    status: str       # same | changed | changed-unimportant | deleted | added | moved
    path: str         # path in the snapshot (left) or new path (right) for added
    new_path: str = ""
    size_left: int | None = None
    size_right: int | None = None
    sha_left: str = ""
    sha_right: str = ""


def compare(left: dict, right: dict, rules: set[str] | None = None) -> list[Row]:
    """Compare two snapshots (take() the live folder for the right side).
    With `rules`, a changed text file is 'changed-unimportant' when it differs
    only by those rules: decided from the stored normalised hashes when the
    rules equal the snapshot's norm_rules (works offline), otherwise by
    re-reading both files from the snapshot roots if they still exist."""
    rules = set(rules or ())
    L, R = left["files"], right["files"]
    stored = set(filter(None, left.get("norm_rules", "").split(","))) == rules == set(filter(None, right.get("norm_rules", "").split(",")))
    rows: list[Row] = []
    for p in sorted(L.keys() & R.keys()):
        a, b = L[p], R[p]
        if a["sha256"] == b["sha256"]:
            rows.append(Row("same", p, size_left=a["size"], size_right=b["size"], sha_left=a["sha256"], sha_right=b["sha256"]))
            continue
        st = "changed"
        if rules:
            if stored and a.get("norm_sha256") and a.get("norm_sha256") == b.get("norm_sha256"):
                st = "changed-unimportant"
            elif not stored and len(left.get("roots", [])) == len(right.get("roots", [])) == 1:
                lp, rp = os.path.join(left["roots"][0], p), os.path.join(right["roots"][0], p)
                if os.path.exists(lp) and os.path.exists(rp) and text_verdict(lp, rp, rules) == "unimportant":
                    st = "changed-unimportant"
        rows.append(Row(st, p, size_left=a["size"], size_right=b["size"], sha_left=a["sha256"], sha_right=b["sha256"]))
    gone = sorted(L.keys() - R.keys())
    new = sorted(R.keys() - L.keys())
    # move detection: pair orphans by content hash (one-to-one, path order)
    by_hash: dict[str, list[str]] = {}
    for p in new:
        by_hash.setdefault(R[p]["sha256"], []).append(p)
    moved_to: set[str] = set()
    for p in gone:
        cands = by_hash.get(L[p]["sha256"])
        if cands:
            q = cands.pop(0)
            moved_to.add(q)
            rows.append(Row("moved", p, new_path=q, size_left=L[p]["size"], size_right=R[q]["size"], sha_left=L[p]["sha256"], sha_right=R[q]["sha256"]))
        else:
            rows.append(Row("deleted", p, size_left=L[p]["size"], sha_left=L[p]["sha256"]))
    for p in new:
        if p not in moved_to:
            rows.append(Row("added", p, size_right=R[p]["size"], sha_right=R[p]["sha256"]))
    return rows


def write_csv(rows: list[Row], path: str) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["status", "path", "new_path", "size_left", "size_right", "sha256_left", "sha256_right"])
        for r in rows:
            w.writerow([r.status, r.path, r.new_path, r.size_left, r.size_right, r.sha_left, r.sha_right])


def summary(rows: list[Row]) -> str:
    from collections import Counter
    c = Counter(r.status for r in rows)
    order = ["same", "changed", "changed-unimportant", "moved", "deleted", "added"]
    return "  ".join(f"{k}={c.get(k, 0)}" for k in order)
