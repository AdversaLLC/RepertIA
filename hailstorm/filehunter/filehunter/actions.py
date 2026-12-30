"""Reports and duplicate-free collection. Nothing here deletes or moves originals."""
from __future__ import annotations

import csv
import json
import os
import shutil
from collections import Counter, defaultdict

from .scanner import Excluder, human, iter_files
from .signatures import CATEGORY_ORDER, TYPES, real_ext

FIELDS = ["status", "type", "label", "category", "size", "size_human", "path", "ext",
          "ext_mismatch", "integrity", "flag", "note", "sha256", "dup_group", "original"]


def _row(r):
    t = r.ftype
    return {"status": r.status, "type": r.type, "label": t.label, "category": t.category,
            "size": r.size, "size_human": human(r.size), "path": r.path, "ext": r.ext,
            "ext_mismatch": r.ext_mismatch, "integrity": r.integrity, "flag": r.flag, "note": r.note, "sha256": r.sha256 or "",
            "dup_group": r.dup_group or "", "original": r.original or ""}


def summarize(records) -> dict:
    by_type = defaultdict(lambda: {"files": 0, "bytes": 0, "unique": 0, "duplicates": 0, "dup_bytes": 0})
    for r in records:
        s = by_type[r.type]
        s["files"] += 1
        s["bytes"] += r.size
        if r.keep:
            s["unique"] += 1
        elif r.status == "duplicate":
            s["duplicates"] += 1
            s["dup_bytes"] += r.size
    return dict(by_type)


def write_report(records, outdir: str, scan_errors=()) -> dict:
    os.makedirs(outdir, exist_ok=True)
    order = {c: i for i, c in enumerate(CATEGORY_ORDER)}
    rows = [_row(r) for r in sorted(records, key=lambda r: (
        order[r.ftype.category], r.type, r.dup_group or 0, r.status != "original", r.path))]
    paths = {"csv": os.path.join(outdir, "files.csv"),
             "json": os.path.join(outdir, "files.json"),
             "summary": os.path.join(outdir, "summary.txt"),
             "duplicates": os.path.join(outdir, "duplicates.csv")}
    with open(paths["csv"], "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, FIELDS)
        w.writeheader()
        w.writerows(rows)
    with open(paths["duplicates"], "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, FIELDS)
        w.writeheader()
        w.writerows(r for r in rows if r["dup_group"] != "" or r["status"] == "hardlink")
    with open(paths["json"], "w", encoding="utf-8") as f:
        json.dump(rows, f, indent=1, ensure_ascii=False)
    with open(paths["summary"], "w", encoding="utf-8") as f:
        f.write(summary_text(records, scan_errors))
    return paths


def summary_text(records, scan_errors=()) -> str:
    s = summarize(records)
    lines = [f"{'Type':<14}{'Files':>8}{'Unique':>8}{'Dupes':>7}{'Size':>11}{'Wasted':>11}  Description",
             "-" * 90]
    for cat in CATEGORY_ORDER:
        for k, t in TYPES.items():
            if t.category == cat and k in s:
                v = s[k]
                lines.append(f"{k:<14}{v['files']:>8}{v['unique']:>8}{v['duplicates']:>7}"
                             f"{human(v['bytes']):>11}{human(v['dup_bytes']):>11}  {t.label}")
    total_dupes = sum(v["duplicates"] for v in s.values())
    wasted = sum(v["dup_bytes"] for v in s.values())
    mism = sum(1 for r in records if r.ext_mismatch)
    bad = sum(1 for r in records if r.integrity in ("truncated", "damaged", "suspect"))
    known = sum(1 for r in records if r.flag == "known")
    alert = sum(1 for r in records if r.flag == "ALERT")
    lines += ["-" * 90,
              f"{len(records):,} files, {total_dupes:,} exact duplicates using {human(wasted)}.",
              f"{mism:,} files have a name/extension that does not match their real content."]
    if bad:
        lines.append(f"{bad:,} files look truncated, damaged or never fully downloaded (see 'integrity').")
    if known or alert:
        lines.append(f"{known:,} files match the known-file list (ignored); {alert:,} match the ALERT list.")
    if scan_errors:
        lines.append(f"{len(scan_errors):,} folders/files could not be read (permissions) - "
                     "run as Administrator / with sudo to include them.")
    return "\n".join(lines) + "\n"


def _target_name(r, fix_ext: bool) -> str:
    name = os.path.basename(r.path)
    if not (fix_ext and r.ext_mismatch and r.ftype.ext):
        return name
    canonical = r.ftype.ext
    stem = name[: -len(real_ext(name))] if real_ext(name) else name
    return stem if stem.lower().endswith(canonical) else stem + canonical


def _free_name(folder: str, name: str, taken: set) -> str:
    stem, ext = (name[: -len(real_ext(name))], real_ext(name)) if real_ext(name) else (name, "")
    candidate, i = name, 2
    while os.path.exists(os.path.join(folder, candidate)) or os.path.join(folder, candidate).lower() in taken:
        candidate = f"{stem} ({i}){ext}"
        i += 1
    taken.add(os.path.join(folder, candidate).lower())
    return candidate


def collect(records, dest: str, hasher, layout="category", fix_ext=False, dry_run=False,
            verify=False, log=print) -> Counter:
    """Copy one copy of each distinct file into dest. Files already present in dest
    (same bytes, any name) are skipped, so re-running never creates duplicates."""
    dest = os.path.abspath(dest)
    stats = Counter()
    existing = defaultdict(list)
    if os.path.isdir(dest):
        for p, st in iter_files([dest], Excluder([], default_skips=False)):
            existing[st.st_size].append(p)
    dest_hashes: dict[str, str] = {}

    def dest_hash(p):
        if p not in dest_hashes:
            dest_hashes[p] = hasher.sha256(p)
        return dest_hashes[p]

    taken: set = set()
    for r in records:
        if not r.keep:
            stats["skipped_duplicate"] += 1
            continue
        if r.flag == "known":
            stats["skipped_known"] += 1
            continue
        if r.type in ("cloud", "unreadable", "empty", "zeros"):
            stats["skipped_unreadable"] += 1
            continue
        try:
            if existing.get(r.size):
                r.sha256 = r.sha256 or hasher.sha256(r.path, r.size, r.mtime_ns)
                if any(dest_hash(p) == r.sha256 for p in existing[r.size]):
                    stats["already_in_destination"] += 1
                    continue
            sub = [] if layout == "flat" else [r.ftype.category.replace(" & ", "_and_").replace(" ", "_"), r.type]
            folder = os.path.join(dest, *sub)
            name = _free_name(folder, _target_name(r, fix_ext), taken)
            target = os.path.join(folder, name)
            if dry_run:
                log(f"[dry-run] {r.path}  ->  {target}")
                stats["would_copy"] += 1
                stats["would_copy_bytes"] += r.size
                continue
            os.makedirs(folder, exist_ok=True)
            if shutil.disk_usage(folder).free < r.size + 64 * 1024 * 1024:
                log(f"NOT ENOUGH SPACE for {r.path} ({human(r.size)}) - skipped")
                stats["skipped_no_space"] += 1
                continue
            shutil.copy2(r.path, target)
            if os.path.getsize(target) != r.size:
                raise OSError("size changed while copying")
            if verify:
                src = r.sha256 or hasher.sha256(r.path, r.size, r.mtime_ns)
                if hasher.sha256(target) != src:
                    raise OSError("verification failed: copy differs from source")
            existing[r.size].append(target)
            stats["copied"] += 1
            stats["copied_bytes"] += r.size
        except OSError as e:
            log(f"ERROR {r.path}: {e}")
            stats["errors"] += 1
    return stats
