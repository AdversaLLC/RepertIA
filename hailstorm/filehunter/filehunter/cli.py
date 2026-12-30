"""filehunter: find files of any type by their content, de-duplicated.

    python hunt.py                         # interactive menu
    python hunt.py D:\\ E:\\ --types ai     # every AI model on two drives
    python hunt.py ~ --types gguf,safetensors --collect ~/Models --fix-extensions
    python hunt.py ~ --types all --reference ~/Models --quarantine ~/dupes   # tidy up, reversibly
    python hunt.py --partitions disk.img                 # what is on this image/device?
    python hunt.py --carve disk.img --out recovered      # recover files with no file system
"""
from __future__ import annotations

import argparse
import os
import sys
import time
from collections import Counter

from . import __version__, menu
from . import extras
from .carve import CARVE_KEYS
from .actions import collect, summary_text, write_report
from .dedupe import Hasher, HashCache, default_cache_path, find_duplicates
from .scanner import Excluder, Progress, default_roots, human, scan
from .signatures import CATEGORY_ORDER, TYPES

ALIASES = {"ai": "AI models", "models": "AI models", "code": "Code & text", "text": "Code & text",
           "docs": "Documents", "documents": "Documents", "images": "Images", "img": "Images",
           "archives": "Archives", "media": "Audio & video", "other": "Other"}


def parse_size(s: str) -> int:
    s = s.strip().upper().rstrip("B")
    mult = {"K": 1 << 10, "M": 1 << 20, "G": 1 << 30, "T": 1 << 40}.get(s[-1:], 1)
    return int(float(s[:-1] if s[-1:] in "KMGT" else s) * mult)


def resolve_types(spec: str) -> list[str]:
    out = []
    for tok in (t.strip().lower().lstrip(".") for t in spec.split(",") if t.strip()):
        if tok == "all":
            out += list(TYPES)
        elif tok in ALIASES:
            out += [k for k, t in TYPES.items() if t.category == ALIASES[tok]]
        elif tok in TYPES:
            out.append(tok)
        else:   # allow extensions like "jpg", "7zip", "pt"
            hits = [k for k, t in TYPES.items() if "." + tok in t.exts] or (["7z"] if tok == "7zip" else [])
            if not hits:
                raise SystemExit(f"Unknown type '{tok}'. Use --list-types to see them.")
            out += hits[:1]
    return list(dict.fromkeys(out))


def build_parser():
    p = argparse.ArgumentParser(prog="hunt", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("roots", nargs="*", help="folders or drives to search (default: ask, or your home folder)")
    p.add_argument("--all-drives", action="store_true", help="search every drive (Windows) or / (Linux/macOS)")
    p.add_argument("-t", "--types", help="comma list: ai, code, docs, images, archives, media, all, "
                                         "or type keys/extensions (gguf,safetensors,pdf,jpg,7z,ots ...)")
    p.add_argument("--list-types", action="store_true", help="show every detectable type and exit")
    p.add_argument("--collect", metavar="DEST", help="copy ONE copy of each distinct file into DEST "
                                                     "(sorted into category/type folders); originals untouched")
    p.add_argument("--flat", action="store_true", help="with --collect: no sub-folders")
    p.add_argument("--fix-extensions", action="store_true", help="with --collect: give copies the correct extension")
    p.add_argument("--verify", action="store_true", help="with --collect: SHA-256 check every copy")
    p.add_argument("--dry-run", action="store_true", help="with --collect: show what would be copied")
    p.add_argument("--report-dir", help="where to write files.csv / duplicates.csv / summary.txt")
    p.add_argument("--min-size", default="1", help="skip files smaller than this (e.g. 100M for models)")
    p.add_argument("--max-size", help="skip files larger than this")
    p.add_argument("--exclude", action="append", default=[], help="folder or glob to skip (repeatable)")
    p.add_argument("--follow-symlinks", action="store_true")
    p.add_argument("--one-filesystem", action="store_true", help="don't cross into other mounts (Linux/macOS)")
    p.add_argument("--include-cloud-placeholders", action="store_true",
                   help="also open OneDrive/Dropbox online-only files (this DOWNLOADS them)")
    p.add_argument("--hash-all", action="store_true", help="SHA-256 every selected file, not just suspected duplicates")
    p.add_argument("--no-cache", action="store_true", help="don't remember hashes between runs")
    p.add_argument("--workers", type=int, default=min(16, (os.cpu_count() or 4) * 2))
    g = p.add_argument_group("checks and hash sets")
    g.add_argument("--check", choices=["none", "models", "all"], default="models",
                   help="integrity check: models = model/archive headers (default, cheap); all = every checkable file")
    g.add_argument("--known", action="append", default=[], metavar="FILE",
                   help="hash list of known files to ignore (sha256sum/md5sum output, NSRL-style CSV ...)")
    g.add_argument("--alert", action="append", default=[], metavar="FILE", help="hash list to flag as ALERT")
    g = p.add_argument_group("tidying (reversible)")
    g.add_argument("--reference", action="append", default=[], metavar="DIR",
                   help="folder whose copies are always the ones kept")
    g.add_argument("--quarantine", metavar="DIR",
                   help="MOVE exact duplicates (never the kept copy) into DIR, with a manifest for undo")
    g.add_argument("--undo-quarantine", metavar="DIR", help="put quarantined files back where they were")
    g.add_argument("--empty-folders", action="store_true", help="also list folders that contain no files")
    g.add_argument("--similar-images", nargs="?", type=int, const=6, metavar="DIST",
                   help="also group visually similar images (needs Pillow; DIST 0-10, default 6)")
    g = p.add_argument_group("review recovered files (after recoverx / any recovery tool)")
    g.add_argument("--review", nargs="+", metavar="DIR",
                   help="folder(s) of recovered files: compare with the drive, classify, trace projects, offer repair")
    g.add_argument("--against", nargs="+", metavar="ROOT", help="with --review: the live folders/drives to compare with "
                                                                  "(default: the roots given, else your home folder)")
    g.add_argument("--repos", nargs="+", metavar="ROOT", help="with --review: where your code projects live (default: --against)")
    g.add_argument("--session", metavar="DIR", help="with --review: where the review, backups and repaired copies go")
    g.add_argument("--ui", action="store_true", help="open the interactive review page (with --review, or --session to reopen)")
    g.add_argument("--port", type=int, default=0, help="with --ui: port (default: any free port)")
    g.add_argument("--no-browser", action="store_true", help="with --ui: don't open a browser")
    g = p.add_argument_group("snapshots (record a folder now, compare later)")
    g.add_argument("--snapshot", metavar="FILE", help="record ROOTS (size, mtime, SHA-256, normalised-text hash) into FILE and exit")
    g.add_argument("--compare-snapshot", nargs="+", metavar="SNAP",
                   help="SNAP [SNAP2]: compare a snapshot with ROOTS now (or with SNAP2); writes snapshot_diff.csv")
    g.add_argument("--ignore", default="", help="with --compare-snapshot: unimportant differences, comma list of ws,case,eol,blank")
    g = p.add_argument_group("disk images and devices")
    g.add_argument("--partitions", metavar="IMAGE", help="list partitions and file systems, then exit")
    g.add_argument("--carve", metavar="IMAGE", help="recover files from a raw image/device/blob by signature")
    g.add_argument("--out", metavar="DIR", help="with --carve: write recovered files here (omit = list only)")
    g.add_argument("--align", type=int, default=512, help="with --carve: header alignment in bytes "
                                                          "(512 = sector, default; 1 = anywhere, slower)")
    g.add_argument("--carve-types", help="with --carve: comma list of " + ",".join(CARVE_KEYS))
    g.add_argument("--nested", action="store_true", help="with --carve: also carve files inside carved files")
    p.add_argument("-y", "--yes", action="store_true", help="never prompt (for scripts / scheduled runs)")
    p.add_argument("--version", action="version", version=f"filehunter {__version__}")
    return p


def list_types():
    for cat in CATEGORY_ORDER:
        print(f"\n{cat}")
        for k, t in TYPES.items():
            if t.category == cat:
                print(f"  {k:<12} {t.label:<46} {' '.join(t.exts)}")


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.list_types:
        list_types()
        return 0
    interactive = sys.stdin.isatty() and not args.yes
    progress = Progress()
    if args.undo_quarantine:
        n = extras.undo_quarantine(args.undo_quarantine)
        print(f"Restored {n:,} files.")
        return 0
    if args.snapshot or args.compare_snapshot:
        return _snapshot_mode(args)
    if args.partitions:
        return show_partitions(args.partitions)
    if args.review or (args.ui and args.session):
        return run_review(args)
    if args.carve:
        return run_carve(args, progress)

    roots = args.roots or (default_roots(True) if args.all_drives else None)
    if not roots:
        if interactive:
            print("Where should I search? Separate several with ';'.  ('all' = every drive)")
            ans = menu.ask("Folders", os.path.expanduser("~"))
            roots = default_roots(True) if ans.lower() == "all" else [r.strip().strip('"') for r in ans.split(";") if r.strip()]
        else:
            roots = default_roots(False)
    missing = [r for r in roots if not os.path.exists(r)]
    if missing:
        print(f"Not found: {', '.join(missing)}", file=sys.stderr)
        roots = [r for r in roots if os.path.exists(r)]
        if not roots:
            return 2

    stamp = time.strftime("%Y%m%d-%H%M%S")
    report_dir = os.path.abspath(args.report_dir or f"filehunter-report-{stamp}")
    excluded = Excluder([report_dir] + ([args.collect] if args.collect else []) + args.exclude)

    print(f"Searching {', '.join(roots)} ...")
    t0 = time.time()
    records, stats = scan(roots, excluded, parse_size(args.min_size),
                          parse_size(args.max_size) if args.max_size else None,
                          args.follow_symlinks, args.one_filesystem, args.include_cloud_placeholders,
                          args.workers, progress, args.check)
    print(f"Identified {stats.files:,} files ({human(stats.bytes)}) in {time.time() - t0:.1f}s"
          + (f"; {len(stats.errors):,} places could not be read" if stats.errors else ""))

    counts: dict = {}
    for r in records:
        n, b = counts.get(r.type, (0, 0))
        counts[r.type] = (n + 1, b + r.size)

    if args.types:
        selected = resolve_types(args.types)
    elif interactive:
        selected = menu.pick_types(counts)
    else:
        selected = resolve_types("ai")
    chosen = [r for r in records if r.type in set(selected)]
    if not chosen:
        print("No files of the selected types were found.")
        return 1

    dest = args.collect
    if interactive and not dest and menu.yes("\nCopy one copy of each distinct file into a folder?"):
        dest = menu.ask("Destination folder", os.path.join(os.path.expanduser("~"), "filehunter-collected"))
        args.fix_extensions = args.fix_extensions or menu.yes("Fix wrong/missing extensions on the copies?", True)

    cache = HashCache(None if args.no_cache else default_cache_path())
    hasher = Hasher(cache, progress)
    hash_errors: list = []
    try:
        groups = find_duplicates(chosen, hasher, max(2, args.workers // 2), args.hash_all, hash_errors,
                                 args.reference)
        known, alert = extras.load_hash_sets(args.known), extras.load_hash_sets(args.alert)
        if known or alert:
            print("Matching against hash lists ...")
            extras.apply_hash_sets(chosen, known, alert, hasher, args.workers, hash_errors)
        progress.done()
        paths = write_report(chosen, report_dir, stats.errors + hash_errors)
        n_hashes = extras.write_hash_list(chosen, os.path.join(report_dir, "hashes.sha256"))
        if args.empty_folders:
            empties = extras.empty_folders(roots, excluded)
            with open(os.path.join(report_dir, "empty_folders.txt"), "w", encoding="utf-8") as fh:
                fh.write("\n".join(empties) + ("\n" if empties else ""))
            print(f"{len(empties):,} empty folders -> {os.path.join(report_dir, 'empty_folders.txt')}")
        if args.similar_images is not None:
            groups_sim = extras.similar_images(chosen, args.similar_images, args.workers)
            if groups_sim is None:
                print("Similar images needs Pillow:  pip install pillow")
            else:
                spath = os.path.join(report_dir, "similar_images.csv")
                with open(spath, "w", encoding="utf-8") as fh:
                    fh.write("group,size,path\n")
                    for gi, g in enumerate(groups_sim, 1):
                        for r in g:
                            fh.write(f'{gi},{r.size},"{r.path}"\n')
                print(f"{len(groups_sim):,} groups of similar images -> {spath}")
        print("\n" + summary_text(chosen, stats.errors + hash_errors))
        shown = [r for r in chosen if r.keep and r.ftype.category == "AI models"][:60]
        if shown:
            print("AI model files (one line per distinct file):")
            for r in sorted(shown, key=lambda r: -r.size):
                flag = ("  [misnamed]" if r.ext_mismatch else "") + \
                       (f"  [{r.integrity.upper()}]" if r.integrity not in ("", "ok") else "") + \
                       (f"  [{r.flag}]" if r.flag else "")
                print(f"  {human(r.size):>10}  {r.type:<11} {r.path}{flag}\n{'':>25}{r.note}" if r.note
                      else f"  {human(r.size):>10}  {r.type:<11} {r.path}{flag}")
        print(f"\n{groups} duplicate groups. Report: {paths['csv']}\n"
              f"Duplicates list: {paths['duplicates']}\n"
              f"SHA-256 list ({n_hashes:,} files, check later with sha256sum -c): "
              f"{os.path.join(report_dir, 'hashes.sha256')}")

        if dest:
            if os.path.abspath(dest) in [os.path.abspath(r) for r in roots]:
                print("Destination must not be one of the searched folders.", file=sys.stderr)
                return 2
            print(f"\n{'Planning' if args.dry_run else 'Copying'} distinct files into {os.path.abspath(dest)} ...")
            res: Counter = collect(chosen, dest, hasher, "flat" if args.flat else "category",
                                   args.fix_extensions, args.dry_run, args.verify)
            progress.done()
            if args.dry_run:
                print(f"Would copy {res['would_copy']:,} files ({human(res['would_copy_bytes'])}).")
            else:
                print(f"Copied {res['copied']:,} files ({human(res['copied_bytes'])}).")
            print(f"Skipped {res['skipped_duplicate']:,} duplicates, "
                  f"{res['already_in_destination']:,} already in destination"
                  + (f", {res['errors']:,} errors" if res['errors'] else "") + ".")
        if args.quarantine:
            dups = [r for r in chosen if r.status == "duplicate"]
            if dups and (args.yes or (interactive and menu.yes(
                    f"\nMove {len(dups):,} duplicates ({human(sum(r.size for r in dups))}) into "
                    f"{os.path.abspath(args.quarantine)}? (undo with --undo-quarantine)"))):
                n = extras.quarantine(chosen, args.quarantine)
                print(f"Moved {n:,} duplicates. Undo: python hunt.py --undo-quarantine \"{args.quarantine}\"")
            elif dups:
                print("Quarantine skipped (add -y to confirm when not running interactively).")
    finally:
        cache.close()
    return 0


def show_partitions(path: str) -> int:
    from .partitions import list_partitions
    parts = list_partitions(path)
    if not parts:
        print("No partition table or known file system found (it may be encrypted, wiped, or "
              "a format not listed). --carve still works on it.")
        return 1
    print(f"{'#':>2} {'Scheme':<6} {'Start':>14} {'Size':>10}  {'File system':<22} Type / name")
    for p in parts:
        print(f"{p['index']:>2} {p['scheme']:<6} {p['start']:>14,} {human(p['size']):>10}  "
              f"{p['fs'] or '?':<22} {p['type']} {p['name']}")
    return 0


def run_carve(args, progress) -> int:
    from .carve import CARVE_KEYS, carve, write_carve_report
    keys = None
    if args.carve_types:
        keys = [k.strip().lower() for k in args.carve_types.split(",")]
        bad = [k for k in keys if k not in CARVE_KEYS]
        if bad:
            raise SystemExit(f"Can't carve {bad}; choose from {', '.join(CARVE_KEYS)}")
    show_partitions(args.carve)
    print(f"\nCarving {args.carve} (headers every {args.align} bytes) "
          + (f"into {args.out}" if args.out else "- listing only, nothing written") + " ...")
    t0 = time.time()
    res = carve(args.carve, args.out, args.align, keys, args.nested, progress)
    report = os.path.join(os.path.abspath(args.report_dir or args.out or "."),
                          f"carved-{time.strftime('%Y%m%d-%H%M%S')}.csv")
    write_carve_report(res, report)
    uniq = [c for c in res if c.status == "unique"]
    counts = Counter(c.type for c in uniq)
    print(f"Found {len(res):,} files ({len(uniq):,} distinct, {len(res) - len(uniq):,} duplicates "
          f"not written twice) in {time.time() - t0:.1f}s:")
    for k, n in counts.most_common():
        print(f"  {k:<12} {n:>6}  {TYPES[k].label}")
    print(f"Report (carvpath = offset+size in the source): {report}")
    return 0


def run_review(args) -> int:
    from .review import Session
    if args.review:
        live = args.against or args.roots or default_roots(False)
        sdir = args.session or os.path.abspath(f"filehunter-review-{time.strftime('%Y%m%d-%H%M%S')}")
        sess = Session(args.review, live, sdir, args.repos, args.workers).analyze()
    else:
        sess = Session.load(args.session)
    print("\n" + sess.summary())
    print(f"\nReview saved: {os.path.join(sess.dir, 'review.csv')}")
    if args.ui:
        from .webui import serve
        serve(sess, args.port, not args.no_browser)
    return 0


def _snapshot_mode(args) -> int:
    from . import snapshot as snap
    rules = {r.strip() for r in args.ignore.split(",") if r.strip()}
    bad = rules - set(snap.RULES)
    if bad:
        raise SystemExit(f"--ignore: unknown rule(s) {sorted(bad)}; use {','.join(snap.RULES)}")
    if args.snapshot:
        if not args.roots:
            raise SystemExit("--snapshot needs one or more folders")
        if os.path.exists(args.snapshot):
            raise SystemExit(f"{args.snapshot} exists; refusing to overwrite it")
        s = snap.take(args.roots, args.follow_symlinks)
        snap.save(s, args.snapshot)
        print(f"snapshot: {len(s['files'])} files, {len(s['errors'])} unreadable -> {args.snapshot}")
        return 0
    left = snap.load(args.compare_snapshot[0])
    if len(args.compare_snapshot) > 1:
        right = snap.load(args.compare_snapshot[1])
    else:
        right = snap.take(args.roots or left["roots"], args.follow_symlinks)
    rows = snap.compare(left, right, rules)
    out = os.path.join(args.report_dir or ".", "snapshot_diff.csv")
    snap.write_csv(rows, out)
    print(snap.summary(rows))
    for r in rows:
        if r.status != "same":
            print(f"  {r.status:<20} {r.path}" + (f"  ->  {r.new_path}" if r.new_path else ""))
    print(f"diff: {out}")
    return 0
