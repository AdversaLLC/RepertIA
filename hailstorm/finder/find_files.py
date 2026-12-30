#!/usr/bin/env python3
"""
find_files.py - pick a kind of file from a menu, find every one of them under
a drive/folder, and save renamed COPIES to a place you choose (zip or folder).

    1  md        Markdown            .md
    2  docs      Text + MS Office    .txt .doc .docx .xls .xlsx .ppt .pptx ...
    3  web       Web + pictures      .json .html .htm .jpeg .jpg .png
    4  archives  Archives + images   .zip .tar.gz .tgz .tar .7z .rar .img .iso

THE SOURCE IS ONLY EVER READ: nothing on it is deleted, moved, renamed or
written. Only the copies get new names.

Every copy sits at the TOP LEVEL of the output - no folders inside.
How copies are named (the manifest always records the original full path):
  * the file keeps its own name:                    notes.md
  * if that name is already taken, its folder is
    put in front:                                   projectA__notes.md
  * if it is still taken, a number is added:        projectA__notes_2.md
  * a .zip / .tar / .tar.gz / .tgz is opened just far enough to list what is
    inside (nothing is extracted). The first .py file listed is put in front:
        backup.zip containing scanner.py  ->  scanner__backup.zip

Run it and answer the questions:
    cd ~/Desktop
    sudo python3 ~/Downloads/find_files.py

Or say everything up front:
    sudo python3 find_files.py /media/disk/home/user --set md
    sudo python3 find_files.py SRC --set docs,web --dest /some/dir --mode copy

Besides the copies the output holds manifest.csv (new name -> original path,
size, date, SHA-256; INCOMPLETE in the SHA-256 column if the source failed
part-way) and, if anything was skipped or unreadable, problems.txt.

Needs find_py.py (the latest one) in the same folder. Python files themselves
are still handled by find_py.py, which also decompiles them.
"""
import argparse
import csv
import io
import os
import sys
import tarfile
import time
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    import find_py
    find_py.scan_files, find_py.choose_name              # must be the new one
except (ImportError, AttributeError):
    sys.exit("find_files.py needs the latest find_py.py in the same folder.")

# key -> (menu title, extensions)
SETS = {
    "md": ("Markdown", (".md",)),
    "docs": ("Text + Microsoft Office",
             (".txt", ".rtf", ".doc", ".docx", ".docm", ".dot", ".dotx",
              ".xls", ".xlsx", ".xlsm", ".xlsb", ".xlt", ".xltx",
              ".ppt", ".pptx", ".pptm", ".pps", ".ppsx",
              ".msg", ".pst", ".one", ".pub", ".vsd", ".vsdx", ".mdb", ".accdb")),
    "web": ("Web + pictures", (".json", ".html", ".htm", ".jpeg", ".jpg", ".png")),
    "archives": ("Archives + disk images",
                 (".zip", ".tar.gz", ".tgz", ".tar", ".7z", ".rar", ".img", ".iso")),
}
PEEKABLE = (".zip", ".tar.gz", ".tgz", ".tar")
PEEK_MEMBER_LIMIT = 5000       # "quick look": stop after this many entries
PEEK_SECONDS = 5
PEEK_BYTES = 32 * 1024 * 1024  # ...or after reading this much of a tar


# ---------------------------------------------------------------- naming

class CappedReader:
    """Read-only view of a file that refuses to read past `limit` bytes, so a
    quick look at a tar can never turn into reading a multi-GB archive."""

    def __init__(self, fh, limit):
        self.fh, self.left = fh, limit

    def read(self, size=-1):
        if self.left <= 0:
            raise EOFError("quick-look limit reached")
        data = self.fh.read(self.left if size is None or size < 0
                            else min(size, self.left))
        self.left -= len(data)
        return data


def first_py_inside(path):
    """Name (without .py) of the first .py file listed in a zip/tar archive,
    or "". Lists names only: nothing is extracted, nothing is written."""
    low = path.lower()
    try:
        with find_py.open_readonly(path) as fh:
            if low.endswith(".zip"):
                names = zipfile.ZipFile(fh).namelist()[:PEEK_MEMBER_LIMIT]
            else:
                names, deadline = [], time.monotonic() + PEEK_SECONDS
                capped = CappedReader(fh, PEEK_BYTES)
                with tarfile.open(fileobj=capped, mode="r|*") as tar:
                    for member in tar:
                        names.append(member.name)
                        if (member.name.lower().endswith(".py")
                                or len(names) >= PEEK_MEMBER_LIMIT
                                or time.monotonic() > deadline):
                            break
    except (OSError, EOFError, ValueError, RuntimeError,
            zipfile.BadZipFile, tarfile.TarError):
        return ""                    # damaged, encrypted or not really an archive
    for name in names:
        if name.lower().endswith(".py"):
            return find_py.sanitize(os.path.basename(name.replace("\\", "/"))[:-3])
    return ""


# ------------------------------------------------------------------ core

def parse_sets(text):
    """'md, web' -> ['md', 'web'];  'all' -> every set. ValueError if unknown."""
    keys = [k for k in text.lower().replace(" ", "").split(",") if k]
    if keys == ["all"]:
        return list(SETS)
    unknown = [k for k in keys if k not in SETS]
    if unknown or not keys:
        raise ValueError(f"unknown set {', '.join(unknown) or '(none)'}; "
                         f"choose from {', '.join(SETS)}, all")
    return list(dict.fromkeys(keys))


def scan(sources, dest, set_keys, problems, show=False):
    """Find the files first, without copying: {set key: [(path, size), ...]}"""
    every_ext = tuple(ext for key in set_keys for ext in SETS[key][1])
    items = find_py.scan_files(sources, dest, every_ext, problems, show)  # one walk
    return {key: [item for item in items if item[0].lower().endswith(SETS[key][1])]
            for key in set_keys}


def collect(sources, dest, set_keys, mode="zip", quiet=False, found=None,
            problems=None):
    """Copy every file of the chosen sets from `sources` into `dest`, renamed.
    Returns a dict of counts and paths. Raises OSError if the output cannot be
    written, including when the save location is too small."""
    if mode not in ("copy", "zip"):
        raise ValueError("mode must be 'copy' or 'zip'")
    unknown = [k for k in set_keys if k not in SETS]
    if unknown or not set_keys:
        raise ValueError(f"unknown set {unknown}; choose from {', '.join(SETS)}")
    sources = [os.path.abspath(os.path.expanduser(s)) for s in sources]
    dest = os.path.abspath(os.path.expanduser(dest))
    for s in sources:
        if not os.path.exists(s):
            raise FileNotFoundError(f"search location does not exist: {s}")
        if find_py.is_inside(dest, s) and find_py.mount_info(s)[1] == "ro":
            raise OSError(f"save location {dest} is on the read-only source")
    if os.path.isfile(dest):
        raise NotADirectoryError(f"save location is a file, not a folder: {dest}")
    os.makedirs(dest, exist_ok=True)

    problems = [] if problems is None else problems   # may hold scan problems
    if found is None:
        found = scan(sources, dest, set_keys, problems, show=not quiet)
    total_files = sum(len(items) for items in found.values())
    total_bytes = sum(size for items in found.values() for _, size in items)
    find_py.check_room(dest, total_bytes)
    progress = find_py.Progress("Copying", total_bytes, megabytes=True,
                                show=not quiet)

    base = find_py.new_output_base(dest, "_".join(set_keys))
    output = base + ".zip" if mode == "zip" else base
    sink = find_py.Sink(output, mode)
    result = {"output": output, "problems": problems, "saved": 0, "bytes": 0,
              "renamed_from_py": 0, "per_set": {}}
    first_with_hash = {}
    used = {"manifest.csv", "problems.txt"}     # one flat namespace for all sets
    manifest = io.StringIO()
    rows = csv.writer(manifest)
    rows.writerow(["original_path", "saved_as", "set", "size_bytes", "modified",
                   "sha256", "named_after_py", "same_content_as"])
    try:
        for key in set_keys:
            exts = SETS[key][1]
            for path, _ in found[key]:
                py_name = (first_py_inside(path)
                           if path.lower().endswith(PEEKABLE) else "")
                arc = find_py.choose_name(path, exts, used, py_name)
                try:
                    size, mtime, sha = find_py.copy_one(path, arc, sink, None,
                                                        progress.step)
                except find_py.SourceUnreadable as err:
                    problems.append((path, f"could not read: {err}"))
                    if isinstance(err, find_py.SourceCutShort):
                        rows.writerow([path, arc, key, "", "", "INCOMPLETE",
                                       py_name, ""])
                    continue
                rows.writerow([path, arc, key, size,
                               time.strftime("%Y-%m-%d %H:%M:%S",
                                             time.localtime(mtime)),
                               sha, py_name, first_with_hash.get(sha, "")])
                first_with_hash.setdefault(sha, arc)
                result["saved"] += 1
                result["bytes"] += size
                result["renamed_from_py"] += bool(py_name)
                result["per_set"][key] = result["per_set"].get(key, 0) + 1
                progress.note = f"{result['saved']}/{total_files} files"
        progress.close()
        if problems:
            sink.add_bytes("problems.txt", "".join(
                f"{path}\t{why}\n" for path, why in problems).encode("utf-8"))
        sink.add_bytes("manifest.csv", manifest.getvalue().encode("utf-8"))
    finally:
        sink.close()
    find_py.hand_back_to_sudo_user(output)
    return result


# ----------------------------------------------------------- interaction

def pick_sets():
    keys = list(SETS)
    print("What should I look for?")
    for i, key in enumerate(keys, 1):
        title, exts = SETS[key]
        shown = " ".join(exts[:8]) + (" ..." if len(exts) > 8 else "")
        print(f"  {i}. {title:<26} {shown}")
    print("  Pick one or several, e.g.  1   or   2,3   or   all")
    while True:
        answer = find_py.ask("Your choice").lower().replace(" ", "")
        if answer == "all":
            return keys
        picked = []
        for part in answer.split(","):
            if part.isdigit() and 1 <= int(part) <= len(keys):
                picked.append(keys[int(part) - 1])
            elif part in SETS:
                picked.append(part)
            else:
                picked = []
                break
        if picked:
            return list(dict.fromkeys(picked))
        print("  Type the number(s) from the list.")


def pick_folder(question, default=None, must_exist=False):
    while True:
        answer = find_py.ask(question, default)
        path = os.path.abspath(os.path.expanduser(answer)) if answer else ""
        if path and not os.path.isfile(path) and (os.path.exists(path)
                                                  or not must_exist):
            return path
        print("  That is not a usable folder - try again.")


def main():
    ap = argparse.ArgumentParser(
        description="Find files of a chosen kind and save renamed copies. "
                    "The source is never changed.")
    ap.add_argument("source", nargs="*", help="drive or folder to search")
    ap.add_argument("--set", dest="sets", default="",
                    help="what to find: " + ", ".join(SETS)
                         + ", all (commas for several)")
    ap.add_argument("--dest", help="folder to save into (default: where you are)")
    ap.add_argument("--mode", choices=["copy", "zip"])
    args = ap.parse_args()
    asking = not (args.source and args.sets)

    print("=== Find files (the source is only read, never changed) ===\n")
    try:
        set_keys = parse_sets(args.sets) if args.sets else pick_sets()
    except ValueError as err:
        print(f"Error: {err}")
        return 1
    sources = args.source or [pick_folder("\nWhich drive or folder should I search",
                                          must_exist=True)]
    dest = args.dest or (pick_folder("Where should the copies end up", os.getcwd())
                         if asking else os.getcwd())
    mode = args.mode
    while mode is None:
        if not asking:
            mode = "zip"
            break
        m = find_py.ask("Save as (1) a folder of copies or (2) one .zip", "2")
        mode = {"1": "copy", "2": "zip"}.get(m)

    try:
        for s in sources:
            mp, state = find_py.mount_info(s)
            if state == "ro":
                print(f"Source {s}: mounted read-only at {mp}. Good.")
            elif state == "rw":
                print(f"NOTE: {s} is on {mp}, mounted READ-WRITE. This script only "
                      f"reads it; for evidence use a read-only mount.")
        problems = []
        found = scan([os.path.abspath(os.path.expanduser(s)) for s in sources],
                     os.path.abspath(os.path.expanduser(dest)), set_keys, problems,
                     show=True)
        total = sum(size for items in found.values() for _, size in items)
        for key in set_keys:
            print(f"  {SETS[key][0]}: {len(found[key])} files")
        print(f"  Total {total / 1_048_576:.1f} MB -> {dest}")
        if asking and find_py.ask("Copy them? (y/n)", "y").lower() not in ("y", "yes"):
            print("Cancelled. Nothing was written.")
            return 0
        r = collect(sources, dest, set_keys, mode, found=found, problems=problems)
    except (OSError, ValueError) as err:
        print(f"Error: {err}\nStopped. The source is untouched.")
        return 1
    print(f"\nDone. Copied {r['saved']} files ({r['bytes'] / 1_048_576:.1f} MB).")
    if r["renamed_from_py"]:
        print(f"{r['renamed_from_py']} archives were named after the first .py "
              f"file inside them.")
    print(f"Saved to: {r['output']}\nmanifest.csv inside it maps every new name "
          f"back to the original path.")
    if r["problems"]:
        print(f"{len(r['problems'])} files/folders were skipped or could not be read "
              f"(try sudo) - see problems.txt in the output.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nStopped by you. The source is untouched.")
        sys.exit(130)
