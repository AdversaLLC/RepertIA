#!/usr/bin/env python3
"""
find_py.py - collect every Python file under a drive/folder, decompile the
compiled ones (.pyc/.pyo) back into code, and put everything in one zip.

Everything sits at the TOP LEVEL of the zip - no folders inside:

    scanner.py                      exact copy of an original
    utils.cpython-311.pyc           exact copy of a compiled original
    utils.cpython-311.decompiled-pycdc.py   code recovered from it, per tool
    manifest.csv                    new name -> original full path, size,
                                    modified date, SHA-256. A copy whose source
                                    failed part-way is marked INCOMPLETE.
    decompile_log.csv               which tool worked / failed on which file
    tool_versions.txt               which decompilers (and versions) were used
    problems.txt                    anything skipped (symbolic links) or
                                    unreadable; only there if there were any

Two files with the same name: the second gets its folder name in front
(projectA__scanner.py), then a number (projectA__scanner_2.py).

It checks there is enough room before it starts and stops if there is not.

THE SOURCE IS ONLY EVER READ. Nothing on it is deleted, moved, renamed or
written. Decompilers never run against the source: each compiled file is
first copied into a scratch folder beside the output, and the tools work on
that copy. The scratch folder is removed at the end.

Typical use (zip lands in the folder you are standing in):
    cd ~/Desktop
    sudo python3 find_py.py /media/disk/home/user

Other forms:
    python3 find_py.py                      # asks the questions
    python3 find_py.py SRC --dest /some/dir # save somewhere else
    python3 find_py.py SRC --mode copy      # folder tree instead of a zip
    python3 find_py.py SRC --no-decompile   # just collect
    python3 find_py.py SRC --ext md         # collect .md files instead
    python3 find_py.py SRC --ext md,txt     # several types at once
    python3 find_py.py SRC --tool "mytool {pyc}"   # add your own decompiler

Decompilers: add --install-tools and the script downloads them itself (needs
internet) into a find_py_tools folder next to this script - nothing is
installed system-wide:
    sudo python3 find_py.py --install-tools /media/disk/home/user
From PyPI: byteripper, pyc-revive, uncompyle6, decompyle3, depyo.
Built from source: pycdc (needs git, cmake, make, g++).
Decompilers already on your PATH are used too. Every one that is present is
run, so you can compare results. Under sudo they run as you, not as root.
Use --first-only to stop at the first tool whose output parses as Python.

Standard library only. Python 3.8+.
"""
import argparse
import ast
import csv
import hashlib
import os
import shlex
import shutil
import string
import subprocess
import sys
import tempfile
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor

CHUNK = 1024 * 1024
MAX_NAME_BYTES = 200        # leaves room for "_2" and still fits a 255-byte limit
SOURCE_EXT = (".py", ".pyw")
COMPILED_EXT = (".pyc", ".pyo")
LINK_SKIPPED = "skipped: symbolic link, not followed"
PSEUDO_DIRS = {"/proc", "/sys", "/dev", "/run", "/snap", "/var/run"}

# Where --install-tools puts the decompilers: a folder next to this script.
TOOLS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "find_py_tools")
# Pinned where the version was checked on PyPI (2026-12-14); the rest get the
# newest. What was actually used is written to tool_versions.txt in the output.
PIP_PACKAGES = ["byteripper==1.0.0", "pyc-revive==1.0.3",
                "uncompyle6", "decompyle3", "depyo"]
PYCDC_REPO = "https://github.com/zrax/pycdc"
PYCDC_COMMIT = "b4289760970dbc399684f1e155ec6d1ea1cc787e"   # built and run OK

# name -> command. {pyc} is replaced by the scratch copy of the compiled file,
# {out} by a .py path in the scratch folder for tools that want one.
# Output is taken from a .py file the tool writes, or else from what it prints.
DEFAULT_TOOLS = [
    ("byteripper", "byteripper {pyc} -o {out}"),
    # --no-bootstrap: stop pyc-revive downloading things by itself mid-run
    ("pyc-revive", "pyc-revive {pyc} --out {out} --no-bootstrap"),
    ("pycdc", "pycdc {pyc}"),
    ("decompyle3", "decompyle3 {pyc}"),
    ("uncompyle6", "uncompyle6 {pyc}"),
    ("depyo", "depyo {pyc}"),
]


# ---------------------------------------------------------------- helpers

class Progress:
    """A one-line progress display.  Copying [#####     ] 52% 310/596 MB
    In a terminal it redraws in place; when output goes to a file it prints
    a fresh line every few seconds instead. show=False makes it silent.
    Progress.listener, if set, is called with the bar on every step: the
    window in find_docs.py uses it to show the same progress (and to stop)."""

    listener = None

    def __init__(self, label, total=0, megabytes=False, show=True):
        self.label, self.total, self.megabytes, self.show = label, total, megabytes, show
        self.done, self.note = 0, ""
        self.live = sys.stdout.isatty()
        self.last_draw = 0.0

    def step(self, amount=1):
        self.done += amount
        if Progress.listener:
            Progress.listener(self)
        wait = 0.1 if self.live else 10
        if self.show and time.monotonic() - self.last_draw >= wait:
            self.draw()

    def line(self):
        if not self.total:
            text = f"{self.label}: {self.done} folders looked at"
        else:
            part = min(1.0, self.done / self.total)
            amount = (f"{self.done / 1_048_576:.0f}/{self.total / 1_048_576:.0f} MB"
                      if self.megabytes else f"{self.done}/{self.total}")
            text = f"{self.label} [{'#' * int(30 * part):<30}] {part:4.0%} {amount}"
        return f"{text}  {self.note}" if self.note else text

    def draw(self):
        self.last_draw = time.monotonic()
        if self.live:
            sys.stdout.write("\r" + self.line().ljust(78))
            sys.stdout.flush()
        else:
            print(self.line(), flush=True)

    def close(self):
        """Show the final state and move to a new line."""
        if Progress.listener:
            Progress.listener(self)
        if self.show:
            self.draw()
            if self.live:
                print(flush=True)


def list_drives():
    if os.name == "nt":
        return [f"{d}:\\" for d in string.ascii_uppercase if os.path.exists(f"{d}:\\")]
    return ["/"]


def open_readonly(path):
    """Open for reading only; on Linux also try not to touch the access time."""
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    noatime = getattr(os, "O_NOATIME", 0)
    if noatime:
        try:
            return os.fdopen(os.open(path, flags | noatime), "rb")
        except OSError:
            pass
    return os.fdopen(os.open(path, flags), "rb")


def sanitize(name):
    """Keep letters, digits, space, dot, dash, underscore; the rest become _."""
    cleaned = "".join(c if (c.isalnum() or c in " ._-") else "_" for c in name)
    cleaned = cleaned.strip(" .") or "unnamed"
    # a name starting with "-" is read as an option by shell commands
    return "_" + cleaned[1:] if cleaned.startswith("-") else cleaned


def split_ext(name, exts):
    """('backup', '.tar.gz') - aware of two-part endings like .tar.gz"""
    low = name.lower()
    for ext in sorted(exts, key=len, reverse=True):
        if low.endswith(ext) and len(name) > len(ext):
            return name[:-len(ext)], name[-len(ext):]
    return os.path.splitext(name)


def unique_name(name, exts, used):
    """`name`, or name_2, name_3 ... if taken. `used` is updated.
    Over-long names are shortened: most filesystems stop at 255 bytes."""
    stem, ext = split_ext(name, exts)
    while len((stem + ext).encode("utf-8")) > MAX_NAME_BYTES and len(stem) > 1:
        stem = stem[:-1]
    n, candidate = 1, stem + ext
    while candidate.lower() in used:
        n += 1
        candidate = f"{stem}_{n}{ext}"
    used.add(candidate.lower())
    return candidate


def choose_name(path, exts, used, prefix=""):
    """A clear, unique, FLAT name for the copy of `path` (no folders).
    notes.md -> notes.md; if taken -> projectA__notes.md; then ..._2.md"""
    name = sanitize(os.path.basename(path))
    if prefix:
        name = f"{prefix}__{name}"
    if name.lower() in used:
        folder = os.path.dirname(path)
        if os.path.basename(folder) == "__pycache__":   # says nothing: go one up
            folder = os.path.dirname(folder)
        name = f"{sanitize(os.path.basename(folder))}__{name}"
    return unique_name(name, exts, used)


def is_inside(path, parent):
    path, parent = os.path.realpath(path), os.path.realpath(parent)
    try:
        return os.path.commonpath([path, parent]) == parent
    except ValueError:
        return False


def mount_info(path):
    """(mount point, 'ro'/'rw'/None) for a path, from /proc/mounts (Linux)."""
    try:
        real = os.path.realpath(path)
        best = ("", None)
        with open("/proc/mounts", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                f = line.split()
                if len(f) < 4:
                    continue
                mp = f[1].replace("\\040", " ")
                if (real == mp or real.startswith(mp.rstrip("/") + "/")) \
                        and len(mp) >= len(best[0]):
                    opts = f[3].split(",")
                    best = (mp, "ro" if "ro" in opts else "rw")
        return best if best[0] else (None, None)
    except OSError:
        return (None, None)


def clean_exts(exts):
    """['md', '.TXT,rst'] -> ('.md', '.txt', '.rst')"""
    parts = [e.strip().lower() for item in exts for e in item.split(",")]
    return tuple("." + e.lstrip(".") for e in parts if e.strip("."))


def find_files(sources, skip_dirs, problems, exts, on_folder=None):
    """Yield every file under the sources whose name ends with one of `exts`.
    Never follows links. on_folder() is called once per folder looked at."""
    skip = {os.path.realpath(s) for s in skip_dirs}

    def on_error(err):
        problems.append((getattr(err, "filename", "?"),
                         f"cannot open folder: {err.strerror}"))

    for source in sources:
        if os.path.isfile(source):
            if source.lower().endswith(exts):
                yield os.path.abspath(source)
            continue
        for folder, subfolders, files in os.walk(source, topdown=True,
                                                 onerror=on_error, followlinks=False):
            if on_folder:
                on_folder()
            for d in list(subfolders):
                full = os.path.join(folder, d)
                if os.path.islink(full):
                    problems.append((full, LINK_SKIPPED))
                if (os.path.islink(full) or full in PSEUDO_DIRS
                        or os.path.realpath(full) in skip):
                    subfolders.remove(d)
            for name in files:
                if name.lower().endswith(exts):
                    full = os.path.join(folder, name)
                    if os.path.islink(full):
                        problems.append((full, LINK_SKIPPED))
                    elif os.path.isfile(full):
                        yield os.path.abspath(full)


def scan_files(sources, dest, exts, problems, show=False):
    """Find the files first, without copying: sorted [(path, size), ...].
    Sorted so every run gives the same order, and so the same names.
    dest is skipped so we never collect our own output."""
    items = []
    progress = Progress("Searching", show=show)
    for path in find_files(sources, [dest], problems, exts, progress.step):
        try:
            items.append((path, os.stat(path).st_size))
        except OSError as err:
            problems.append((path, f"could not read: {err.strerror or err}"))
        progress.note = f"{len(items)} files found"
    progress.close()
    return sorted(items)


def check_room(dest, need):
    """Stop before copying anything if the save location is too small."""
    free = shutil.disk_usage(dest).free
    if need > free:
        raise OSError(f"not enough room in {dest}: this needs about "
                      f"{need / 1e9:.1f} GB but only {free / 1e9:.1f} GB is free. "
                      f"Nothing was written.")


# ------------------------------------------------------------ output sink

class Sink:
    """Writes into either a zip file or a folder tree. Never overwrites."""

    def __init__(self, output, mode):
        self.output, self.mode = output, mode
        if mode == "zip":
            self.zf = zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED,
                                      allowZip64=True, strict_timestamps=False)
        else:
            self.zf = None
            os.makedirs(output)

    def open_from(self, src_path, arc):
        """A writable stream for a copy of src_path stored as arc."""
        if self.zf is not None:
            info = zipfile.ZipInfo.from_file(src_path, arc, strict_timestamps=False)
            info.compress_type = zipfile.ZIP_DEFLATED
            return self.zf.open(info, "w", force_zip64=True)
        target = os.path.join(self.output, *arc.split("/"))
        os.makedirs(os.path.dirname(target), exist_ok=True)
        return open(target, "xb")

    def keep_dates(self, src_path, arc):
        if self.zf is None:
            shutil.copystat(src_path, os.path.join(self.output, *arc.split("/")))

    def add_bytes(self, arc, data):
        if self.zf is not None:
            self.zf.writestr(arc, data)
        else:
            target = os.path.join(self.output, *arc.split("/"))
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with open(target, "xb") as fh:
                fh.write(data)

    def add_file(self, path, arc):
        with open(path, "rb") as fh:
            self.add_bytes(arc, fh.read())

    def close(self):
        if self.zf is not None:
            self.zf.close()


# ------------------------------------------------- installing decompilers

def real_user():
    """(uid, gid) of the person behind `sudo`, or None when not run that way."""
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if uid and gid and hasattr(os, "geteuid") and os.geteuid() == 0:
        return int(uid), int(gid)
    return None


def give(path):
    """Under sudo, make `path` belong to the real user instead of root."""
    who = real_user()
    if who:
        try:
            os.chown(path, *who)
        except OSError:
            pass


def as_real_user():
    """subprocess options that drop root: downloaded tools never run as root."""
    who = real_user()
    if who and sys.version_info >= (3, 9):
        return {"user": who[0], "group": who[1], "extra_groups": []}
    return {}


def tool_env():
    """Environment for installers and decompilers: our tool folders come first."""
    env = dict(os.environ)
    env["PATH"] = os.pathsep.join(
        [os.path.join(TOOLS_DIR, "venv", "bin"),
         os.path.join(TOOLS_DIR, "venv", "Scripts"),
         os.path.join(TOOLS_DIR, "bin"), env.get("PATH", "")])
    if os.path.isdir(TOOLS_DIR):
        env["HOME"] = TOOLS_DIR          # keep caches/config out of root's home
    return env


def run_step(cmd, cwd=None, timeout=900):
    """Run one install command. Returns (worked, last line of its output)."""
    try:
        p = subprocess.run(cmd, cwd=cwd, env=tool_env(), stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=timeout, **as_real_user())
    except subprocess.TimeoutExpired:
        return False, f"gave up after {timeout}s"
    except OSError as err:
        return False, str(err)
    lines = p.stdout.decode("utf-8", "replace").strip().splitlines()
    return p.returncode == 0, (lines[-1][:300] if lines else "")


def install_pip_tools(say):
    """Decompilers from PyPI, into a private virtual environment."""
    venv = os.path.join(TOOLS_DIR, "venv")
    python = os.path.join(venv, "bin", "python")
    if not os.path.exists(python):
        ok, why = run_step([sys.executable, "-m", "venv", venv])
        if not ok:
            say(f"  could not create the tools environment: {why}\n"
                f"  On Debian/Ubuntu/CAINE run:  sudo apt install python3-venv")
            return
    for package in PIP_PACKAGES:
        ok, why = run_step([python, "-m", "pip", "install", "--no-cache-dir",
                            "--disable-pip-version-check", package])
        say(f"  {package}: {'installed' if ok else 'FAILED - ' + why}")


def install_pycdc(say):
    """pycdc + pycdas, built from source (there is no ready-made download)."""
    bindir = os.path.join(TOOLS_DIR, "bin")
    if os.path.exists(os.path.join(bindir, "pycdc")):
        say("  pycdc: already built")
        return
    missing = [t for t in ("git", "cmake", "make") if not shutil.which(t)]
    if not any(shutil.which(c) for c in ("g++", "c++", "clang++")):
        missing.append("g++")
    if missing:
        say(f"  pycdc: skipped, needs {', '.join(missing)}. To add them run:\n"
            f"      sudo apt install git cmake make g++\n"
            f"  then run this again with --install-tools.")
        return
    src = os.path.join(TOOLS_DIR, "pycdc_src")
    build = os.path.join(src, "build")
    steps = [["cmake", "-S", src, "-B", build, "-DCMAKE_BUILD_TYPE=Release"],
             ["cmake", "--build", build, "-j", str(os.cpu_count() or 2)]]
    if not os.path.isdir(src):
        steps[:0] = [["git", "clone", PYCDC_REPO, src],
                     ["git", "-C", src, "checkout", "-q", PYCDC_COMMIT]]
    for step in steps:
        ok, why = run_step(step, timeout=1800)
        if not ok:
            say(f"  pycdc: FAILED at '{step[0]} {step[1]}' - {why}")
            return
    for name in ("pycdc", "pycdas"):
        shutil.copy2(os.path.join(build, name), os.path.join(bindir, name))
        give(os.path.join(bindir, name))
    say("  pycdc: built (with pycdas)")


def install_tools(say=print):
    """Download and set up the decompilers in TOOLS_DIR, next to this script.
    Needs internet. Nothing is installed system-wide and nothing touches the
    source drive. Safe to run again: it only adds what is missing."""
    say(f"Installing decompilers into {TOOLS_DIR} (needs internet)...")
    for folder in (TOOLS_DIR, os.path.join(TOOLS_DIR, "bin")):
        os.makedirs(folder, exist_ok=True)
        give(folder)
    install_pip_tools(say)
    install_pycdc(say)


def tool_versions(tools):
    """Text for tool_versions.txt: which decompilers this run used."""
    lines = [f"{name}: {argv[0]}" for name, argv in tools]
    python = os.path.join(TOOLS_DIR, "venv", "bin", "python")
    pycdc_src = os.path.join(TOOLS_DIR, "pycdc_src")
    # (title, path that must exist for the question to make sense, command)
    queries = [("pip packages in find_py_tools:", python,
                [python, "-m", "pip", "freeze"]),
               ("pycdc source commit:", pycdc_src,
                ["git", "-C", pycdc_src, "rev-parse", "HEAD"])]
    for title, needs, cmd in queries:
        if not os.path.exists(needs):
            continue
        try:
            p = subprocess.run(cmd, env=tool_env(), stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               timeout=60, **as_real_user())
        except (OSError, subprocess.TimeoutExpired):
            continue
        lines += ["", title] + p.stdout.decode("utf-8", "replace").splitlines()
    return "\n".join(lines) + "\n"


# ------------------------------------------------------------ decompiling

def available_tools(extra=(), only=None):
    """[(name, argv template)] for the decompilers that are actually installed."""
    tools, seen = [], set()
    search_path = tool_env()["PATH"]
    candidates = [(os.path.basename(shlex.split(t)[0]), t) for t in extra] \
        + DEFAULT_TOOLS
    for name, template in candidates:
        if only and name not in only:
            continue
        argv = shlex.split(template)
        found = shutil.which(argv[0], path=search_path) if argv else None
        if name in seen or found is None:
            continue
        argv[0] = found
        if not any("{pyc}" in a for a in argv):
            argv.append("{pyc}")
        seen.add(name)
        tools.append((name, argv))
    return tools


def run_tool(name, argv, staged_pyc, scratch, timeout):
    """Run one decompiler on a scratch COPY of a compiled file.
    Returns (status, code_bytes or None, note). status is "ok" (code that
    parses), "partial" (saved, but incomplete or does not parse here), "empty"
    (saved, but comments only), or "failed" / "timeout" / "error" (nothing)."""
    work = tempfile.mkdtemp(prefix=name + "_", dir=scratch)
    local = os.path.join(work, os.path.basename(staged_pyc))
    shutil.copyfile(staged_pyc, local)
    give(work)
    give(local)
    out_path = os.path.join(work, "decompiled_output.py")
    cmd = [a.replace("{pyc}", local).replace("{out}", out_path) for a in argv]
    try:
        p = subprocess.run(cmd, cwd=work, env=tool_env(), stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=timeout, **as_real_user())
    except subprocess.TimeoutExpired:
        shutil.rmtree(work, ignore_errors=True)
        return "timeout", None, f"gave up after {timeout}s"
    except OSError as err:
        shutil.rmtree(work, ignore_errors=True)
        return "error", None, str(err)

    code = None
    written = []                      # a .py file the tool wrote, if any
    for folder, _, files in os.walk(work):
        for f in files:
            full = os.path.join(folder, f)
            if f.lower().endswith(".py") and os.path.getsize(full) > 0:
                written.append(full)
    if written:
        with open(max(written, key=os.path.getsize), "rb") as fh:
            code = fh.read()
    elif p.returncode == 0 and p.stdout.strip():
        code = p.stdout
    shutil.rmtree(work, ignore_errors=True)

    err_tail = p.stderr.decode("utf-8", "replace").strip().splitlines()[-1:] or [""]
    if code is None:
        return "failed", None, f"exit {p.returncode}: {err_tail[0][:200]}"
    status, note = "ok", "parses as Python"
    try:
        tree = ast.parse(code.decode("utf-8", "replace"))
        if not tree.body:
            status, note = "empty", "saved, but it holds no code (comments only)"
        elif b"Decompyle incomplete" in code:       # pycdc's own warning
            status, note = "partial", "saved; the tool says it is incomplete"
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        status = "partial"
        note = ("saved, but does not parse on this Python "
                "(partial output, or code for another Python version)")
    if p.returncode != 0:
        note += f"; tool exit {p.returncode}"
    return status, code, note


def decompile_one(job, tools, scratch, timeout, first_only):
    """job = (original path, archive name, staged copy). Returns list of rows."""
    path, arc, staged = job
    out = []
    for name, argv in tools:
        status, code, note = run_tool(name, argv, staged, scratch, timeout)
        out.append((path, arc, name, status, code, note))
        if status == "ok" and first_only:
            break
    return out


# ------------------------------------------------------------------ core

class SourceUnreadable(Exception):
    """A file on the source could not be read. Logged; the run carries on.
    Errors writing the OUTPUT are not this: those stop the run."""


class SourceCutShort(SourceUnreadable):
    """Reading failed part-way: an incomplete copy is already in the output."""


def new_output_base(dest, label):
    """A fresh, timestamped name inside dest that clashes with nothing."""
    stamp = time.strftime("%Y%m%d_%H%M%S")
    base = os.path.join(dest, f"{label}_files_{stamp}")
    n = 1
    while os.path.exists(base) or os.path.exists(base + ".zip"):
        n += 1
        base = os.path.join(dest, f"{label}_files_{stamp}_{n}")
    return base


def copy_one(path, arc, sink, staged, on_bytes=None):
    """Read one original exactly once: into the output, into its SHA-256 and,
    if `staged` is given, into the scratch copy the decompilers will use.
    on_bytes(n) is called as data is copied, for progress.
    Returns (size, modified time, sha256)."""
    try:
        st = os.stat(path)
        src = open_readonly(path)
    except OSError as err:
        raise SourceUnreadable(err.strerror or str(err))
    digest = hashlib.sha256()
    stage_fh = open(staged, "wb") if staged else None
    try:
        with src, sink.open_from(path, arc) as out:
            while True:
                try:
                    block = src.read(CHUNK)
                except OSError as err:
                    raise SourceCutShort(
                        f"read failed part-way ({err.strerror or err}); "
                        f"the copy in the output is incomplete")
                if not block:
                    break
                digest.update(block)
                out.write(block)
                if stage_fh:
                    stage_fh.write(block)
                if on_bytes:
                    on_bytes(len(block))
    finally:
        if stage_fh:
            stage_fh.close()
    sink.keep_dates(path, arc)
    return st.st_size, st.st_mtime, digest.hexdigest()


def copy_originals(files, sink, scratch, exts, stage_compiled, used,
                   problems, show):
    """Pass 1: copy every found file into the output under a flat name and
    write manifest.csv. Returns (counts, jobs); jobs are the compiled files
    staged for pass 2."""
    counts = {"found": len(files), "saved": 0, "bytes": 0,
              "source_files": 0, "compiled_files": 0}
    jobs = []
    progress = Progress("Copying", sum(size for _, size in files),
                        megabytes=True, show=show)
    manifest = os.path.join(scratch, "manifest.csv")
    with open(manifest, "w", newline="", encoding="utf-8") as mf:
        rows = csv.writer(mf)
        rows.writerow(["original_path", "saved_as", "kind", "size_bytes",
                       "modified", "sha256"])
        for path, _ in files:
            arc = choose_name(path, exts, used)
            compiled = path.lower().endswith(COMPILED_EXT)
            staged = None
            if compiled and stage_compiled:
                staged = os.path.join(scratch, f"{len(jobs):08d}",
                                      os.path.basename(path))
                os.makedirs(os.path.dirname(staged))
            try:
                size, mtime, sha = copy_one(path, arc, sink, staged, progress.step)
            except SourceUnreadable as err:
                problems.append((path, f"could not read: {err}"))
                if isinstance(err, SourceCutShort):     # the log must say so
                    rows.writerow([path, arc, "INCOMPLETE", "", "", ""])
                continue
            rows.writerow([path, arc,
                           "compiled" if compiled else
                           "source" if path.lower().endswith(SOURCE_EXT) else "file",
                           size,
                           time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(mtime)),
                           sha])
            counts["saved"] += 1
            counts["bytes"] += size
            counts["compiled_files" if compiled else "source_files"] += 1
            if staged:
                jobs.append((path, arc, staged))
            progress.note = f"{counts['saved']}/{len(files)} files"
    progress.close()
    sink.add_file(manifest, "manifest.csv")
    return counts, jobs


def decompile_staged(jobs, tools, sink, scratch, timeout, first_only, used,
                     say, show):
    """Pass 2: run the decompilers on the staged copies (never the originals),
    save what they produce and write decompile_log.csv.
    Returns counts: files whose best result parsed / did not parse / was nothing,
    plus per-tool [saved, parsed] numbers."""
    counts = {}
    say(f"Decompiling {len(jobs)} compiled files with: "
        + ", ".join(name for name, _ in tools))
    dlog = os.path.join(scratch, "decompile_log.csv")
    pool = ThreadPoolExecutor(max_workers=os.cpu_count() or 2)
    try:
        counts.update(_decompile_and_log(jobs, tools, sink, scratch, timeout,
                                         first_only, used, show, pool, dlog))
    except BaseException:
        # the output failed (or Ctrl-C): drop the queued work instead of
        # decompiling thousands more files nobody can save
        cancel = {"cancel_futures": True} if sys.version_info >= (3, 9) else {}
        pool.shutdown(wait=False, **cancel)
        raise
    pool.shutdown()
    sink.add_file(dlog, "decompile_log.csv")
    return counts


def _decompile_and_log(jobs, tools, sink, scratch, timeout, first_only, used,
                       show, pool, dlog):
    """The loop of decompile_staged: results come back in job order."""
    counts = {"parsed": 0, "unparsed": 0, "not_recovered": 0, "per_tool": {}}
    progress = Progress("Decompiling", len(jobs), show=show)
    with open(dlog, "w", newline="", encoding="utf-8") as lf:
        log = csv.writer(lf)
        log.writerow(["original_path", "tool", "status", "saved_as", "note"])
        work = pool.map(lambda job: decompile_one(job, tools, scratch, timeout,
                                                  first_only), jobs)
        for results in work:
            statuses = set()
            for path, arc, name, status, code, note in results:
                saved_as = ""
                if code is not None:
                    stem = split_ext(arc, COMPILED_EXT)[0]
                    saved_as = unique_name(f"{stem}.decompiled-{name}.py",
                                           (".py",), used)
                    sink.add_bytes(saved_as, code)
                    tally = counts["per_tool"].setdefault(name, [0, 0])
                    tally[0] += 1
                    tally[1] += status == "ok"
                log.writerow([path, name, status, saved_as, note])
                statuses.add(status)
            best = ("parsed" if "ok" in statuses else
                    "unparsed" if "partial" in statuses else "not_recovered")
            counts[best] += 1
            progress.note = f"{counts['parsed']} recovered"
            progress.step()
    progress.close()
    return counts


def hand_back_to_sudo_user(output):
    """When run with sudo, make the result belong to the real user, not root."""
    give(output)
    for folder, dirs, files in os.walk(output):      # empty for a zip file
        for name in dirs + files:
            give(os.path.join(folder, name))


def collect(sources, dest, mode="zip", quiet=False, decompile=True,
            extra_tools=(), only_tools=None, first_only=False, timeout=120,
            exts=()):
    """Collect Python files from `sources` into `dest`; decompile .pyc/.pyo.
    With `exts` (e.g. ["md"]) collect files of those types instead of Python.
    Returns a dict of counts and paths. Raises OSError if the output cannot
    be written (for example the save location is full)."""
    if mode not in ("copy", "zip"):
        raise ValueError("mode must be 'copy' or 'zip'")
    say = (lambda *a: None) if quiet else (lambda *a: print(*a, flush=True))
    sources = [os.path.abspath(os.path.expanduser(s)) for s in sources]
    dest = os.path.abspath(os.path.expanduser(dest))
    for s in sources:
        if not os.path.exists(s):
            raise FileNotFoundError(f"search location does not exist: {s}")
        if is_inside(dest, s) and mount_info(s)[1] == "ro":
            raise OSError(f"save location {dest} is on the read-only source")
    if os.path.isfile(dest):
        raise NotADirectoryError(f"save location is a file, not a folder: {dest}")

    os.makedirs(dest, exist_ok=True)
    exts = clean_exts(exts)
    label = "_".join(e.lstrip(".") for e in exts) if exts else "py"
    if exts:
        decompile = False                # only Python bytecode is decompiled
    base = new_output_base(dest, label)
    output = base + ".zip" if mode == "zip" else base
    tools = available_tools(extra_tools, only_tools) if decompile else []
    scratch = tempfile.mkdtemp(prefix=".py_scratch_", dir=dest)
    give(scratch)                       # the (non-root) decompilers work in here
    problems = []
    result = {"output": output, "tools": [name for name, _ in tools],
              "decompile_wanted": decompile, "problems": problems,
              "exts": list(exts),
              "parsed": 0, "unparsed": 0, "not_recovered": 0, "per_tool": {}}
    sink = None
    try:
        exts = exts or SOURCE_EXT + COMPILED_EXT
        files = scan_files(sources, dest, exts, problems, show=not quiet)
        staging = sum(size for path, size in files
                      if tools and path.lower().endswith(COMPILED_EXT))
        check_room(dest, sum(size for _, size in files) + staging)
        sink = Sink(output, mode)
        used = {"manifest.csv", "decompile_log.csv", "problems.txt",
                "tool_versions.txt"}
        counts, jobs = copy_originals(files, sink, scratch, exts, bool(tools),
                                      used, problems, not quiet)
        result.update(counts)
        if jobs:
            result.update(decompile_staged(jobs, tools, sink, scratch,
                                           timeout, first_only, used, say,
                                           not quiet))
            sink.add_bytes("tool_versions.txt", tool_versions(tools).encode("utf-8"))
        if problems:
            sink.add_bytes("problems.txt", "".join(
                f"{path}\t{why}\n" for path, why in problems).encode("utf-8"))
    finally:
        if sink:
            sink.close()
        shutil.rmtree(scratch, ignore_errors=True)
    hand_back_to_sudo_user(output)
    return result


# ----------------------------------------------------------- interaction

def ask(question, default=None):
    hint = f" [{default}]" if default else ""
    answer = input(f"{question}{hint}: ").strip().strip('"').strip("'")
    return answer or (default or "")


def interactive():
    print("=== Collect Python files (the source is only read, never changed) ===\n")
    drives = list_drives()
    print("Where should I search?")
    for i, d in enumerate(drives, 1):
        print(f"  {i}. whole drive {d}")
    print("  ...or type any folder path")
    while True:
        choice = ask("Search location")
        if choice.isdigit() and 1 <= int(choice) <= len(drives):
            sources = [drives[int(choice) - 1]]
        else:
            sources = [os.path.abspath(os.path.expanduser(choice))] if choice else []
        if sources and all(os.path.exists(s) for s in sources):
            break
        print("  That location does not exist - try again.")
    while True:
        dest = os.path.abspath(os.path.expanduser(
            ask("\nWhich drive/folder should I save to", os.getcwd())))
        if not os.path.isfile(dest):
            break
        print("  That is a file, not a folder - try again.")
    m = ""
    while m not in ("1", "2"):
        m = ask("\nSave as (1) a folder of copies or (2) one compressed .zip", "2")
    d = ask("Decompile .pyc/.pyo files back into code? (y/n)", "y").lower()
    i = "n"
    if d in ("y", "yes"):
        i = ask("Download and install the decompilers first? Needs internet (y/n)",
                "n").lower()
    return (sources, dest, ("copy" if m == "1" else "zip"), d in ("y", "yes"),
            i in ("y", "yes"))


def report(r):
    size = f"({r['bytes'] / 1_048_576:.1f} MB)"
    if r["exts"]:
        print(f"\nDone. Found {r['found']} {' / '.join(r['exts'])} files, "
              f"copied {r['saved']} {size}.")
    else:
        print(f"\nDone. Found {r['found']} Python files, copied {r['saved']} "
              f"{size}: {r['source_files']} source, {r['compiled_files']} compiled.")
    if r["decompile_wanted"] and r["compiled_files"]:
        if not r["tools"]:
            looked = ", ".join(dict.fromkeys(name for name, _ in DEFAULT_TOOLS))
            print(f"DECOMPILING SKIPPED: no decompiler found on PATH (looked "
                  f"for {looked}). Run again with --install-tools to download "
                  f"them. The compiled files are still in the output.")
        else:
            print(f"Decompiled {r['compiled_files']} compiled files: "
                  f"{r['parsed']} gave code that parses, {r['unparsed']} gave "
                  f"partial code (incomplete, or does not parse on this Python, "
                  f"e.g. Python 2), {r['not_recovered']} gave no code.")
            for name, (saved, parsed) in r["per_tool"].items():
                print(f"    {name}: {saved} saved, {parsed} parse")
            print("    Decompiled code is a reconstruction - check decompile_log.csv.")
    print(f"Saved to: {r['output']}")
    if r["problems"]:
        print(f"{len(r['problems'])} files/folders were skipped or could not be read "
              f"(permissions? try sudo) - listed in problems.txt in the output.")


def main():
    ap = argparse.ArgumentParser(
        description="Copy every Python file under a drive/folder into a zip and "
                    "decompile the .pyc/.pyo ones. The source is never changed.")
    ap.add_argument("source", nargs="*", help="drive or folder to search")
    ap.add_argument("--source", dest="source_opt", action="append", default=[],
                    help=argparse.SUPPRESS)
    ap.add_argument("--dest", default=None,
                    help="folder to save into (default: the folder you are in)")
    ap.add_argument("--mode", choices=["copy", "zip"], default="zip")
    ap.add_argument("--ext", action="append", default=[], metavar="EXT",
                    help="collect files of this type instead of Python, e.g. "
                         "--ext md   (repeat or use commas: --ext md,txt)")
    ap.add_argument("--no-decompile", action="store_true")
    ap.add_argument("--install-tools", action="store_true",
                    help="first download the decompilers into a find_py_tools "
                         "folder next to this script (needs internet)")
    ap.add_argument("--tool", action="append", default=[], metavar='"CMD {pyc}"',
                    help="extra decompiler command; {pyc} = the file")
    ap.add_argument("--only", action="append", metavar="NAME",
                    help="use only this decompiler (repeatable)")
    ap.add_argument("--first-only", action="store_true",
                    help="stop at the first decompiler whose output parses")
    ap.add_argument("--timeout", type=int, default=120,
                    help="seconds allowed per tool per file (default 120)")
    args = ap.parse_args()

    sources = args.source + args.source_opt
    install = args.install_tools
    if sources:
        dest, mode, dec = args.dest or os.getcwd(), args.mode, not args.no_decompile
    elif install:
        install_tools()                  # "--install-tools" alone: just set up
        return 0
    else:
        sources, dest, mode, dec, asked = interactive()
        install = install or asked
    if install:
        install_tools()

    for s in sources:
        mp, state = mount_info(s)
        if state == "ro":
            print(f"Source {s}: mounted read-only at {mp}. Good.")
        elif state == "rw":
            print(f"NOTE: {s} is on {mp}, which is mounted READ-WRITE. This script "
                  f"only reads it, but the system can still update access times. "
                  f"For evidence, remount read-only or use a write blocker.")
    if args.ext:
        dec = False
    if dec:
        names = [t[0] for t in available_tools(args.tool, args.only)]
        print("Decompilers found: " + (", ".join(names) if names else "NONE"))
        if names and hasattr(os, "geteuid") and os.geteuid() == 0 and not real_user():
            print("NOTE: you are logged in as root, so the decompilers will run "
                  "as root on files from the source. Safer: run this from your "
                  "normal account with sudo, and they run as you instead.")
    try:
        report(collect(sources, dest, mode, decompile=dec, extra_tools=args.tool,
                       only_tools=args.only, first_only=args.first_only,
                       timeout=args.timeout, exts=args.ext))
    except (OSError, ValueError) as err:
        print(f"Error: {err}\nStopped. Any output written so far is incomplete; "
              f"the source is untouched.")
        return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nStopped by you. The source is untouched.")
        sys.exit(130)
