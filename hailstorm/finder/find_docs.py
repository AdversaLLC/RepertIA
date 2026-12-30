#!/usr/bin/env python3
"""
find_docs.py - file finder with a window. Pick ONE kind of file, the
drive/folder to look in and where to save; it copies every match, renamed,
into one zip (or folder) with nothing nested.

    Documents      Markdown, Text, PDF, Word, Excel, PowerPoint, other Office,
                   Email, AI chat exports (Claude / ChatGPT conversations.json)
    Code and data  Python (also decompiles .pyc/.pyo, through find_py.py),
                   other code, web pages and data, databases, AI model files
    Media          pictures, video, audio
    Containers     archives (a zip/tar is named after the first .py inside
                   it, if find_files.py is beside this file), disk images
    Your own       any extensions you type in

THE SOURCE IS ONLY EVER READ. Only the copies get new names.

Names are built so versions of the same document sort next to each other,
ready to be diffed:
    notes.md                 the first one found
    notes__projectA.md       same name elsewhere: its folder goes after it
    notes__projectA_2.md     and a number if that is taken too
manifest.csv in the output maps every new name to its original full path,
size, modified date and SHA-256.

Run it, then open the address it prints in your browser:
    python3 find_docs.py
    python3 find_docs.py --source /media/disk/home/user --dest ~/Desktop

The window is a page served only to this computer (127.0.0.1) with a one-time
key in the address. Nothing is sent anywhere. Needs find_py.py beside it.
"""
import argparse
import csv
import io
import json
import os
import secrets
import sys
import threading
import time
import webbrowser
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    import find_py
    find_py.Progress, find_py.scan_files                 # must be the new one
except (ImportError, AttributeError):
    sys.exit("find_docs.py needs the latest find_py.py in the same folder.")

# key -> (group, name shown, extensions looked at)
KINDS = {
    "md": ("Documents", "Markdown", (".md",)),
    "txt": ("Documents", "Text", (".txt",)),
    "pdf": ("Documents", "PDF", (".pdf",)),
    "word": ("Documents", "Word",
             (".doc", ".docx", ".docm", ".dot", ".dotx", ".rtf", ".odt")),
    "excel": ("Documents", "Excel",
              (".xls", ".xlsx", ".xlsm", ".xlsb", ".xlt", ".xltx")),
    "powerpoint": ("Documents", "PowerPoint",
                   (".ppt", ".pptx", ".pptm", ".pps", ".ppsx")),
    "office": ("Documents", "Other Office", (".one", ".pub", ".vsd", ".vsdx")),
    "email": ("Documents", "Email", (".eml", ".msg", ".pst", ".ost", ".mbox")),
    "exports": ("Documents", "AI chat exports", (".json", ".html", ".zip")),
    "python": ("Code and data", "Python, with decompiling",
               (".py", ".pyw", ".pyc", ".pyo")),
    "code": ("Code and data", "Other code and scripts",
             (".js", ".ts", ".c", ".cpp", ".h", ".java", ".rs", ".go", ".sh",
              ".ps1", ".bat", ".rb", ".php", ".cs", ".ipynb")),
    "data": ("Code and data", "Web pages and data",
             (".html", ".htm", ".json", ".xml", ".csv", ".yaml", ".yml")),
    "db": ("Code and data", "Databases",
           (".db", ".sqlite", ".sqlite3", ".mdb", ".accdb", ".sql")),
    "models": ("Code and data", "AI model files",
               (".gguf", ".safetensors", ".pt", ".pth", ".ckpt", ".onnx",
                ".h5", ".pb")),
    "pictures": ("Media", "Pictures",
                 (".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tif", ".tiff",
                  ".webp", ".heic", ".svg")),
    "video": ("Media", "Video",
              (".mp4", ".mov", ".avi", ".mkv", ".wmv", ".webm", ".m4v",
               ".mpg", ".mpeg", ".3gp")),
    "audio": ("Media", "Audio",
              (".mp3", ".wav", ".flac", ".m4a", ".aac", ".ogg", ".wma", ".opus")),
    "archives": ("Containers", "Archives",
                 (".zip", ".tar.gz", ".tgz", ".tar", ".7z", ".rar", ".gz",
                  ".bz2", ".xz")),
    "images": ("Containers", "Disk images",
               (".img", ".iso", ".dd", ".e01", ".vmdk", ".vhd", ".vhdx",
                ".qcow2", ".dmg")),
    "custom": ("Your own", "Other extensions", ()),
}
PEEKABLE = (".zip", ".tar.gz", ".tgz", ".tar")     # archives we can list
try:                                    # optional: names an archive after the
    from find_files import first_py_inside         # first .py file inside it
except ImportError:
    first_py_inside = None

# An "AI chat export" is recognised by its file name, by what a .json starts
# with, or (for a .zip) by having conversations.json inside. Best effort.
EXPORT_NAMES = {"conversations.json", "projects.json", "users.json", "user.json",
                "memories.json", "chat.html", "message_feedback.json",
                "shared_conversations.json"}
EXPORT_MARKERS = (b'"chat_messages"', b'"mapping"')
SNIFF_BYTES = 64 * 1024


class Stopped(Exception):
    """The person pressed Stop."""


def is_chat_export(path):
    """True if this .json/.html/.zip looks like an AI chat export."""
    name = os.path.basename(path).lower()
    if name in EXPORT_NAMES:
        return True
    try:
        with find_py.open_readonly(path) as fh:
            if name.endswith(".zip"):
                inside = zipfile.ZipFile(fh).namelist()[:5000]
                return any(os.path.basename(n).lower() == "conversations.json"
                           for n in inside)
            if name.endswith(".json"):
                head = fh.read(SNIFF_BYTES)
                return any(marker in head for marker in EXPORT_MARKERS)
    except (OSError, EOFError, ValueError, RuntimeError, zipfile.BadZipFile):
        pass
    return False


def doc_name(path, exts, used, prefix=""):
    """Flat, unique name with the document's own name FIRST, so versions of
    one document sort together: notes.md, notes__projectA.md, ..._2.md"""
    name = find_py.sanitize(os.path.basename(path))
    if prefix:
        name = f"{prefix}__{name}"
    if name.lower() in used:
        stem, ext = find_py.split_ext(name, exts)
        folder = find_py.sanitize(os.path.basename(os.path.dirname(path)))
        name = f"{stem}__{folder}{ext}"
    return find_py.unique_name(name, exts, used)


def collect(source, dest, kind, mode="zip", on_event=None, should_stop=None,
            custom_exts=()):
    """Copy every document of one `kind` under `source` into `dest`, renamed.
    For kind "custom", custom_exts says what to look for, e.g. ["log", ".cfg"].
    (Kind "python" is run by find_py.collect instead, so it can decompile.)
    on_event(dict) reports progress; should_stop() -> True cancels (Stopped).
    Returns a dict of counts and paths. Raises OSError if the output cannot
    be written or there is not enough room."""
    if kind not in KINDS:
        raise ValueError(f"unknown kind {kind!r}; choose from {', '.join(KINDS)}")
    if mode not in ("zip", "copy"):
        raise ValueError("mode must be 'zip' or 'copy'")
    tell = on_event or (lambda event: None)
    stop = should_stop or (lambda: False)
    source = os.path.abspath(os.path.expanduser(source))
    dest = os.path.abspath(os.path.expanduser(dest))
    if not os.path.isdir(source):
        raise FileNotFoundError(f"the folder to look in does not exist: {source}")
    if os.path.isfile(dest):
        raise NotADirectoryError(f"the save location is a file, not a folder: {dest}")
    if find_py.is_inside(dest, source) and find_py.mount_info(source)[1] == "ro":
        raise OSError(f"the save location {dest} is on the read-only source")
    os.makedirs(dest, exist_ok=True)

    exts = find_py.clean_exts(custom_exts) if kind == "custom" else KINDS[kind][2]
    if not exts:
        raise ValueError("type the extensions to look for, for example: log, cfg")
    problems, files, folders = [], [], 0

    def on_folder():
        nonlocal folders
        folders += 1
        if stop():
            raise Stopped()
        if folders % 50 == 0:
            tell({"phase": "search", "folders": folders, "found": len(files)})

    for path in find_py.find_files([source], [dest], problems, exts, on_folder):
        if kind == "exports" and not is_chat_export(path):
            continue
        try:
            files.append((path, os.stat(path).st_size))
        except OSError as err:
            problems.append((path, f"could not read: {err.strerror or err}"))
    files.sort()
    total = sum(size for _, size in files)
    tell({"phase": "search", "folders": folders, "found": len(files)})
    find_py.check_room(dest, total)

    base = find_py.new_output_base(dest, kind)
    output = base + ".zip" if mode == "zip" else base
    sink = find_py.Sink(output, mode)
    result = {"output": output, "found": len(files), "saved": 0, "bytes": 0,
              "problems": problems, "stopped": False}
    used = {"manifest.csv", "problems.txt"}
    manifest = io.StringIO()
    rows = csv.writer(manifest)
    rows.writerow(["original_path", "saved_as", "size_bytes", "modified", "sha256"])
    copied = 0

    def on_bytes(n):
        nonlocal copied
        copied += n
        tell({"phase": "copy", "bytes": copied, "total": total,
              "files": result["saved"], "of": len(files)})

    try:
        for path, _ in files:
            if stop():
                result["stopped"] = True
                break
            prefix = ""
            if (kind == "archives" and first_py_inside
                    and path.lower().endswith(PEEKABLE)):
                prefix = first_py_inside(path)
            arc = doc_name(path, exts, used, prefix)
            try:
                size, mtime, sha = find_py.copy_one(path, arc, sink, None, on_bytes)
            except find_py.SourceUnreadable as err:
                problems.append((path, f"could not read: {err}"))
                if isinstance(err, find_py.SourceCutShort):
                    rows.writerow([path, arc, "", "", "INCOMPLETE"])
                continue
            rows.writerow([path, arc, size,
                           time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(mtime)),
                           sha])
            result["saved"] += 1
            result["bytes"] += size
            tell({"phase": "copy", "bytes": copied, "total": total,
                  "files": result["saved"], "of": len(files), "last": arc})
        if problems:
            sink.add_bytes("problems.txt", "".join(
                f"{path}\t{why}\n" for path, why in problems).encode("utf-8"))
        sink.add_bytes("manifest.csv", manifest.getvalue().encode("utf-8"))
    finally:
        sink.close()
    find_py.hand_back_to_sudo_user(output)
    return result


# ----------------------------------------------------------- the window

class Job:
    """The one copy job the window can run at a time, and its live state."""

    def __init__(self):
        self.lock = threading.Lock()
        self.thread = None
        self.stop_asked = False
        self.state = {"phase": "idle"}
        self.log = []

    def running(self):
        return self.thread is not None and self.thread.is_alive()

    def start(self, source, dest, kind, mode, custom=""):
        with self.lock:
            if self.running():
                return False
            self.stop_asked, self.log = False, []
            self.state = {"phase": "search", "folders": 0, "found": 0}
            self.thread = threading.Thread(
                target=self._run, args=(source, dest, kind, mode, custom),
                daemon=True)
            self.thread.start()
            return True

    def _on_event(self, event):
        last = event.pop("last", None)
        if last:
            self.log = (self.log + [last])[-200:]
        self.state = event

    def _on_bar(self, bar):
        """find_py's own progress bar, shown in the window; also where Stop lands."""
        if self.stop_asked:
            raise Stopped()
        self.state = {"phase": "work", "label": bar.label, "done": bar.done,
                      "total": bar.total, "megabytes": bar.megabytes,
                      "note": bar.note}

    def _run_python(self, source, dest, mode):
        """Python files go through find_py, which also decompiles .pyc/.pyo."""
        find_py.Progress.listener = self._on_bar
        try:
            r = find_py.collect([source], dest, mode, quiet=True)
        finally:
            find_py.Progress.listener = None
        if not r["compiled_files"]:
            extra = "No compiled files to decompile."
        elif not r["tools"]:
            extra = (f"{r['compiled_files']} compiled files were copied but not "
                     "decompiled: no decompiler is installed. Run find_py.py "
                     "with --install-tools once.")
        else:
            extra = (f"Decompiled {r['compiled_files']} compiled files: "
                     f"{r['parsed']} gave code that parses, {r['unparsed']} gave "
                     f"partial code, {r['not_recovered']} gave none. "
                     "See decompile_log.csv inside.")
        return dict(r, stopped=False, extra=extra)

    def _run(self, source, dest, kind, mode, custom):
        try:
            if kind == "python":
                r = self._run_python(source, dest, mode)
            else:
                exts = [e for e in custom.replace(" ", ",").split(",") if e]
                r = collect(source, dest, kind, mode, self._on_event,
                            lambda: self.stop_asked, exts)
            self.state = {"phase": "stopped" if r["stopped"] else "done",
                          "output": r["output"], "found": r["found"],
                          "saved": r["saved"], "bytes": r["bytes"],
                          "problems": len(r["problems"]),
                          "extra": r.get("extra", "")}
        except Stopped:
            self.state = {"phase": "stopped", "saved": 0, "found": 0,
                          "output": "", "bytes": 0, "problems": 0, "extra": ""}
        except (OSError, ValueError) as err:
            self.state = {"phase": "error", "message": str(err)}

    def snapshot(self):
        return dict(self.state, log=self.log[-12:], running=self.running())


def list_folders(path):
    """Sub-folders of `path` for the Browse panel (names only, read-only)."""
    path = os.path.abspath(os.path.expanduser(path or "/"))
    try:
        names = sorted((e.name for e in os.scandir(path)
                        if e.is_dir(follow_symlinks=False)), key=str.lower)
    except OSError as err:
        return {"path": path, "parent": os.path.dirname(path), "folders": [],
                "error": err.strerror or str(err)}
    return {"path": path, "parent": os.path.dirname(path), "folders": names}


def make_handler(job, token, defaults):
    page = PAGE.replace("__TOKEN__", token).replace(
        "__KINDS__", json.dumps({k: [v[0], v[1], " ".join(v[2])]
                                 for k, v in KINDS.items()})
    ).replace("__DEFAULTS__", json.dumps(defaults))

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):          # keep the terminal quiet
            pass

        def _send(self, code, body, kind="application/json"):
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", kind + "; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _allowed(self, query):
            """Only this computer's own page may call us: right host, right key."""
            host = (self.headers.get("Host") or "").split(":")[0]
            key = self.headers.get("X-Key") or query.get("t", [""])[0]
            return host in ("127.0.0.1", "localhost") and \
                secrets.compare_digest(key, token)

        def do_GET(self):
            url = urlparse(self.path)
            query = parse_qs(url.query)
            if url.path == "/favicon.ico":         # browsers ask; there is none
                return self._send(204, b"")
            if not self._allowed(query):
                return self._send(403, {"error": "wrong or missing key"})
            if url.path == "/":
                return self._send(200, page.encode(), "text/html")
            if url.path == "/api/status":
                return self._send(200, job.snapshot())
            if url.path == "/api/folders":
                return self._send(200, list_folders(query.get("path", [""])[0]))
            if url.path == "/api/mount":
                path = query.get("path", [""])[0]
                exists = os.path.isdir(os.path.expanduser(path)) if path else False
                return self._send(200, {
                    "exists": exists,
                    "state": find_py.mount_info(path)[1] if exists else None})
            self._send(404, {"error": "not found"})

        def do_POST(self):
            url = urlparse(self.path)
            if not self._allowed({}):
                return self._send(403, {"error": "wrong or missing key"})
            try:
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length) or b"{}")
            except ValueError:
                return self._send(400, {"error": "bad request"})
            if url.path == "/api/start":
                missing = [k for k in ("source", "dest", "kind") if not body.get(k)]
                if missing or body["kind"] not in KINDS:
                    return self._send(400, {"error": "Fill in what to find, "
                                            "where to look and where to save."})
                started = job.start(body["source"], body["dest"], body["kind"],
                                    "copy" if body.get("mode") == "copy" else "zip",
                                    str(body.get("custom") or ""))
                return self._send(200 if started else 409,
                                  {"started": started})
            if url.path == "/api/stop":
                job.stop_asked = True
                return self._send(200, {"stopping": True})
            self._send(404, {"error": "not found"})

    return Handler


def serve(defaults, port=0):
    """Start the window's local server. Returns (server, address to open)."""
    token = secrets.token_urlsafe(16)
    server = ThreadingHTTPServer(("127.0.0.1", port),
                                 make_handler(Job(), token, defaults))
    return server, f"http://127.0.0.1:{server.server_address[1]}/?t={token}"


PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>File finder</title>
<style>
  :root {
    --ledger: #E3EDE4;      /* green carbon-copy stock */
    --sheet: #FBFDF9;       /* the form itself */
    --ink: #1B2F6B;         /* ballpoint blue */
    --carbon: #55617A;      /* secondary text */
    --rule: #9FB0C9;        /* printed form lines */
    --stamp: #B3261E;       /* the one red thing */
    --marker: #F2D64B;      /* highlighter */
    --serif: "DejaVu Serif", "Liberation Serif", "Nimbus Roman", Georgia, serif;
    --sans: "DejaVu Sans Condensed", "Liberation Sans Narrow", "Nimbus Sans Narrow",
            "Arial Narrow", "DejaVu Sans", sans-serif;
    --path: "DejaVu Sans Mono", "Liberation Mono", monospace;
  }
  * { box-sizing: border-box; }
  html { background: var(--ledger); }
  body {
    margin: 0; padding: 2rem 1rem 4rem; color: var(--ink);
    font: 400 1rem/1.5 var(--sans);
    background:
      repeating-linear-gradient(to bottom, transparent 0 1.74rem,
                                rgba(27,47,107,.07) 1.74rem 1.8rem);
  }
  main {
    max-width: 46rem; margin: 0 auto; padding: 2.25rem 2.5rem 2.5rem;
    background: var(--sheet); border: 1px solid var(--rule);
    border-top: .5rem solid var(--ink); position: relative;
  }
  h1 { font: 700 2.37rem/1.1 var(--serif); margin: 0 0 .4rem; letter-spacing: -.01em; }
  .lede { margin: 0 0 2rem; max-width: 30rem; color: var(--carbon); }
  .stamp {
    position: absolute; top: 1.6rem; right: 1.75rem; transform: rotate(-7deg);
    font: 700 .95rem/1.15 var(--serif); color: var(--stamp); text-align: center;
    border: 3px double var(--stamp); border-radius: .2rem; padding: .45rem .7rem;
    max-width: 11.5rem; opacity: .88;
  }
  .stamp[data-state="rw"] { color: var(--sheet); background: var(--stamp); opacity: 1; }
  .stamp[data-state="none"] { color: var(--carbon); border-color: var(--rule); }
  fieldset { border: 0; margin: 0 0 1.6rem; padding: 0; }
  legend, .q { font: 700 1.05rem/1.3 var(--sans); padding: 0; margin-bottom: .5rem; }
  .n { display: inline-block; width: 1.6rem; color: var(--carbon); font-weight: 400; }
  .ticks { display: flex; flex-wrap: wrap; gap: .35rem 1.4rem; padding-left: 1.6rem; }
  .ticks label { display: flex; align-items: center; gap: .45rem; cursor: pointer; }
  input[type=radio] {
    appearance: none; width: 1.05rem; height: 1.05rem; margin: 0; flex: none;
    border: 1.5px solid var(--ink); background: var(--sheet); cursor: pointer;
  }
  input[type=radio]:checked {
    background:
      linear-gradient(45deg, transparent 43%, var(--ink) 43% 57%, transparent 57%),
      linear-gradient(-45deg, transparent 43%, var(--ink) 43% 57%, transparent 57%);
  }
  .group { display: grid; grid-template-columns: 7.2rem 1fr; gap: 0 .6rem;
           padding: .32rem 0 .32rem 1.6rem; border-top: 1px dotted var(--rule); }
  .group:first-child { border-top: 0; }
  .group .ticks { padding-left: 0; }
  .group > span { color: var(--carbon); }
  .hint { padding-left: 1.6rem; margin: .45rem 0 0; color: var(--carbon);
          font: .82rem/1.4 var(--path); min-height: 1.2rem; }
  .line { display: flex; gap: .75rem; align-items: flex-end; padding-left: 1.6rem; }
  .line input[type=text] {
    flex: 1; min-width: 0; border: 0; border-bottom: 1.5px solid var(--ink);
    background: transparent; color: var(--ink); padding: .3rem .1rem;
    font: .95rem/1.4 var(--path); border-radius: 0;
  }
  button {
    font: 700 1rem/1 var(--sans); color: var(--ink); background: var(--sheet);
    border: 1.5px solid var(--ink); padding: .55rem .9rem; cursor: pointer;
  }
  button.go { background: var(--ink); color: var(--sheet); padding: .8rem 1.4rem;
              font-size: 1.1rem; }
  button:disabled { opacity: .4; cursor: default; }
  :focus-visible { outline: 3px solid var(--marker); outline-offset: 2px; }
  .picker { margin: .6rem 0 0 1.6rem; border: 1px solid var(--rule);
            background: #F3F7F1; padding: .6rem .8rem; }
  .picker p { margin: 0 0 .4rem; font: .82rem/1.4 var(--path); word-break: break-all; }
  .picker ul { list-style: none; margin: 0 0 .5rem; padding: 0; max-height: 11rem;
               overflow: auto; columns: 2; column-gap: 1.5rem; }
  .picker li button { border: 0; background: none; padding: .12rem 0; font-weight: 400;
                      text-align: left; text-decoration: underline;
                      text-decoration-color: var(--rule); }
  .actions { display: flex; gap: .75rem; align-items: center; padding-left: 1.6rem; }
  .run { border-top: 1.5px solid var(--ink); margin-top: 2rem; padding-top: 1.25rem; }
  .bar { height: 1.5rem; border: 1.5px solid var(--ink); background: var(--sheet); }
  .bar i { display: block; height: 100%; width: 0; background: var(--marker);
           transition: width .2s linear; }
  @media (prefers-reduced-motion: reduce) { .bar i { transition: none; } }
  #status { font: 700 1.05rem/1.4 var(--sans); margin: 0 0 .5rem; }
  #numbers { margin: .45rem 0 0; color: var(--carbon); min-height: 1.5rem; }
  #log { margin: .9rem 0 0; padding: 0; list-style: none; color: var(--carbon);
         font: .8rem/1.5 var(--path); max-height: 12rem; overflow: auto;
         word-break: break-all; }
  #result { margin: 1rem 0 0; padding: .8rem 1rem; border-left: .4rem solid var(--ink);
            background: #F3F7F1; }
  #result[data-kind="error"] { border-color: var(--stamp); color: var(--stamp); }
  #result p { margin: 0 0 .3rem; } #result p:last-child { margin: 0; }
  #result .where { font: .85rem/1.45 var(--path); word-break: break-all; }
  @media (max-width: 40rem) {
    main { padding: 1.5rem 1.1rem 2rem; }
    h1 { font-size: 1.78rem; }
    .stamp { position: static; display: inline-block; transform: rotate(-3deg);
             margin: 0 0 1.25rem; }
    .ticks, .line, .actions, .hint { padding-left: 0; }
    .group { grid-template-columns: 1fr; padding-left: 0; }
    .picker { margin-left: 0; } .picker ul { columns: 1; }
    .line { flex-wrap: wrap; } .line input[type=text] { flex-basis: 100%; }
  }
</style>
</head>
<body>
<main>
  <div class="stamp" id="stamp" data-state="none" role="status">Pick where to look</div>
  <h1>File finder</h1>
  <p class="lede">Copies one kind of file off a drive into a single zip.
    Each copy gets a clear, unique name. The drive is only read.</p>

  <form id="form">
    <fieldset>
      <legend><span class="n">1.</span>What to find (tick one)</legend>
      <div id="kinds"></div>
      <p class="hint" id="exts"></p>
      <div class="line" id="custom-line" hidden>
        <input type="text" id="custom" autocomplete="off" spellcheck="false"
               aria-label="Extensions to look for" placeholder="log, cfg, bak">
      </div>
    </fieldset>

    <div class="q"><label for="source"><span class="n">2.</span>Where to look</label></div>
    <div class="line">
      <input type="text" id="source" autocomplete="off" spellcheck="false"
             placeholder="/media/disk/home/user">
      <button type="button" data-browse="source">Browse</button>
    </div>
    <div class="picker" id="pick-source" hidden></div>

    <div class="q" style="margin-top:1.6rem"><label for="dest"><span class="n">3.</span>Where to save</label></div>
    <div class="line">
      <input type="text" id="dest" autocomplete="off" spellcheck="false">
      <button type="button" data-browse="dest">Browse</button>
    </div>
    <div class="picker" id="pick-dest" hidden></div>

    <fieldset style="margin-top:1.6rem">
      <legend><span class="n">4.</span>Save as</legend>
      <div class="ticks">
        <label><input type="radio" name="mode" value="zip" checked>One zip file</label>
        <label><input type="radio" name="mode" value="copy">A folder of copies</label>
      </div>
    </fieldset>

    <div class="actions">
      <button class="go" type="submit" id="go">Find and copy</button>
      <button type="button" id="stop" disabled>Stop</button>
    </div>
  </form>

  <section class="run" aria-live="polite">
    <p id="status">Nothing running yet.</p>
    <div class="bar" role="progressbar" aria-valuemin="0" aria-valuemax="100"
         aria-valuenow="0" id="bar"><i></i></div>
    <p id="numbers"></p>
    <div id="result" hidden></div>
    <ul id="log"></ul>
  </section>
</main>
<script>
const KEY = "__TOKEN__", KINDS = __KINDS__, DEFAULTS = __DEFAULTS__;
const $ = id => document.getElementById(id);
const api = (path, body) => fetch(path, {
  method: body ? "POST" : "GET", headers: {"X-Key": KEY},
  body: body ? JSON.stringify(body) : undefined}).then(r => r.json());
const mb = n => (n / 1048576).toFixed(n < 10485760 ? 1 : 0) + " MB";

// 1. kinds
const rows = {};
for (const [key, [group, name]] of Object.entries(KINDS)) {
  if (!rows[group]) {
    const row = document.createElement("div"), title = document.createElement("span");
    row.className = "group"; title.textContent = group;
    rows[group] = document.createElement("div"); rows[group].className = "ticks";
    row.append(title, rows[group]); $("kinds").append(row);
  }
  const label = document.createElement("label");
  label.innerHTML = `<input type="radio" name="kind" value="${key}">`;
  label.append(name);
  rows[group].append(label);
}
const NOTES = {
  exports: "conversations.json and other chat-export files, and zips that contain them",
  python: ".py .pyw .pyc .pyo, and code recovered from the compiled ones",
  custom: "Type the extensions to look for, separated by commas",
};
$("kinds").addEventListener("change", e => {
  const key = e.target.value;
  $("exts").textContent = NOTES[key] || KINDS[key][2];
  $("custom-line").hidden = key !== "custom";
  if (key === "custom") $("custom").focus();
});
$("source").value = DEFAULTS.source || "";
$("dest").value = DEFAULTS.dest || "";

// the stamp says what the source mount really is
let stampTimer;
function refreshStamp() {
  clearTimeout(stampTimer);
  stampTimer = setTimeout(async () => {
    const path = $("source").value.trim(), stamp = $("stamp");
    if (!path) { stamp.dataset.state = "none"; stamp.textContent = "Pick where to look"; return; }
    const m = await api("/api/mount?path=" + encodeURIComponent(path));
    if (!m.exists) { stamp.dataset.state = "none"; stamp.textContent = "That folder does not exist"; }
    else if (m.state === "ro") { stamp.dataset.state = "ro"; stamp.textContent = "Source is mounted read-only"; }
    else if (m.state === "rw") { stamp.dataset.state = "rw"; stamp.textContent = "Source is mounted read-write"; }
    else { stamp.dataset.state = "ro"; stamp.textContent = "Source is only read"; }
  }, 250);
}
$("source").addEventListener("input", refreshStamp);
refreshStamp();

// Browse panels
async function browse(field, path) {
  const box = $("pick-" + field);
  const d = await api("/api/folders?path=" + encodeURIComponent(path || $(field).value || "/"));
  box.hidden = false;
  box.innerHTML = "";
  const here = document.createElement("p");
  here.textContent = d.path + (d.error ? "  (cannot open: " + d.error + ")" : "");
  const list = document.createElement("ul");
  const entry = (text, target) => {
    const li = document.createElement("li"), b = document.createElement("button");
    b.type = "button"; b.textContent = text; b.onclick = () => browse(field, target);
    li.append(b); list.append(li);
  };
  if (d.path !== "/") entry("(up one folder)", d.parent);
  for (const name of d.folders) entry(name, (d.path === "/" ? "" : d.path) + "/" + name);
  if (!d.folders.length && !d.error) {
    const li = document.createElement("li"); li.textContent = "No folders inside."; list.append(li);
  }
  const use = document.createElement("button");
  use.type = "button"; use.textContent = "Use this folder";
  use.onclick = () => { $(field).value = d.path; box.hidden = true;
                        if (field === "source") refreshStamp(); };
  const close = document.createElement("button");
  close.type = "button"; close.textContent = "Close"; close.style.marginLeft = ".5rem";
  close.onclick = () => { box.hidden = true; };
  box.append(here, list, use, close);
}
document.querySelectorAll("[data-browse]").forEach(b =>
  b.addEventListener("click", () => browse(b.dataset.browse)));

// run
function showResult(kind, lines) {
  const box = $("result"); box.hidden = false; box.dataset.kind = kind; box.innerHTML = "";
  for (const [text, cls] of lines) {
    const p = document.createElement("p"); p.textContent = text;
    if (cls) p.className = cls; box.append(p);
  }
}
function setBar(part) {
  const pct = Math.round(part * 100);
  $("bar").firstElementChild.style.width = pct + "%";
  $("bar").setAttribute("aria-valuenow", pct);
}
function render(s) {
  $("go").disabled = s.running; $("stop").disabled = !s.running;
  $("log").innerHTML = "";
  for (const name of (s.log || []).slice().reverse()) {
    const li = document.createElement("li"); li.textContent = name; $("log").append(li);
  }
  if (s.phase === "search") {
    $("status").textContent = "Looking through the drive";
    $("numbers").textContent = `${s.folders} folders looked at, ${s.found} files found`;
    setBar(0);
  } else if (s.phase === "work") {
    $("status").textContent = s.label;
    setBar(s.total ? Math.min(1, s.done / s.total) : 0);
    const amount = !s.total ? `${s.done} folders looked at`
      : s.megabytes ? `${mb(s.done)} of ${mb(s.total)}` : `${s.done} of ${s.total}`;
    $("numbers").textContent = s.note ? `${amount}, ${s.note}` : amount;
  } else if (s.phase === "copy") {
    $("status").textContent = "Copying";
    setBar(s.total ? s.bytes / s.total : 1);
    $("numbers").textContent = `${mb(s.bytes)} of ${mb(s.total)}, ${s.files} of ${s.of} files`;
  } else if (s.phase === "done" || s.phase === "stopped") {
    const stopped = s.phase === "stopped";
    $("status").textContent = stopped ? "Stopped" : "Copied";
    if (!stopped) setBar(1);
    $("numbers").textContent = "";
    const lines = [[!stopped ? `${s.saved} of ${s.found} files copied (${mb(s.bytes)}).`
      : s.found ? `Stopped after ${s.saved} of ${s.found} files. What was saved is incomplete.`
      : "Stopped. Anything already written to the save folder is incomplete."]];
    if (s.output) lines.push([s.output, "where"]);
    if (!stopped) lines.push(["manifest.csv inside maps every new name to its original path."]);
    if (s.extra && !stopped) lines.push([s.extra]);
    if (s.problems) lines.push([`${s.problems} files or folders were skipped or could not be read. They are listed in problems.txt inside.`]);
    showResult("ok", lines);
  } else if (s.phase === "error") {
    $("status").textContent = "Not copied";
    $("numbers").textContent = "";
    showResult("error", [[s.message]]);
  }
}
let poll;
async function tick() {
  const s = await api("/api/status");
  render(s);
  if (!s.running) { clearInterval(poll); poll = null; }
}
$("form").addEventListener("submit", async e => {
  e.preventDefault();
  const kind = new FormData($("form")).get("kind");
  $("result").hidden = true;
  if (!kind || !$("source").value.trim() || !$("dest").value.trim()) {
    $("status").textContent = "Not started";
    return showResult("error", [["Tick what to find, and fill in where to look and where to save."]]);
  }
  const r = await api("/api/start", {
    kind, source: $("source").value.trim(), dest: $("dest").value.trim(),
    mode: new FormData($("form")).get("mode"), custom: $("custom").value});
  if (r.error) return showResult("error", [[r.error]]);
  if (!poll) poll = setInterval(tick, 400);
  tick();
});
$("stop").addEventListener("click", () => api("/api/stop", {}));
tick();
</script>
</body>
</html>
"""


def main():
    ap = argparse.ArgumentParser(description="Document finder with a window. "
                                 "The source is never changed.")
    ap.add_argument("--source", default="", help="fill in where to look")
    ap.add_argument("--dest", default=os.getcwd(), help="fill in where to save")
    ap.add_argument("--port", type=int, default=0)
    args = ap.parse_args()
    server, address = serve({"source": args.source,
                             "dest": os.path.abspath(os.path.expanduser(args.dest))},
                            args.port)
    print("File finder is running. Open this address in your browser:\n")
    print("   " + address + "\n")
    print("Leave this terminal open while you use it. Press Ctrl+C here to quit.")
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    if not is_root:                       # browsers refuse to start as root
        try:
            webbrowser.open(address)
        except webbrowser.Error:
            pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nClosed. The source is untouched.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
