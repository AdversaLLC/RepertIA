#!/usr/bin/env python3
"""hailstorm app: a local window onto recover-sort.

    app.py [--cases DIR] [--port N] [--recoverx PATH] [--no-open]

Start a case from a drive or image, watch it run, examine what came back, keep notes,
re-verify. Listens on 127.0.0.1 only. Recovered files are never changed and never
rendered as web content: previews are text, hex, or a small set of picture types.
Spec: docs/sdd-app/spec.md. Python standard library only."""
import argparse, csv, datetime, hashlib, html, json, os, re, secrets, subprocess, sys, threading, webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
RECSORT = os.path.join(HERE, "recsort.py")
COLLECT = os.path.join(HERE, "collect.py")
sys.path.insert(0, HERE)
import recsort  # noqa: E402
import collect as gather  # noqa: E402  (the kinds and presets come from the user's find_docs.py)
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
PICTURES = {"png": "image/png", "jpeg": "image/jpeg", "gif": "image/gif", "bmp": "image/bmp", "webp": "image/webp"}
TAGS = ("", "relevant", "not relevant", "follow up")
PREVIEW_BYTES = 64 * 1024
DOC_TYPES = {"pdf", "docx", "xlsx", "pptx", "doc", "xls", "ppt", "odt", "ods", "odp", "epub", "rtf"}
DOC_SECONDS, DOC_CHARS, DOC_BYTES = 45, 200_000, 64 << 20
DOC_SCRIPT = ("import sys\nfrom markitdown import MarkItDown\n"
              "t = MarkItDown(enable_plugins=False).convert(sys.argv[1]).text_content or ''\n"
              "sys.stdout.buffer.write(t[:int(sys.argv[2]) + 1].encode('utf-8', 'replace'))\n")


def doc_reader():
    """True when the optional markitdown library (MIT) is installed. Without it the app works as before."""
    import importlib.util
    return importlib.util.find_spec("markitdown") is not None
REAL_FS = {"ext2", "ext3", "ext4", "vfat", "msdos", "exfat", "ntfs", "ntfs3", "fuseblk", "xfs", "btrfs", "iso9660", "udf", "hfs", "hfsplus",
           "apfs", "f2fs", "zfs", "reiserfs", "jfs", "ufs", "squashfs", "nfs", "nfs4", "cifs", "smb3", "fuse.sshfs", "9p", "virtiofs"}
IMAGE_EXT = (".img", ".dd", ".raw", ".bin", ".iso", ".001", ".dmg", ".vhd")


def drives(mounts="/proc/mounts", sys_block="/sys/block"):
    """What can be pointed at: mounted file systems, and raw devices. Read from the kernel's own lists."""
    vols, seen = [], set()
    try:
        with open(mounts, encoding="utf-8", errors="replace") as f:
            for line in f:
                p = line.split()
                if len(p) < 4 or p[2] not in REAL_FS:
                    continue
                mp = p[1].replace("\\040", " ")
                if mp in seen:
                    continue
                seen.add(mp)
                v = {"path": mp, "device": p[0] if p[0].startswith("/") else "", "fstype": p[2], "state": "ro" if "ro" in p[3].split(",") else "rw"}
                try:
                    st = os.statvfs(mp)
                    v.update(size=st.f_blocks * st.f_frsize, used=(st.f_blocks - st.f_bfree) * st.f_frsize)
                except OSError:
                    v.update(size=None, used=None)
                vols.append(v)
    except OSError:
        pass
    devs = []

    def read(path):
        try:
            with open(path) as f:
                return f.read().strip()
        except OSError:
            return ""

    try:
        names = sorted(os.listdir(sys_block))
    except OSError:
        names = []
    for name in names:
        base = os.path.join(sys_block, name)
        if name.startswith(("ram", "zram")) or (name.startswith("loop") and not read(os.path.join(base, "loop", "backing_file"))):
            continue
        sectors = read(os.path.join(base, "size"))
        if not sectors.isdigit() or int(sectors) == 0:
            continue
        d = {"path": "/dev/" + name, "size": int(sectors) * 512, "model": " ".join((read(os.path.join(base, "device", "vendor")) + " " + read(os.path.join(base, "device", "model"))).split()),
             "removable": read(os.path.join(base, "removable")) == "1", "read_only": read(os.path.join(base, "ro")) == "1", "parts": []}
        for sub in sorted(os.listdir(base)):
            ps = read(os.path.join(base, sub, "size"))
            if sub.startswith(name) and ps.isdigit():
                d["parts"].append({"path": "/dev/" + sub, "size": int(ps) * 512})
        devs.append(d)
    return {"volumes": vols, "devices": devs}


def browse(path):
    """Folders, and files that look like disk images, inside `path`. Names only."""
    path = os.path.abspath(os.path.expanduser(path or "/"))
    out = {"path": path, "parent": os.path.dirname(path), "folders": [], "images": []}
    try:
        for e in sorted(os.scandir(path), key=lambda e: e.name.lower()):
            if e.is_dir(follow_symlinks=False):
                out["folders"].append(e.name)
            elif e.is_file(follow_symlinks=False) and e.name.lower().endswith(IMAGE_EXT):
                out["images"].append(e.name)
    except OSError as err:
        out["error"] = err.strerror or str(err)
    return out


def utc():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Bad(Exception):
    """A request the app refuses; the message is shown to the user."""


class Cases:
    def __init__(self, root, rx):
        self.root, self.rx = os.path.realpath(root), rx
        os.makedirs(os.path.join(self.root, ".logs"), exist_ok=True)
        self.jobs, self.lock = {}, threading.Lock()

    def dir(self, name):
        if not isinstance(name, str) or not NAME.match(name):
            raise Bad("case names use letters, digits, dot, dash and underscore only")
        return os.path.join(self.root, name)

    def state(self, name):
        d = self.dir(name)
        with self.lock:
            job = self.jobs.get(name)
        if job and job.poll() is None:
            return "running"
        if os.path.isfile(os.path.join(d, "manifest.csv")) and os.path.isfile(os.path.join(d, "case", "case.json")):
            return "done"
        if job:
            return "refused" if job.returncode == 2 else "failed"
        return "interrupted" if os.path.isdir(d) else "missing"

    def list(self):
        out = []
        for name in sorted(os.listdir(self.root)):
            if name.startswith(".") or not NAME.match(name) or not (os.path.isdir(os.path.join(self.root, name)) or name in self.jobs):
                continue
            st, item = self.state(name), {"name": name}
            item["state"] = st
            if st == "done":
                c = self.case_json(name)
                item.update(source=c.get("source", ""), finished=c.get("finished", ""),
                            failed=sum(1 for _, r, _ in c.get("checks", []) if r == "fail"))
                item["kept"] = sum(1 for m in self.rows(name) if m["status"] == "kept")
            out.append(item)
        return out

    def start(self, name, source, force_image=False, mode="recover", kinds=(), custom=""):
        d = self.dir(name)
        if os.path.exists(d):
            raise Bad("a case with that name already exists")
        if not isinstance(source, str) or not source.strip():
            raise Bad("give the path of a drive (e.g. /dev/sdb), an image file, or a folder")
        source = os.path.abspath(os.path.expanduser(source.strip()))
        if not os.path.exists(source):
            raise Bad(f"source does not exist: {source}")
        if mode == "collect":
            if not os.path.isdir(source):
                raise Bad("gathering needs a folder or a mounted drive; to bring back deleted files choose that job instead")
            if not isinstance(kinds, list) or not kinds or any(k not in gather.KINDS for k in kinds):
                raise Bad("tick at least one kind of file to gather")
            if not isinstance(custom, str) or len(custom) > 400:
                raise Bad("the list of extensions is too long")
            exts = [e for e in custom.replace(" ", ",").split(",") if e]
            if "custom" in kinds and not exts:
                raise Bad("type the extensions to look for, for example: log, cfg")
            if os.path.realpath(d).startswith(os.path.realpath(source).rstrip(os.sep) + os.sep):
                raise Bad("the cases folder is inside the source. Start the app with --cases on another drive, so nothing is written to the one being read.")
            argv = [sys.executable, COLLECT, source, d, "--kinds", ",".join(kinds)] + (["--custom", ",".join(exts)] if exts else [])
        elif mode == "recover":
            if os.path.isdir(source):                    # a mounted drive was picked: recover from the device behind it
                dev = next((v["device"] for v in drives()["volumes"] if v["path"] == source and v["device"]), "")
                if not dev:
                    raise Bad("deleted files are brought back from a drive or an image, not a folder. Pick the device (e.g. /dev/sdb1) or an image file.")
                source = dev
            argv = [sys.executable, RECSORT, source, d, "--recoverx", self.rx] + (["--force-image"] if force_image else [])
        else:
            raise Bad("unknown job")
        log = open(os.path.join(self.root, ".logs", name + ".log"), "w")
        log.write(f"{utc()} started from the app ({mode}): {source}\n")
        log.flush()
        with self.lock:
            self.jobs[name] = subprocess.Popen(argv, stdout=log, stderr=subprocess.STDOUT)
        return source

    def progress(self, name):
        try:
            with open(os.path.join(self.dir(name), "case", "progress.json")) as f:
                return json.load(f)
        except (OSError, ValueError):
            return None

    def log_tail(self, name, n=40):
        lines = []
        for p in (os.path.join(self.root, ".logs", name + ".log"), os.path.join(self.dir(name), "case", "audit.log")):
            if os.path.isfile(p):
                with open(p, errors="replace") as f:
                    lines += f.read().splitlines()
        return lines[-n:]

    def case_json(self, name):
        with open(os.path.join(self.dir(name), "case", "case.json")) as f:
            return json.load(f)

    def rows(self, name):
        with open(os.path.join(self.dir(name), "manifest.csv"), newline="") as f:
            return list(csv.DictReader(f))

    def row(self, name, i):
        rows = self.rows(name)
        try:
            i = int(i)
        except (TypeError, ValueError):
            raise Bad("row must be a number")
        if not 0 <= i < len(rows):
            raise Bad("no such row")
        return rows[i]

    def file_of(self, name, i):
        """Path of the kept file for a manifest row. Only paths the manifest names, and only inside the case."""
        m = self.row(name, i)
        if m["status"] == "duplicate":
            m = next((k for k in self.rows(name) if k["status"] == "kept" and k["sha256"] == m["sha256"]), m)
        if not m["sorted_path"]:
            raise Bad("this row has no recovered file")
        d = os.path.realpath(self.dir(name))
        p = os.path.realpath(os.path.join(d, m["sorted_path"]))
        if not p.startswith((os.path.join(d, "sorted") + os.sep, os.path.join(d, "collected") + os.sep)) or not os.path.isfile(p):
            raise Bad("file is not inside this case")
        return p, m

    def notes(self, name):
        latest, p = {}, os.path.join(self.dir(name), "case", "notes.jsonl")
        if os.path.isfile(p):
            with open(p) as f:
                for line in f:
                    try:
                        n = json.loads(line)
                        latest[n["sha256"]] = n
                    except (ValueError, KeyError):
                        continue
        return latest

    def add_note(self, name, i, tag, text):
        m = self.row(name, i)
        if tag not in TAGS:
            raise Bad("unknown tag")
        if not isinstance(text, str) or len(text) > 4000:
            raise Bad("note is too long (4,000 characters at most)")
        if not m["sha256"]:
            raise Bad("this row has no file to note")
        rec = {"time": utc(), "sha256": m["sha256"], "tag": tag, "note": text}
        with open(os.path.join(self.dir(name), "case", "notes.jsonl"), "a") as f:  # append only: earlier notes stay
            f.write(json.dumps(rec) + "\n")
        recsort.ledger_add(os.path.join(self.dir(name), "case"), "examiner-note",
                           f"file sha256={m['sha256']} tag={tag} note sha256={hashlib.sha256(text.encode()).hexdigest()}")
        return rec

    def preview(self, name, i):
        p, m = self.file_of(name, i)
        size = os.path.getsize(p)
        with open(p, "rb") as f:
            head = f.read(PREVIEW_BYTES)
        out = {"size": size, "truncated": size > len(head), "type": m["type"], "doc": m["type"] in DOC_TYPES and doc_reader()}
        if m["type"] in PICTURES and size <= 32 << 20:
            out["kind"] = "picture"
        else:
            try:
                text = head.decode("utf-8") if not out["truncated"] else head.decode("utf-8", errors="ignore")
                if "\0" in text:
                    raise UnicodeDecodeError("utf-8", b"", 0, 1, "nul")
                out.update(kind="text", text=text)
            except UnicodeDecodeError:
                out["kind"] = "hex"
        b = head[:1024]
        out["hex"] = [f"{o:08x}  {b[o:o + 16].hex(' '):<47}  " + "".join(chr(c) if 32 <= c < 127 else "." for c in b[o:o + 16])
                      for o in range(0, len(b), 16)]
        return out

    def doc_text(self, name, i):
        """Text of a PDF or Office file, read by markitdown in a separate process with a time limit. Returned as data."""
        p, m = self.file_of(name, i)
        if m["type"] not in DOC_TYPES:
            raise Bad("this kind of file has no document text view")
        if not doc_reader():
            raise Bad("the document reader (markitdown) is not installed on this computer")
        if os.path.getsize(p) > DOC_BYTES:
            raise Bad("file is over 64 MB; too large for the document text view")
        try:
            r = subprocess.run([sys.executable, "-c", DOC_SCRIPT, p, str(DOC_CHARS)], capture_output=True, timeout=DOC_SECONDS,
                               stdin=subprocess.DEVNULL, cwd=os.path.join(self.root, ".logs"))
        except subprocess.TimeoutExpired:
            raise Bad(f"the document reader gave up after {DOC_SECONDS} seconds")
        if r.returncode != 0:
            last = (r.stderr.decode("utf-8", "replace").strip().splitlines() or ["no detail"])[-1][:200]
            raise Bad("the document reader could not read this file: " + last)
        text = r.stdout.decode("utf-8", "replace")
        return {"text": text[:DOC_CHARS], "truncated": len(text) > DOC_CHARS, "reader": "markitdown"}

    def report_html(self, name):
        """A printable case report: what was done, the checks, and every file the examiner tagged or noted.
        Built from the manifest, case.json and the notes log only. No model writes any of it."""
        if self.state(name) != "done":
            raise Bad("the case is not finished")
        c, rows, notes = self.case_json(name), self.rows(name), self.notes(name)
        e = lambda v: html.escape(str(v if v is not None else ""))
        kept = [m for m in rows if m["status"] == "kept"]
        gather = c.get("mode") == "collect"
        facts = [("Case", name), ("Job", "Gathered existing files by kind" if gather else "Recovered deleted and lost files"), ("Source", c.get("source")),
                 ("Started (UTC)", c.get("started")), ("Finished (UTC)", c.get("finished"))]
        if gather:
            facts += [("Kinds", ", ".join(c.get("kinds", []))), ("Source mount", f"{c.get('mount')} ({c.get('mount_state') or 'state unknown'})")]
        else:
            facts += [("Image worked on", c.get("image")), ("Image SHA-256 before", c.get("image_sha256_before")), ("Image SHA-256 after", c.get("image_sha256_after")),
                      ("Engine", c.get("recoverx_version"))]
        entries, head, lproblems, _ = recsort.ledger_check(os.path.join(self.dir(name), "case"))
        facts += [("Custody ledger", "none (case made before the ledger existed)" if entries is None else
                   f"{entries} entries, chain {'BROKEN: ' + lproblems[0] if lproblems else 'intact'}; head {head}")]
        facts += [("Files kept", len(kept)), ("Duplicates listed", sum(m["status"] == "duplicate" for m in rows)), ("Report made (UTC)", utc())]
        by = {}
        for m in kept:
            by[(m["category"], m["type"])] = by.get((m["category"], m["type"]), 0) + 1
        marked = [(m, notes[m["sha256"]]) for m in kept if m["sha256"] in notes and (notes[m["sha256"]].get("tag") or notes[m["sha256"]].get("note"))]
        weak = [m for m in kept if m["hash_check"] != "pass" or m["source_check"] == "fail" or m["structure"] in ("truncated", "damaged")]
        row = lambda cells, tag="td": "<tr>" + "".join(f"<{tag}>{e(x)}</{tag}>" for x in cells) + "</tr>"
        parts = ["<!doctype html><html lang=en><meta charset=utf-8><title>Case report: " + e(name) + "</title><style>"
                 "body{font:13px/1.45 system-ui,sans-serif;color:#111;max-width:980px;margin:24px auto;padding:0 16px}h1{font-size:20px}h2{font-size:15px;margin-top:26px;border-bottom:1px solid #999}"
                 "table{border-collapse:collapse;width:100%}td,th{border:1px solid #bbb;padding:4px 7px;text-align:left;vertical-align:top;overflow-wrap:anywhere}th{background:#eee}"
                 ".m{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:11px}.note{white-space:pre-wrap}@media print{body{margin:0}h2{break-after:avoid}tr{break-inside:avoid}}"
                 "</style><h1>Case report: " + e(name) + "</h1>",
                 "<table>" + "".join(f"<tr><th style='width:210px'>{e(k)}</th><td class=m>{e(v)}</td></tr>" for k, v in facts) + "</table>",
                 "<h2>Checks</h2><table>" + row(["Check", "Result", "Detail"], "th") + "".join(row(x) for x in c.get("checks", [])) + "</table>",
                 "<h2>Files kept, by kind and content type</h2><table>" + row(["Kind", "Content type", "Files"], "th") + "".join(row([k[0], k[1], n]) for k, n in sorted(by.items())) + "</table>",
                 f"<h2>Files tagged or noted by the examiner ({len(marked)})</h2>"]
        if marked:
            parts.append("<table>" + row(["File", "SHA-256", "Tag", "Note", "Noted (UTC)", "Hash / source / structure"], "th") + "".join(
                f"<tr><td>{e(m['sorted_path'])}</td><td class=m>{e(m['sha256'])}</td><td style='white-space:nowrap'>{e(n.get('tag'))}</td><td class=note>{e(n.get('note'))}</td><td>{e(n.get('time'))}</td>"
                f"<td>{e(m['hash_check'])} / {e(m['source_check'])} / {e(m['structure'])}</td></tr>" for m, n in marked) + "</table>")
        else:
            parts.append("<p>None.</p>")
        gaps, gp = [], os.path.join(self.dir(name), "gaps.csv")
        if os.path.isfile(gp):
            with open(gp, newline="") as f:
                gaps = list(csv.DictReader(f))
        if gather:
            parts.append("<h2>Gaps</h2><p>Not recorded for a gathered case: gathering copies files that still exist; see the checks above for files that could not be read.</p>")
        elif not os.path.isfile(gp):
            parts.append("<h2>Gaps</h2><p>Not recorded: this case was made before the gap register existed.</p>")
        else:
            parts.append(f"<h2>Gaps: what is missing or weak ({len(gaps)})</h2>" + ("<table>" + row(["State", "What", "File", "Reason", "Evidence"], "th") + "".join(
                row([g["state"], g["what"], g["sorted_path"] or g["original_path"] or g["extents"], g["reason"], g["evidence"]]) for g in gaps[:500]) + "</table>"
                + ("<p>First 500 shown; all rows are in gaps.csv.</p>" if len(gaps) > 500 else "") if gaps else "<p>None recorded.</p>"))
        parts.append(f"<h2>Files with a failed check ({len(weak)})</h2>" + ("<table>" + row(["File", "Hash", "Source", "Structure", "Notes from the run"], "th") + "".join(
            row([m["sorted_path"], m["hash_check"], m["source_check"], m["structure"], m["notes"]]) for m in weak[:500]) + "</table>" if weak else "<p>None.</p>"))
        parts.append("<p>Every file, with its hash and where it came from, is in <span class=m>manifest.csv</span> in the case folder. "
                     "This report was assembled from that manifest, the case record and the examiner's notes; no part of it was written by an AI model.</p></html>")
        return "".join(parts)

    def verify(self, name):
        if self.state(name) != "done":
            raise Bad("the case is not finished")
        p = subprocess.run([sys.executable, RECSORT, "--verify", self.dir(name)], capture_output=True, text=True)
        return {"ok": p.returncode == 0, "lines": (p.stdout + p.stderr).splitlines()[-200:]}


def make_handler(cases, token, port):
    hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}

    class H(BaseHTTPRequestHandler):
        server_version = "hailstorm"

        def log_message(self, *a):
            pass

        def send(self, code, body, ctype="application/json", extra=()):
            if not isinstance(body, bytes):
                body = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            for k, v in extra:
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def guard(self, q):
            if self.headers.get("Host") not in hosts:
                raise Bad("this app answers only on its own local address")
            if not secrets.compare_digest(self.headers.get("X-Token") or (q.get("t") or [""])[0], token):
                raise Bad("missing or wrong session token")

        def handle_one(self, fn):
            try:
                fn()
            except Bad as e:
                self.send(400, {"error": str(e)})
            except FileNotFoundError:
                self.send(404, {"error": "not found"})
            except (BrokenPipeError, ConnectionResetError):
                pass

        def do_GET(self):
            self.handle_one(self.get)

        def do_POST(self):
            self.handle_one(self.post)

        def get(self):
            u = urlparse(self.path)
            q = parse_qs(u.query)
            one = lambda k: (q.get(k) or [""])[0]
            if u.path == "/":
                if self.headers.get("Host") not in hosts:
                    raise Bad("this app answers only on its own local address")
                if one("t") != token:
                    return self.send(403, b"Open the address printed in the terminal; it carries this session's key.", "text/plain; charset=utf-8")
                csp = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'"
                return self.send(200, PAGE.encode(), "text/html; charset=utf-8", [("Content-Security-Policy", csp)])
            self.guard(q)
            if u.path == "/api/cases":
                return self.send(200, {"cases": cases.list(), "root": cases.root})
            if u.path == "/api/case":
                name, st = one("name"), cases.state(one("name"))
                out = {"name": name, "state": st, "log": cases.log_tail(name), "progress": cases.progress(name)}
                if st == "done":
                    out.update(case=cases.case_json(name), rows=cases.rows(name), notes=cases.notes(name), tags=TAGS,
                               kindNames={k: v[1] for k, v in gather.KINDS.items()})
                return self.send(200, out)
            if u.path == "/api/drives":
                return self.send(200, drives())
            if u.path == "/api/browse":
                return self.send(200, browse(one("path")))
            if u.path == "/api/options":
                return self.send(200, {"kinds": {k: [v[0], v[1], " ".join(v[2])] for k, v in gather.KINDS.items()}, "presets": gather.PRESETS,
                                       "home": os.path.expanduser("~")})
            if u.path == "/api/preview":
                return self.send(200, cases.preview(one("name"), one("i")))
            if u.path == "/report":
                return self.send(200, cases.report_html(one("name")).encode(), "text/html; charset=utf-8",
                                 [("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")])
            if u.path == "/api/doctext":
                return self.send(200, cases.doc_text(one("name"), one("i")))
            if u.path == "/file":
                p, m = cases.file_of(one("name"), one("i"))
                with open(p, "rb") as f:
                    data = f.read() if os.path.getsize(p) <= 256 << 20 else None
                if data is None:
                    raise Bad("file is over 256 MB; open it from the case folder")
                safe = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(p))[:120] or "file"
                lock = [("Content-Security-Policy", "default-src 'none'; sandbox")]
                if one("show") == "1" and m["type"] in PICTURES:
                    return self.send(200, data, PICTURES[m["type"]], lock)
                return self.send(200, data, "application/octet-stream", lock + [("Content-Disposition", f'attachment; filename="{safe}"')])
            self.send(404, {"error": "not found"})

        def post(self):
            u = urlparse(self.path)
            self.guard({})
            if self.headers.get("Content-Type", "").split(";")[0] != "application/json":
                raise Bad("requests must be JSON")
            n = int(self.headers.get("Content-Length") or 0)
            if n > 1 << 16:
                raise Bad("request too large")
            try:
                b = json.loads(self.rfile.read(n) or b"{}")
            except ValueError:
                raise Bad("request is not valid JSON")
            if not isinstance(b, dict):
                raise Bad("request must be a JSON object")
            if u.path == "/api/cases":
                src = cases.start(b.get("name"), b.get("source"), bool(b.get("force_image")), b.get("mode", "recover"), b.get("kinds", []), b.get("custom", ""))
                return self.send(200, {"started": b.get("name"), "source": src})
            if u.path == "/api/note":
                return self.send(200, cases.add_note(b.get("name"), b.get("i"), b.get("tag", ""), b.get("note", "")))
            if u.path == "/api/verify":
                return self.send(200, cases.verify(b.get("name")))
            self.send(404, {"error": "not found"})

    return H


def serve(cases_dir, port, rx):
    token = secrets.token_urlsafe(24)
    cases = Cases(cases_dir, rx)
    srv = ThreadingHTTPServer(("127.0.0.1", port), None)
    srv.RequestHandlerClass = make_handler(cases, token, srv.server_address[1])
    return srv, f"http://127.0.0.1:{srv.server_address[1]}/?t={token}", token


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cases", default=os.path.expanduser("~/hailstorm-cases"), help="folder that holds the cases")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--recoverx", default=os.path.join(HERE, "..", "recoverx", "bin", "recoverx-linux-x86_64"))
    ap.add_argument("--no-open", action="store_true")
    a = ap.parse_args()
    srv, url, _ = serve(a.cases, a.port, os.path.abspath(a.recoverx))
    print(f"Hailstorm is running. Cases folder: {os.path.realpath(a.cases)}\nOpen: {url}\nCtrl-C to stop.")
    if not a.no_open:
        threading.Timer(0.3, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")


with open(os.path.join(HERE, "app.html"), encoding="utf-8") as _f:
    PAGE = _f.read()

if __name__ == "__main__":
    main()
