"""Tests for find_docs.py.   Run:  python3 -m unittest -v test_find_docs"""
import csv
import io
import json
import os
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import zipfile

import find_docs
from test_find_py import snapshot


class FindDocsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        t = self.tmp.name
        self.src, self.dest = os.path.join(t, "src"), os.path.join(t, "dest")
        for folder in ("projA", "projB", "export1", "node_modules/pkg"):
            os.makedirs(os.path.join(self.src, folder))
        self.write("projA/notes.md", b"v1")
        self.write("projB/notes.md", b"v2")
        self.write("projA/plan.txt", b"t")
        self.write("projA/report.docx", b"d")
        self.write("projA/old.doc", b"d")
        self.write("projA/sums.xlsx", b"x")
        self.write("projA/deck.pptx", b"p")
        self.write("export1/conversations.json", b'[{"uuid": "1", "chat_messages": []}]')
        self.write("projA/renamed-chat.json", b'[{"name": "x", "chat_messages": []}]')
        self.write("projA/gpt.json", b'[{"title": "x", "mapping": {}}]')
        self.write("node_modules/pkg/package.json", b'{"name": "pkg"}')
        self.write("projA/page.html", b"<html></html>")
        self.write("export1/chat.html", b"<html></html>")
        with zipfile.ZipFile(os.path.join(self.src, "projB/data-batch-0000.zip"), "w") as z:
            z.writestr("conversations.json", "[]")
        with zipfile.ZipFile(os.path.join(self.src, "projB/photos.zip"), "w") as z:
            z.writestr("a.jpg", "x")

    def write(self, rel, data):
        with open(os.path.join(self.src, rel), "wb") as fh:
            fh.write(data)

    def saved(self, kind, **kw):
        r = find_docs.collect(self.src, self.dest, kind, **kw)
        with zipfile.ZipFile(r["output"]) as z:
            rows = list(csv.DictReader(io.StringIO(z.read("manifest.csv").decode())))
            names = set(z.namelist())
        return r, rows, names

    def test_one_kind_at_a_time_and_nothing_else(self):
        self.assertEqual(self.saved("md")[2], {"notes.md", "notes__projB.md", "manifest.csv"})
        self.assertEqual(self.saved("txt")[2], {"plan.txt", "manifest.csv"})
        self.assertEqual(self.saved("word")[2], {"old.doc", "report.docx", "manifest.csv"})
        self.assertEqual(self.saved("excel")[2], {"sums.xlsx", "manifest.csv"})
        self.assertEqual(self.saved("powerpoint")[2], {"deck.pptx", "manifest.csv"})

    def test_common_kinds_each_find_only_their_own(self):
        for rel in ("a.pdf", "m.eml", "s.js", "d.sqlite", "w.gguf", "p.JPG",
                    "v.mp4", "t.mp3", "i.iso", "x.log", "y.cfg", "page2.csv"):
            self.write("projA/" + rel, b"1")
        expect = {"pdf": {"a.pdf"}, "email": {"m.eml"}, "code": {"s.js"},
                  "db": {"d.sqlite"}, "models": {"w.gguf"}, "pictures": {"p.JPG"},
                  "video": {"v.mp4"}, "audio": {"t.mp3"}, "images": {"i.iso"}}
        for kind, names in expect.items():
            self.assertEqual(self.saved(kind)[2] - {"manifest.csv"}, names, kind)
        self.assertIn("page2.csv", self.saved("data")[2])

    def test_your_own_extensions(self):
        self.write("projA/x.log", b"1")
        self.write("projA/y.CFG", b"1")
        _, _, names = self.saved("custom", custom_exts=["log", " .cfg"])
        self.assertEqual(names, {"x.log", "y.CFG", "manifest.csv"})
        with self.assertRaises(ValueError):
            find_docs.collect(self.src, self.dest, "custom")

    def test_archive_is_named_after_first_py_inside(self):
        with zipfile.ZipFile(os.path.join(self.src, "projA/backup.zip"), "w") as z:
            z.writestr("tool/scanner.py", "print(1)")
        names = self.saved("archives")[2]
        self.assertIn("scanner__backup.zip", names)
        self.assertIn("photos.zip", names)

    def test_versions_of_one_document_sort_together(self):
        _, rows, _ = self.saved("md")
        self.assertEqual(sorted(r["saved_as"] for r in rows), ["notes.md", "notes__projB.md"])
        back = {r["saved_as"]: r["original_path"] for r in rows}
        self.assertTrue(back["notes__projB.md"].endswith("projB/notes.md"))

    def test_chat_exports_found_by_name_content_and_zip_but_not_other_json(self):
        _, rows, names = self.saved("exports")
        self.assertEqual(names - {"manifest.csv"}, {
            "conversations.json",        # by its name
            "chat.html",                 # by its name
            "renamed-chat.json",         # Claude export by content
            "gpt.json",                  # ChatGPT export by content
            "data-batch-0000.zip",       # zip that holds conversations.json
        })
        self.assertFalse(any("package.json" in r["original_path"] for r in rows))

    def test_source_is_untouched_for_every_kind(self):
        before = snapshot(self.src)
        for kind in find_docs.KINDS:
            find_docs.collect(self.src, self.dest, kind, custom_exts=["md", "zip"])
            find_docs.collect(self.src, self.dest, kind, mode="copy",
                              custom_exts=["md", "zip"])
        self.assertEqual(before, snapshot(self.src))

    def test_progress_events_reach_100_percent(self):
        events = []
        find_docs.collect(self.src, self.dest, "md", on_event=events.append)
        self.assertEqual(events[0]["phase"], "search")
        last = events[-1]
        self.assertEqual((last["phase"], last["bytes"], last["files"], last["of"]),
                         ("copy", last["total"], 2, 2))

    def test_stop_ends_the_run_and_says_so(self):
        seen = []
        r = find_docs.collect(self.src, self.dest, "md",
                              on_event=seen.append,
                              should_stop=lambda: any(e["phase"] == "copy" for e in seen))
        self.assertTrue(r["stopped"])
        self.assertEqual(r["saved"], 1)

    def test_bad_input_is_refused_before_anything_is_written(self):
        with self.assertRaises(ValueError):
            find_docs.collect(self.src, self.dest, "nope")
        with self.assertRaises(FileNotFoundError):
            find_docs.collect(os.path.join(self.src, "nope"), self.dest, "md")
        self.assertFalse(os.path.exists(self.dest))


class WindowTest(unittest.TestCase):
    """The local page's server: the key is required, and a job runs end to end."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.src = os.path.join(self.tmp.name, "src")
        os.makedirs(os.path.join(self.src, "sub"))
        with open(os.path.join(self.src, "sub", "a.md"), "w") as fh:
            fh.write("hello")
        self.server, self.address = find_docs.serve({"source": "", "dest": ""})
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.base, self.key = self.address.split("/?t=")

    def call(self, path, body=None, key=None, host=None):
        req = urllib.request.Request(
            self.base + path, data=json.dumps(body).encode() if body is not None else None,
            headers={"X-Key": self.key if key is None else key,
                     **({"Host": host} if host else {})})
        try:
            with urllib.request.urlopen(req) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as err:
            return err.code, json.loads(err.read())

    def test_page_loads_with_the_key_in_the_address(self):
        with urllib.request.urlopen(self.address) as resp:
            html = resp.read().decode()
        self.assertIn("<h1>File finder</h1>", html)
        self.assertNotIn("__TOKEN__", html)

    def test_no_key_wrong_key_or_foreign_host_is_refused(self):
        self.assertEqual(self.call("/api/status", key="")[0], 403)
        self.assertEqual(self.call("/api/status", key="guess")[0], 403)
        self.assertEqual(self.call("/api/status", host="evil.example")[0], 403)
        self.assertEqual(self.call("/api/start", {"kind": "md", "source": self.src,
                                                   "dest": self.tmp.name}, key="guess")[0], 403)
        self.assertEqual(os.listdir(self.tmp.name), ["src"])     # nothing was started

    def test_browse_lists_folders_only(self):
        code, listing = self.call("/api/folders?path=" + self.src)
        self.assertEqual((code, listing["folders"]), (200, ["sub"]))

    def test_a_job_runs_from_start_to_done(self):
        dest = os.path.join(self.tmp.name, "out")
        code, started = self.call("/api/start", {"kind": "md", "source": self.src,
                                                  "dest": dest, "mode": "zip"})
        self.assertEqual((code, started), (200, {"started": True}))
        for _ in range(100):
            state = self.call("/api/status")[1]
            if not state["running"]:
                break
            time.sleep(0.05)
        self.assertEqual((state["phase"], state["saved"], state["found"]), ("done", 1, 1))
        with zipfile.ZipFile(state["output"]) as z:
            self.assertEqual(set(z.namelist()), {"a.md", "manifest.csv"})

    def run_job(self, body):
        self.assertEqual(self.call("/api/start", body)[0], 200)
        for _ in range(200):
            state = self.call("/api/status")[1]
            if not state["running"]:
                return state
            time.sleep(0.05)
        self.fail("job did not finish")

    def test_python_kind_decompiles_through_find_py(self):
        from unittest import mock
        bindir = os.path.join(self.tmp.name, "bin")
        os.makedirs(bindir)
        with open(os.path.join(bindir, "pycdc"), "w") as fh:
            fh.write('#!/bin/sh\necho "x = 1"\n')
        os.chmod(os.path.join(bindir, "pycdc"), 0o755)
        with open(os.path.join(self.src, "sub", "m.pyc"), "wb") as fh:
            fh.write(b"\x00pyc")
        with open(os.path.join(self.src, "sub", "loose.py"), "w") as fh:
            fh.write("print(1)\n")
        with mock.patch.dict(os.environ, {"PATH": bindir + ":/usr/bin:/bin"}), \
                mock.patch.object(find_docs.find_py, "TOOLS_DIR", self.tmp.name + "/none"):
            state = self.run_job({"kind": "python", "source": self.src,
                                  "dest": os.path.join(self.tmp.name, "out")})
        self.assertEqual((state["phase"], state["saved"]), ("done", 2))
        self.assertIn("1 gave code that parses", state["extra"])
        with zipfile.ZipFile(state["output"]) as z:
            self.assertIn("m.decompiled-pycdc.py", z.namelist())
            self.assertIn("loose.py", z.namelist())

    def test_your_own_extensions_through_the_window(self):
        with open(os.path.join(self.src, "sub", "x.log"), "w") as fh:
            fh.write("l")
        state = self.run_job({"kind": "custom", "custom": "log, cfg", "source": self.src,
                              "dest": os.path.join(self.tmp.name, "out")})
        self.assertEqual((state["phase"], state["saved"]), ("done", 1))
        state = self.run_job({"kind": "custom", "custom": "", "source": self.src,
                              "dest": os.path.join(self.tmp.name, "out")})
        self.assertEqual(state["phase"], "error")
        self.assertIn("type the extensions", state["message"])

    def test_missing_fields_and_bad_folder_give_plain_errors(self):
        self.assertEqual(self.call("/api/start", {"kind": "md"})[0], 400)
        self.call("/api/start", {"kind": "md", "source": "/no/such/place",
                                 "dest": self.tmp.name})
        for _ in range(100):
            state = self.call("/api/status")[1]
            if not state["running"]:
                break
            time.sleep(0.05)
        self.assertEqual(state["phase"], "error")
        self.assertIn("does not exist", state["message"])


if __name__ == "__main__":
    unittest.main()
