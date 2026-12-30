"""Tests for suggested names and the document text view (docs/specs/003-names-and-document-text/spec.md, N1-N7)."""
import csv, hashlib, importlib.util, io, json, os, pathlib, struct, subprocess, sys, threading, time, zipfile

import pytest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import naming  # noqa: E402

RX = os.environ.get("RECOVERX") or str(HERE.parent.parent / "recoverx" / "bin" / "recoverx-linux-x86_64")


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def pdf(title_obj):
    return b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n2 0 obj\n<< " + title_obj + b" /Producer (x) >>\nendobj\ntrailer\n<< /Root 1 0 R /Info 2 0 R >>\n%%EOF\n"


def office(member, title, pad=0):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr(member, f"<cp:coreProperties><dc:title>{title}</dc:title></cp:coreProperties>" + " " * pad)
    return b.getvalue()


def gguf(name):
    gs = lambda s: struct.pack("<Q", len(s)) + s
    kv = gs(b"general.architecture") + struct.pack("<I", 8) + gs(b"llama")
    kv += gs(b"tokenizer.tokens") + struct.pack("<IIQ", 9, 8, 3) + b"".join(gs(t) for t in (b"a", b"bb", b"ccc"))
    kv += gs(b"general.file_type") + struct.pack("<II", 4, 7)
    n = 3
    if name is not None:
        kv += gs(b"general.name") + struct.pack("<I", 8) + gs(name)
        n = 4
    return b"GGUF" + struct.pack("<IQQ", 3, 0, n) + kv


def st(meta):
    h = json.dumps({"__metadata__": meta, "w": {"dtype": "U8", "shape": [1], "data_offsets": [0, 1]}}).encode()
    return struct.pack("<Q", len(h)) + h + b"\0"


CASES = [  # (type, ext, bytes, expected name)
    ("pdf", ".pdf", pdf(b"/Title (Quarterly Report 2026)"), "Quarterly Report 2026.pdf"),
    ("pdf", ".pdf", pdf(b"/Title (Costs \\(draft\\) v2)"), "Costs (draft) v2.pdf"),
    ("pdf", ".pdf", pdf(b"/Title <FEFF00480065006C006C006F>"), "Hello.pdf"),
    ("pdf", ".pdf", pdf(b"/Author (nobody)"), ""),
    ("markdown", ".md", b"\n# Lab notebook: week 3\n\ntext\n", "Lab notebook week 3.md"),
    ("markdown", ".md", b"Setext title\n============\n\nbody\n", "Setext title.md"),
    ("markdown", ".md", b"no heading here\njust text\n", ""),
    ("html", ".html", b"<html><head><TITLE>Evidence index</TITLE></head></html>", "Evidence index.html"),
    ("docx", ".docx", office("docProps/core.xml", "Witness statement"), "Witness statement.docx"),
    ("odt", ".odt", office("meta.xml", "Field notes"), "Field notes.odt"),
    ("xlsx", ".xlsx", office("docProps/app.xml", "not a title member"), ""),
    ("gguf", ".gguf", gguf(b"Mistral 7B Instruct v0.3"), "Mistral 7B Instruct v0.3.gguf"),
    ("gguf", ".gguf", gguf(None), ""),
    ("safetensors", ".safetensors", st({"modelspec.title": "My LoRA"}), "My LoRA.safetensors"),
    ("safetensors", ".safetensors", st({"format": "pt"}), ""),
    ("python", ".py", b'#!/usr/bin/env python3\n"""find_py.py - collect every Python file"""\nimport os\n', "find_py.py - collect every Python file.py"),
    ("python", ".py", b"import os\nprint(1)\n", ""),
    ("txt", ".txt", b"# looks like a heading but is plain text\n", ""),
]


@pytest.mark.parametrize("typ,ext,data,want", CASES)
def test_n1_titles(tmp_path, typ, ext, data, want):
    p = tmp_path / ("f" + ext)
    p.write_bytes(data)
    name, basis = naming.suggest(str(p), typ, ext)
    assert name == want and bool(basis) == bool(want)


def test_n2_hostile_titles_become_safe_names(tmp_path):
    for title in ("../../etc/passwd", "a/b\\c", "\x00\x01bell\x07", "-rf --no-preserve-root", ".hidden", "x" * 500, "<script>alert(1)</script>",
                  "name\nwith\nlines", "CON", "..", "   ", "///", "é日本語 ok", "a" + "‮" + "gpj.exe"):
        p = tmp_path / "t.md"
        p.write_text("# " + title + "\n", encoding="utf-8")
        name, _ = naming.suggest(str(p), "markdown", ".md")
        if not name:
            continue
        stem = name[:-3]
        assert name.endswith(".md") and len(stem) <= 80
        assert not any(c in name for c in "/\\\x00\n\r<>|:*?\"‮") and all(c.isprintable() for c in name)
        assert not stem.startswith((".", "-", " ")) and not stem.endswith((".", " "))
    assert naming.suggest(str(p), "markdown", ".md") is not None
    assert naming.clean("///") == "" and naming.clean(None) == "" and naming.clean("..") == ""


def test_n3_bounded_and_quiet_on_damage(tmp_path):
    big = tmp_path / "big.pdf"
    big.write_bytes(b"%PDF-1.4\n" + b"x" * (3 << 20) + b"\n/Title (Too deep) " + b"y" * (3 << 20))     # title beyond both read windows
    assert naming.suggest(str(big), "pdf", ".pdf") == ("", "")
    tail = tmp_path / "tail.pdf"
    tail.write_bytes(b"%PDF-1.4\n" + b"x" * (3 << 20) + b"\n2 0 obj << /Title (Found in the tail) >> endobj\n%%EOF\n")
    assert naming.suggest(str(tail), "pdf", ".pdf")[0] == "Found in the tail.pdf"
    over = tmp_path / "over.docx"
    over.write_bytes(office("docProps/core.xml", "Hidden", pad=(1 << 20) + 10))
    assert naming.suggest(str(over), "docx", ".docx") == ("", "")
    for name, typ, data in (("broken.docx", "docx", b"PK\x03\x04 not a zip at all"), ("cut.pdf", "pdf", b"%PDF-1.4\n/Title (unterminated"),
                            ("cut.gguf", "gguf", gguf(b"Name")[:40]), ("bad.safetensors", "safetensors", struct.pack("<Q", 1 << 60) + b"{}"),
                            ("empty.md", "markdown", b""), ("bin.py", "python", bytes(range(256)) * 10)):
        p = tmp_path / name
        p.write_bytes(data)
        assert naming.suggest(str(p), typ, os.path.splitext(name)[1]) == ("", ""), name
    assert naming.suggest(str(tmp_path / "missing.pdf"), "pdf", ".pdf") == ("", "")


@pytest.fixture(scope="module")
def case(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("naming")
    fx = load("fx_naming", HERE / "test_recsort.py")
    img = tmp / "drive.img"
    fx.build_image(img, tmp)
    app = load("app_naming", HERE.parent / "app.py")
    srv, url, token = app.serve(str(tmp / "cases"), 0, RX)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    cl = load("app_tests_n", HERE / "test_app.py").Client(srv.server_address[1], token)
    # documents to read as text: gathered from a folder, so real .docx and .pdf files go through the app
    src = tmp / "docs"
    src.mkdir()
    made = {}
    try:
        import docx
        d = docx.Document()
        d.add_heading("Witness statement", 1)
        d.add_paragraph("The courier arrived at nine.")
        d.save(src / "statement.docx")
        made["docx"] = "The courier arrived at nine."
    except ImportError:
        pass
    try:
        from reportlab.pdfgen import canvas
        c = canvas.Canvas(str(src / "memo.pdf"))
        c.drawString(72, 720, "Chain of custody memo")
        c.save()
        made["pdf"] = "Chain of custody memo"
    except ImportError:
        pass
    (src / "plain.txt").write_text("just text\n")
    assert cl.json("POST", "/api/cases", {"name": "rec", "source": str(img)})[0] == 200
    assert cl.json("POST", "/api/cases", {"name": "docs", "source": str(src), "mode": "collect", "kinds": ["word", "pdf", "txt"]})[0] == 200
    out = {}
    for n in ("rec", "docs"):
        for _ in range(300):
            j = cl.json("GET", "/api/case?name=" + n)[1]
            if j["state"] != "running":
                break
            time.sleep(0.05)
        out[n] = j
    yield dict(tmp=tmp, cl=cl, app=app, made=made, **out)
    srv.shutdown()


def test_n4_carved_file_gets_its_heading_and_nothing_is_renamed(case):
    rows = case["rec"]["rows"]
    by = {r["sorted_path"]: r for r in rows if r["status"] == "kept"}
    md = [r for r in by.values() if r["method"] == "carve" and r["type"] == "markdown"]
    assert len(md) == 1 and md[0]["suggested_name"] == "Lost heading.md" and "first Markdown heading" in md[0]["notes"]
    assert all(r["suggested_name"] == "" for r in rows if r["method"] != "carve")
    d = case["tmp"] / "cases" / "rec"
    on_disk = sorted(str(p.relative_to(d)) for p in (d / "sorted").rglob("*") if p.is_file())
    assert on_disk == sorted(by) and not any("Lost heading" in p for p in on_disk)
    assert all(os.path.basename(r["sorted_path"])[:12].isdigit() for r in by.values() if r["method"] == "carve")


def test_n5_app_serves_the_suggestion(case):
    assert any(r.get("suggested_name") == "Lost heading.md" for r in case["rec"]["rows"])
    page = (HERE.parent / "app.html").read_text()
    assert "suggested_name" in page and "innerHTML" not in page


def test_n6_document_text(case):
    cl, made = case["cl"], case["made"]
    if not case["app"].doc_reader() or not made:
        pytest.skip("markitdown, python-docx or reportlab is not installed: document text not checked")
    rows = case["docs"]["rows"]
    d = case["tmp"] / "cases" / "docs"
    for typ, phrase in made.items():
        i = next(i for i, r in enumerate(rows) if r["type"] == typ)
        f = d / rows[i]["sorted_path"]
        before = hashlib.sha256(f.read_bytes()).hexdigest()
        s, p = cl.json("GET", f"/api/preview?name=docs&i={i}")
        assert p["doc"] is True
        s, t = cl.json("GET", f"/api/doctext?name=docs&i={i}")
        assert s == 200 and phrase in t["text"] and t["reader"] == "markitdown", (typ, t)
        assert hashlib.sha256(f.read_bytes()).hexdigest() == before == rows[i]["sha256"]
    i = next(i for i, r in enumerate(rows) if r["type"] == "txt")
    assert cl.json("GET", f"/api/preview?name=docs&i={i}")[1]["doc"] is False
    assert cl.json("GET", f"/api/doctext?name=docs&i={i}")[0] == 400
    assert cl.call("GET", "/api/doctext?name=docs&i=0", token=False)[0] == 400
    assert cl.call("GET", "/api/doctext?name=../docs&i=0")[0] == 400


def test_n7_works_without_the_reader(case, monkeypatch):
    monkeypatch.setattr(case["app"], "doc_reader", lambda: False)
    cl = case["cl"]
    rows = case["docs"]["rows"]
    i = next((i for i, r in enumerate(rows) if r["type"] in ("docx", "pdf")), None)
    if i is None:
        pytest.skip("no document fixture could be generated")
    s, p = cl.json("GET", f"/api/preview?name=docs&i={i}")
    assert s == 200 and p["doc"] is False and p["kind"] in ("hex", "text")
    s, e = cl.json("GET", f"/api/doctext?name=docs&i={i}")
    assert s == 400 and "not installed" in e["error"]


def test_r1_case_report(case):
    """Printable case report (idea from ForensicAI's report export; built from the manifest and notes only)."""
    cl = case["cl"]
    rows = case["rec"]["rows"]
    i = next(i for i, r in enumerate(rows) if r["status"] == "kept")
    evil = '<script>alert(1)</script> "quoted" & <img src=x onerror=1>'
    assert cl.json("POST", "/api/note", {"name": "rec", "i": i, "tag": "relevant", "note": evil})[0] == 200
    s, h, raw = cl.call("GET", "/report?name=rec")
    page = raw.decode()
    assert s == 200 and h["Content-Type"].startswith("text/html") and h["Content-Security-Policy"] == "default-src 'none'; style-src 'unsafe-inline'"
    assert "<script" not in page and "<img" not in page and "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert case["rec"]["case"]["image_sha256_before"] in page and rows[i]["sha256"] in page and "Files tagged or noted by the examiner (1)" in page
    assert "no part of it was written by an AI model" in page
    assert cl.call("GET", "/report?name=rec", token=False)[0] == 400 and cl.call("GET", "/report?name=../rec")[0] == 400
    s, _, raw = cl.call("GET", "/report?name=docs")
    assert s == 200 and b"Gathered existing files by kind" in raw
