"""Acceptance tests for the Hailstorm app (docs/sdd-app/spec.md, B1-B9).

Starts the real server on a free port against the hand-built FAT16 image from
test_recsort and talks to it over HTTP, as a browser would."""
import csv, hashlib, http.client, importlib.util, json, os, pathlib, socket, subprocess, sys, threading, time

import pytest

HERE = pathlib.Path(__file__).resolve().parent
RX = os.environ.get("RECOVERX") or str(HERE.parent.parent / "recoverx" / "bin" / "recoverx-linux-x86_64")


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


fixture_mod = load("recsort_fixture", HERE / "test_recsort.py")
app = load("hailstorm_app", HERE.parent / "app.py")


def tree_hash(root):
    h = hashlib.sha256()
    for p in sorted(pathlib.Path(root).rglob("*")):
        if p.is_file():
            h.update(str(p.relative_to(root)).encode() + b"\0" + hashlib.sha256(p.read_bytes()).digest())
    return h.hexdigest()


class Client:
    def __init__(self, port, token):
        self.port, self.token = port, token

    def call(self, method, path, body=None, token=True, host=None, ctype="application/json"):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
        headers = {"Host": host or f"127.0.0.1:{self.port}"}
        if token:
            headers["X-Token"] = self.token if token is True else token
        data = None
        if body is not None:
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            headers["Content-Type"] = ctype
        c.request(method, path, data, headers)
        r = c.getresponse()
        raw = r.read()
        c.close()
        return r.status, dict(r.getheaders()), raw

    def json(self, method, path, body=None, **kw):
        s, h, raw = self.call(method, path, body, **kw)
        return s, json.loads(raw)


@pytest.fixture(scope="module")
def env(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("app")
    img = tmp / "drive.img"
    truth = fixture_mod.build_image(img, tmp)
    cases = tmp / "cases"
    srv, url, token = app.serve(str(cases), 0, RX)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    cl = Client(srv.server_address[1], token)
    s, j = cl.json("POST", "/api/cases", {"name": "case-a", "source": str(img)})
    assert s == 200, j
    for _ in range(200):
        s, j = cl.json("GET", "/api/case?name=case-a")
        if j["state"] != "running":
            break
        time.sleep(0.1)
    yield dict(tmp=tmp, img=img, truth=truth, cases=cases, cl=cl, srv=srv, url=url, case=j)
    srv.shutdown()


def test_b1_local_only_token_and_host(env):
    cl, srv = env["cl"], env["srv"]
    assert srv.server_address[0] == "127.0.0.1"
    assert cl.call("GET", "/api/cases", token=False)[0] == 400
    assert cl.call("GET", "/api/cases", token="wrong")[0] == 400
    assert cl.call("GET", "/api/cases", host="evil.example:80")[0] == 400
    assert cl.call("GET", "/", token=False, host="evil.example")[0] == 400
    assert cl.call("GET", "/", token=False)[0] == 403                       # page itself needs the key in the address
    s, h, raw = cl.call("GET", "/?t=" + cl.token, token=False)
    assert s == 200 and b"<title>Hailstorm</title>" in raw and "default-src 'none'" in h["Content-Security-Policy"]
    assert cl.call("POST", "/api/note", {"name": "case-a", "i": 0}, token=False)[0] == 400
    assert cl.call("POST", "/api/note", b"name=case-a", ctype="application/x-www-form-urlencoded")[0] == 400


def test_b2_same_result_as_command_line(env):
    assert env["case"]["state"] == "done", env["case"]
    out = env["tmp"] / "cli"
    p = subprocess.run([sys.executable, str(HERE.parent / "recsort.py"), str(env["img"]), str(out), "--recoverx", RX], capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    key = lambda rows: sorted((m["status"], m["sha256"], m["sorted_path"], m["extents"], m["hash_check"], m["source_check"], m["structure"]) for m in rows)
    assert key(env["case"]["rows"]) == key(csv.DictReader(open(out / "manifest.csv", newline="")))


def test_b3_case_view_is_complete(env):
    j = env["case"]
    on_disk = list(csv.DictReader(open(env["cases"] / "case-a" / "manifest.csv", newline="")))
    assert j["rows"] == on_disk and len(on_disk) > 0
    assert j["case"]["image_sha256_before"] == j["case"]["image_sha256_after"] == hashlib.sha256(env["img"].read_bytes()).hexdigest()
    assert all(r in ("pass", "fail", "not checked") for _, r, _ in j["case"]["checks"])
    s, lst = env["cl"].json("GET", "/api/cases")
    assert [c["name"] for c in lst["cases"]] == ["case-a"] and lst["cases"][0]["kept"] == sum(m["status"] == "kept" for m in on_disk)


def rows_by_type(env):
    return {m["type"]: i for i, m in enumerate(env["case"]["rows"]) if m["status"] == "kept"}


def test_b4_preview_is_data_never_content(env):
    cl, idx = env["cl"], rows_by_type(env)
    s, p = cl.json("GET", f"/api/preview?name=case-a&i={idx['python']}")
    assert s == 200 and p["kind"] == "text" and "import" in p["text"] and p["hex"][0].startswith("00000000  ")
    s, p = cl.json("GET", f"/api/preview?name=case-a&i={idx['gguf']}")
    assert p["kind"] == "hex" and "text" not in p and "47 47 55 46" in p["hex"][0]
    s, p = cl.json("GET", f"/api/preview?name=case-a&i={idx['png']}")
    assert p["kind"] == "picture"
    s, h, raw = cl.call("GET", f"/file?show=1&name=case-a&i={idx['png']}")
    assert s == 200 and h["Content-Type"] == "image/png" and raw[:4] == b"\x89PNG"
    for t in ("python", "pdf", "zip", "markdown"):      # anything that is not a listed picture type is a download, whatever is asked
        s, h, raw = cl.call("GET", f"/file?show=1&name=case-a&i={idx[t]}")
        assert s == 200 and h["Content-Type"] == "application/octet-stream" and h["Content-Disposition"].startswith("attachment"), t
    for path in (f"/file?name=case-a&i={idx['png']}", f"/api/preview?name=case-a&i={idx['png']}", "/api/cases"):
        s, h, _ = cl.call("GET", path)
        assert h["X-Content-Type-Options"] == "nosniff", path
    assert "sandbox" in cl.call("GET", f"/file?name=case-a&i={idx['python']}")[1]["Content-Security-Policy"]
    page = (HERE.parent / "app.html").read_text()
    assert "innerHTML" not in page and "insertAdjacentHTML" not in page and "document.write" not in page


def test_b5_files_only_by_case_and_row(env):
    cl = env["cl"]
    n = len(env["case"]["rows"])
    tricks = ("name=../case-a&i=0", "name=case-a/../../etc&i=0", "name=.logs&i=0", "name=case-a&i=-1", f"name=case-a&i={n}", "name=case-a&i=../../x",
              "name=%2e%2e&i=0", "name=nope&i=0", "name=case-a%00&i=0", "name=&i=0", "i=0")
    for q in tricks:
        for path in ("/file?", "/api/preview?"):
            s, _, raw = cl.call("GET", path + q)
            assert s in (400, 404), (path, q, s, raw[:80])
    # an extra parameter naming another path is ignored: the row's own file comes back, nothing else
    s, _, raw = cl.call("GET", "/file?name=case-a&i=0&path=/etc/passwd")
    assert s in (200, 400) and b"root:" not in raw


def test_b7_notes_append_only(env):
    cl, i = env["cl"], rows_by_type(env)["pdf"]
    f = env["cases"] / "case-a" / "case" / "notes.jsonl"
    s, a = cl.json("POST", "/api/note", {"name": "case-a", "i": i, "tag": "relevant", "note": "first look"})
    assert s == 200 and a["time"].endswith("Z")
    s, b = cl.json("POST", "/api/note", {"name": "case-a", "i": i, "tag": "follow up", "note": "second <b>look</b>"})
    lines = [json.loads(x) for x in f.read_text().splitlines()]
    assert [x["note"] for x in lines] == ["first look", "second <b>look</b>"]
    s, j = cl.json("GET", "/api/case?name=case-a")
    assert j["notes"][lines[0]["sha256"]]["tag"] == "follow up"
    assert cl.json("POST", "/api/note", {"name": "case-a", "i": i, "tag": "made up", "note": ""})[0] == 400
    assert cl.json("POST", "/api/note", {"name": "case-a", "i": i, "tag": "", "note": "x" * 4001})[0] == 400
    assert len(f.read_text().splitlines()) == 2


def test_b6_evidence_untouched_by_a_session(env):
    cl, d = env["cl"], env["cases"] / "case-a"
    before = (tree_hash(d / "sorted"), tree_hash(d / "raw"), hashlib.sha256(env["img"].read_bytes()).hexdigest(), (d / "manifest.csv").read_bytes())
    for i in range(len(env["case"]["rows"])):
        cl.call("GET", f"/api/preview?name=case-a&i={i}")
        cl.call("GET", f"/file?name=case-a&i={i}")
    cl.json("POST", "/api/note", {"name": "case-a", "i": 0, "tag": "relevant", "note": "n"})
    s, v = cl.json("POST", "/api/verify", {"name": "case-a"})
    assert s == 200 and v["ok"], v
    after = (tree_hash(d / "sorted"), tree_hash(d / "raw"), hashlib.sha256(env["img"].read_bytes()).hexdigest(), (d / "manifest.csv").read_bytes())
    assert before == after


def test_b9_bad_input_refused(env):
    cl, img = env["cl"], str(env["img"])
    bad = [({"name": "../x", "source": img}, "names"), ({"name": "a/b", "source": img}, "names"), ({"name": "", "source": img}, "names"),
           ({"name": "case-a", "source": img}, "already exists"), ({"name": "new1", "source": "/no/such/file"}, "does not exist"),
           ({"name": "new2", "source": str(env["tmp"])}, "folder"), ({"name": "new3", "source": ""}, "path"), ({"name": "new4"}, "path"), ({"name": 7, "source": img}, "names")]
    for body, word in bad:
        s, j = cl.json("POST", "/api/cases", body)
        assert s == 400 and word in j["error"], (body, j)
    assert sorted(p.name for p in env["cases"].iterdir() if not p.name.startswith(".")) == ["case-a"]
    assert cl.call("POST", "/api/cases", b"{not json")[0] == 400
    assert cl.call("POST", "/api/cases", b"[1]")[0] == 400


def test_b8_verify_names_a_changed_file(env):   # last: it damages a copy of the case
    import shutil
    cl = env["cl"]
    shutil.copytree(env["cases"] / "case-a", env["cases"] / "case-b")
    s, v = cl.json("POST", "/api/verify", {"name": "case-b"})
    assert s == 200 and v["ok"]
    m = next(m for m in env["case"]["rows"] if m["status"] == "kept")
    victim = env["cases"] / "case-b" / m["sorted_path"]
    b = bytearray(victim.read_bytes())
    b[0] ^= 0xFF
    victim.write_bytes(bytes(b))
    s, v = cl.json("POST", "/api/verify", {"name": "case-b"})
    cli = subprocess.run([sys.executable, str(HERE.parent / "recsort.py"), "--verify", str(env["cases"] / "case-b")], capture_output=True, text=True)
    assert s == 200 and not v["ok"] and cli.returncode == 1
    assert any(m["sorted_path"] in line for line in v["lines"]) and m["sorted_path"] in cli.stdout
