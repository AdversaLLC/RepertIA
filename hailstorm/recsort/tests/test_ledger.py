"""Custody ledger (docs/specs/004-custody-ledger/spec.md, L1-L6)."""
import hashlib, importlib.util, json, os, pathlib, shutil, subprocess, sys, threading, time

import pytest

HERE = pathlib.Path(__file__).resolve().parent
RX = os.environ.get("RECOVERX") or str(HERE.parent.parent / "recoverx" / "bin" / "recoverx-linux-x86_64")
RECSORT = str(HERE.parent / "recsort.py")


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


rs = load("recsort_ledger", RECSORT)


def verify(d):
    p = subprocess.run([sys.executable, RECSORT, "--verify", str(d)], capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


@pytest.fixture(scope="module")
def env(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("ledger")
    fx = load("fx_ledger", HERE / "test_recsort.py")
    img = tmp / "drive.img"
    fx.build_image(img, tmp)
    src = tmp / "docs"
    src.mkdir()
    (src / "a.txt").write_text("alpha\n")
    (src / "b.md").write_text("# beta\n")
    app = load("app_ledger", HERE.parent / "app.py")
    srv, url, token = app.serve(str(tmp / "cases"), 0, RX)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    cl = load("app_tests_l", HERE / "test_app.py").Client(srv.server_address[1], token)
    assert cl.json("POST", "/api/cases", {"name": "rec", "source": str(img)})[0] == 200
    assert cl.json("POST", "/api/cases", {"name": "docs", "source": str(src), "mode": "collect", "kinds": ["txt", "md"]})[0] == 200
    for n in ("rec", "docs"):
        for _ in range(300):
            if cl.json("GET", "/api/case?name=" + n)[1]["state"] != "running":
                break
            time.sleep(0.05)
    yield dict(tmp=tmp, cl=cl, cases=tmp / "cases")
    srv.shutdown()


def copy(env, name, tmp_path):
    d = tmp_path / name
    shutil.copytree(env["cases"] / name, d, symlinks=True)
    return d


@pytest.mark.parametrize("name", ["rec", "docs"])
def test_l1_chain_and_seal(env, name):
    d = env["cases"] / name
    n, head, problems, seal = rs.ledger_check(str(d / "case"))
    assert n >= 3 and problems == [] and len(head) == 64
    assert seal == hashlib.sha256((d / "manifest.csv").read_bytes()).hexdigest()
    audit = (d / "case" / "audit.log").read_text().splitlines()
    assert n >= len(audit)                                   # every audit line has a ledger entry (the seal is extra)


def test_l2_edit_remove_reorder(env, tmp_path):
    for i, damage in enumerate(("edit", "remove", "reorder")):
        d = copy(env, "rec", tmp_path / str(i))
        f = d / "case" / "custody.jsonl"
        lines = f.read_text().splitlines()
        if damage == "edit":
            e = json.loads(lines[1]); e["text"] += " "; lines[1] = json.dumps(e)
        elif damage == "remove":
            del lines[1]
        else:
            lines[1], lines[2] = lines[2], lines[1]
        f.write_text("\n".join(lines) + "\n")
        rc, out = verify(d)
        assert rc == 1 and "FAIL custody ledger: entry 2 " in out, (damage, out)


def test_l3_manifest_edit(env, tmp_path):
    d = copy(env, "docs", tmp_path)
    rc, out = verify(d)
    assert rc == 0 and "custody ledger:" in out and "FAIL" not in out
    m = d / "manifest.csv"
    m.write_text(m.read_text().replace("a.txt", "z.txt", 1) if "a.txt" in m.read_text() else m.read_text() + "\n")
    rc, out = verify(d)
    assert rc == 1 and "FAIL manifest.csv: differs from the SHA-256 sealed" in out


def test_l4_note_entry(env):
    cl = env["cl"]
    rows = cl.json("GET", "/api/case?name=rec")[1]["rows"]
    i = next(i for i, r in enumerate(rows) if r["status"] == "kept")
    case = env["cases"] / "rec" / "case"
    before = rs.ledger_check(str(case))[0]
    assert cl.json("POST", "/api/note", {"name": "rec", "i": i, "tag": "relevant", "note": "seen by examiner"})[0] == 200
    n, _, problems, _ = rs.ledger_check(str(case))
    last = json.loads((case / "custody.jsonl").read_text().splitlines()[-1])
    assert n == before + 1 and problems == [] and last["kind"] == "examiner-note"
    assert rows[i]["sha256"] in last["text"] and hashlib.sha256(b"seen by examiner").hexdigest() in last["text"] and "seen by examiner" not in last["text"]
    assert verify(env["cases"] / "rec")[0] == 0              # notes and verify entries after the seal do not break it


def test_l5_case_without_ledger(env, tmp_path):
    d = copy(env, "docs", tmp_path)
    (d / "case" / "custody.jsonl").unlink()
    n, head, problems, seal = rs.ledger_check(str(d / "case"))
    assert n is None
    # verify itself starts a ledger for its own entries, so check the message from a state with none
    rc, out = verify(d)
    assert rc == 0 and "custody ledger: not checked" in out


def test_l6_report_shows_head(env):
    s, _, raw = env["cl"].call("GET", "/report?name=docs")
    n, head, _, _ = rs.ledger_check(str(env["cases"] / "docs" / "case"))
    page = raw.decode()
    assert s == 200 and head in page and f"{n} entries, chain intact" in page


def test_truncated_tail_is_the_stated_limit(env, tmp_path):
    """Cutting whole entries off the end still chains: the ledger alone cannot show it. The seal check catches it only if the seal is cut too."""
    d = copy(env, "docs", tmp_path)
    f = d / "case" / "custody.jsonl"
    lines = f.read_text().splitlines()
    seal_at = max(i for i, l in enumerate(lines) if json.loads(l)["kind"] == "seal")
    f.write_text("\n".join(lines[:seal_at]) + "\n")
    rc, out = verify(d)
    assert rc == 1 and "no seal entry" in out
