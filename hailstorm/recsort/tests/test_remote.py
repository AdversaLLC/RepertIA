"""Spec 006 (docs/specs/006-remote-acquisition/spec.md): agent and pull."""
import hashlib, importlib.util, json, os, pathlib, socket, stat, struct, subprocess, sys, threading, time

import pytest

HERE = pathlib.Path(__file__).resolve().parent
REMOTE = str(HERE.parent / "remote.py")
spec = importlib.util.spec_from_file_location("remote_t", REMOTE)
rm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rm)

KEY, OTHER = bytes(range(32)), bytes(range(1, 33))
SIZE = 5 * (1 << 20) + 12345                       # not a multiple of the chunk size


def sha(p):
    return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()


@pytest.fixture()
def src(tmp_path):
    p = tmp_path / "source.img"
    p.write_bytes(os.urandom(SIZE))
    os.chmod(p, 0o444)
    return p


def start(source, key=KEY, allow=("127.0.0.1/32",), log=None):
    srv, s = rm.serve(str(source), key, "127.0.0.1", 0, list(allow), log)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"127.0.0.1:{srv.server_address[1]}"


def keyfile(tmp_path, key=KEY, name="k"):
    p = tmp_path / name
    p.write_text(key.hex() + "\n")
    os.chmod(p, 0o600)
    return p


def cli(*argv, env=None):
    p = subprocess.run([sys.executable, REMOTE, *map(str, argv)], capture_output=True, text=True, env=dict(os.environ, **(env or {})))
    return p.returncode, p.stdout + p.stderr


def test_a1_a5_a10_pull_is_identical_and_source_untouched(src, tmp_path):
    before = (sha(src), src.stat().st_size, src.stat().st_mtime_ns)
    log = tmp_path / "agent.log"
    srv, addr = start(src, log=str(log))
    out = tmp_path / "copy.img"
    rc, text = cli("pull", addr, out, "--key-file", keyfile(tmp_path))
    srv.shutdown()
    assert rc == 0 and "hash check against the agent: pass" in text, text
    assert out.read_bytes() == src.read_bytes()
    rep = json.loads((tmp_path / "copy.img.pull.json").read_text())
    assert rep["sha256"] == rep["agent_sha256"] == before[0] and rep["bad_ranges"] == [] and rep["size"] == SIZE
    assert not (tmp_path / "copy.img.part").exists() and not (tmp_path / "copy.img.map").exists()
    assert (sha(src), src.stat().st_size, src.stat().st_mtime_ns) == before          # A5
    time.sleep(0.2)
    lines = log.read_text().splitlines()                                              # A10
    assert any("connected 127.0.0.1" in l for l in lines) and any(f"{SIZE} bytes served" in l for l in lines)
    assert all(l[:4].isdigit() and l[19] == "Z" for l in lines)
    code = pathlib.Path(REMOTE).read_text()                                           # A5: one open of the source, read-only; no write op
    assert code.count("os.open(path, os.O_RDONLY)") == 1 and '"write"' not in code and "op == \"write\"" not in code


def test_a2_wrong_key_both_ways(src, tmp_path):
    srv, addr = start(src, key=OTHER)                       # an agent that does not hold our key
    rc, text = cli("pull", addr, tmp_path / "x.img", "--key-file", keyfile(tmp_path))
    assert rc == 2 and "does not hold our key" in text and not (tmp_path / "x.img").exists() and not (tmp_path / "x.img.part").exists()
    srv.shutdown()
    log = tmp_path / "a.log"
    srv, addr = start(src, log=str(log))                    # our agent, a client with the wrong key: forge the client side by hand
    h, p = addr.split(":")
    s = socket.create_connection((h, int(p)))
    cn = os.urandom(32)
    rm.send_line(s, {"v": 1, "cn": cn.hex()})
    r = rm.recv_line(s)
    sn = bytes.fromhex(r["sn"])
    assert bytes.fromhex(r["proof"]) == rm.mac(KEY, b"server", cn, sn)                # the real agent proves itself
    rm.send_line(s, {"proof": rm.mac(OTHER, b"client", cn, sn).hex()})
    s.settimeout(5)
    assert s.recv(10) == b""                                                          # closed, nothing served
    time.sleep(0.2)
    assert "client does not hold the key" in log.read_text()
    # the key never crosses the wire, and a recorded handshake cannot be replayed: the agent's nonce is new each time
    s2 = socket.create_connection((h, int(p)))
    rm.send_line(s2, {"v": 1, "cn": cn.hex()})
    r2 = rm.recv_line(s2)
    assert r2["sn"] != r["sn"] and KEY.hex() not in json.dumps(r) + json.dumps(r2)
    s2.close()
    srv.shutdown()


class Pair:
    """Two channels joined in memory, with a hook to damage what travels from a to b."""

    def __init__(self):
        a, b = socket.socketpair()
        cn, sn = os.urandom(32), os.urandom(32)
        self.a = rm.Channel(a, rm.mac(KEY, b"c2s", cn, sn), rm.mac(KEY, b"s2c", cn, sn))
        self.b = rm.Channel(b, rm.mac(KEY, b"s2c", cn, sn), rm.mac(KEY, b"c2s", cn, sn))
        self.sa, self.sb = a, b


def frame(key, seq, payload):
    return struct.pack(">I", len(payload)) + payload + rm.mac(key, struct.pack(">Q", seq), payload)


def test_a3_changed_dropped_replayed_frames():
    p = Pair()
    p.a.send(b"hello")
    assert p.b.recv() == b"hello"
    good = frame(p.a.sk, 1, b"data-one")
    flipped = bytearray(good)
    flipped[6] ^= 1
    p.sa.sendall(bytes(flipped))
    with pytest.raises(rm.Bad, match="integrity"):
        p.b.recv()
    p = Pair()                                              # dropped: frame 0 never arrives, frame 1 does
    p.sa.sendall(frame(p.a.sk, 1, b"second"))
    with pytest.raises(rm.Bad, match="integrity"):
        p.b.recv()
    p = Pair()                                              # replayed: the same valid frame twice
    f0 = frame(p.a.sk, 0, b"once")
    p.sa.sendall(f0 + f0)
    assert p.b.recv() == b"once"
    with pytest.raises(rm.Bad, match="integrity"):
        p.b.recv()
    p = Pair()                                              # a frame from the other direction is not accepted either
    p.sa.sendall(frame(p.a.rk, 0, b"reflected"))
    with pytest.raises(rm.Bad, match="integrity"):
        p.b.recv()
    p = Pair()
    p.sa.sendall(struct.pack(">I", rm.MAX_FRAME + 1))
    with pytest.raises(rm.Bad, match="over the limit"):
        p.b.recv()


def test_a3_tampering_on_the_wire_writes_nothing_unchecked(src, tmp_path):
    """A relay that flips one byte in the first data frame: the pull stops, and what it kept is only verified bytes."""
    srv, addr = start(src)
    h, port = addr.split(":")
    relay = socket.socket()
    relay.bind(("127.0.0.1", 0))
    relay.listen(1)

    def run():
        c, _ = relay.accept()
        u = socket.create_connection((h, int(port)))
        state = {"down": 0}

        def pump(a, b, down):
            try:
                while True:
                    d = a.recv(65536)
                    if not d:
                        break
                    if down:
                        if state["down"] < 3_000_000 <= state["down"] + len(d):      # inside the third megabyte of the stream
                            i = 3_000_000 - state["down"]
                            d = d[:i] + bytes([d[i] ^ 0x40]) + d[i + 1:]
                        state["down"] += len(d)
                    b.sendall(d)
            except OSError:
                pass
            finally:
                for s in (a, b):
                    try:
                        s.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
        threading.Thread(target=pump, args=(c, u, False), daemon=True).start()
        pump(u, c, True)
    threading.Thread(target=run, daemon=True).start()
    out = tmp_path / "t.img"
    rc, text = cli("pull", f"127.0.0.1:{relay.getsockname()[1]}", out, "--key-file", keyfile(tmp_path))
    srv.shutdown()
    assert rc == 1 and "integrity check" in text and not out.exists()
    m = json.loads((tmp_path / "t.img.map").read_text())
    part, orig = (tmp_path / "t.img.part").read_bytes(), src.read_bytes()
    assert m["done"] and all(part[s:e] == orig[s:e] for s, e in m["done"])            # everything recorded as done is right
    covered = sum(e - s for s, e in m["done"])
    assert covered < SIZE and part[covered:] == b"\0" * (SIZE - covered)              # the damaged chunk was not written


def test_a4_allow_list_and_default_listen(src, tmp_path):
    log = tmp_path / "a.log"
    srv, addr = start(src, allow=("10.9.9.0/24",), log=str(log))
    rc, text = cli("pull", addr, tmp_path / "x.img", "--key-file", keyfile(tmp_path))
    srv.shutdown()
    assert rc == 2 and not (tmp_path / "x.img.part").exists()
    assert "address not in --allow" in log.read_text()
    code = pathlib.Path(REMOTE).read_text()
    assert 'default="127.0.0.1:7979"' in code and '["127.0.0.1/32", "::1/128"]' in code


def test_a6_resume_and_wrong_source(src, tmp_path):
    srv, addr = start(src)
    out, kf = tmp_path / "r.img", keyfile(tmp_path)
    rc, text = cli("pull", addr, out, "--key-file", kf, "--stop-after-bytes", 2 << 20)
    assert rc == 1 and "run the same command to resume" in text and not out.exists()
    first = json.loads((tmp_path / "r.img.map").read_text())["done"]
    assert first == [[0, 2 << 20]]
    log = tmp_path / "a2.log"
    srv.shutdown()
    srv, addr2 = start(src, log=str(log))
    rc, text = cli("pull", addr2, out, "--key-file", kf)
    assert rc == 0 and "resuming: 2,097,152" in text and out.read_bytes() == src.read_bytes()
    time.sleep(0.2)
    assert f"{SIZE - (2 << 20)} bytes served" in log.read_text()                       # finished ranges were not read again
    srv.shutdown()
    other = tmp_path / "other.img"                                                     # a different source of the same size
    other.write_bytes(os.urandom(SIZE))
    srv, addr = start(src)
    out2 = tmp_path / "w.img"
    assert cli("pull", addr, out2, "--key-file", kf, "--stop-after-bytes", 1 << 20)[0] == 1
    srv.shutdown()
    srv, addr = start(other)
    rc, text = cli("pull", addr, out2, "--key-file", kf)
    srv.shutdown()
    assert rc == 2 and "different source" in text and not out2.exists()
    rc, text = cli("pull", addr, out, "--key-file", kf)
    assert rc == 2 and "exists" in text                                                # never overwrites a finished image


def test_a7_bad_range(src, tmp_path):
    kf = keyfile(tmp_path)
    port_file = tmp_path / "port"
    agent = subprocess.Popen([sys.executable, "-c",
                              "import sys,importlib.util as u;s=u.spec_from_file_location('r',sys.argv[1]);m=u.module_from_spec(s);s.loader.exec_module(m);"
                              "srv,_=m.serve(sys.argv[2],bytes(range(32)),'127.0.0.1',0,['127.0.0.1/32']);open(sys.argv[3],'w').write(str(srv.server_address[1]));srv.serve_forever()",
                              REMOTE, str(src), str(port_file)], env=dict(os.environ, HAILSTORM_TEST_BAD=f"{(1 << 20) + 100}-{(1 << 20) + 200}"),
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            if port_file.exists() and port_file.read_text():
                break
            time.sleep(0.05)
        out = tmp_path / "b.img"
        rc, text = cli("pull", f"127.0.0.1:{port_file.read_text()}", out, "--key-file", kf)
    finally:
        agent.kill()
    rep = json.loads((tmp_path / "b.img.pull.json").read_text())
    orig, got = src.read_bytes(), out.read_bytes()
    assert rc == 1 and rep["bad_ranges"] == [[1 << 20, 2 << 20]] and rep["hash_check"].startswith("not checked")
    assert got[1 << 20:2 << 20] == b"\0" * (1 << 20) and got[:1 << 20] == orig[:1 << 20] and got[2 << 20:] == orig[2 << 20:]
    assert "hash check against the agent: not checked" in text


def test_a8_rate_limit(src, tmp_path):
    srv, addr = start(src)
    t = time.monotonic()
    rc, _ = cli("pull", addr, tmp_path / "s.img", "--key-file", keyfile(tmp_path), "--limit-mbps", 16)
    secs = time.monotonic() - t
    srv.shutdown()
    floor = SIZE / (16 * 125000)                                                       # 2.6 s at 16 Mbit/s
    assert rc == 0 and secs >= floor * 0.8, (secs, floor)
    rate = json.loads((tmp_path / "s.img.pull.json").read_text())
    assert rate["bytes_this_run"] / rate["seconds_this_run"] / 125000 <= 16 * 1.25


def test_a9_bad_requests_do_not_end_the_agent(src, tmp_path):
    srv, addr = start(src)
    h, p = addr.split(":")
    s = socket.create_connection((h, int(p)))
    ch = rm.handshake_client(s, KEY)
    for req in ({"op": "read", "off": SIZE - 10, "len": 20}, {"op": "read", "off": -1, "len": 5}, {"op": "read", "off": 0, "len": rm.MAX_READ + 1},
                {"op": "read", "off": "0", "len": 5}, {"op": "read", "off": 0, "len": 0}, {"op": "read", "off": True, "len": 5},
                {"op": "write", "off": 0, "data": "00"}, {"op": "format"}, {}):
        st, body = rm.ask(ch, req)
        assert st == 2, req
    ch.send(b"not json")
    assert ch.recv()[0] == 2
    st, body = rm.ask(ch, {"op": "read", "off": SIZE - 10, "len": 10})
    assert st == 0 and body == src.read_bytes()[-10:]                                  # the same session still works
    s.close()
    for junk in (b"\n", b"GET / HTTP/1.1\r\n\r\n", b"{}\n", b'{"v":1,"cn":"zz"}\n', b"x" * 5000):
        j = socket.create_connection((h, int(p)))
        j.sendall(junk)
        j.close()
    time.sleep(1.3)
    out = tmp_path / "ok.img"
    assert cli("pull", addr, out, "--key-file", keyfile(tmp_path))[0] == 0             # the agent is still serving
    srv.shutdown()


def test_a11_keys_and_hint(tmp_path, src):
    k = tmp_path / "new.key"
    rc, text = cli("new-key", k)
    assert rc == 0 and stat.S_IMODE(k.stat().st_mode) == 0o600 and len(bytes.fromhex(k.read_text().strip())) == 32
    assert cli("new-key", k)[0] == 2                                                   # never overwrites a key
    short = tmp_path / "short"
    short.write_text("abcd\n")
    rc, text = cli("pull", "127.0.0.1:1", tmp_path / "z.img", "--key-file", short)
    assert rc == 2 and "too short" in text
    loose = keyfile(tmp_path, name="loose")
    os.chmod(loose, 0o644)
    rc, text = cli("pull", "127.0.0.1:1", tmp_path / "z.img", "--key-file", loose)
    assert "readable by other users" in text and rc == 2                               # warned; then refused because nothing listens there
    assert rm.encryption_hint(b"\xeb\x58\x90-FVE-FS-" + b"\0" * 100).startswith("BitLocker")
    assert rm.encryption_hint(b"LUKS\xba\xbe" + b"\0" * 100).startswith("LUKS") and rm.encryption_hint(b"\0" * 512) == ""
