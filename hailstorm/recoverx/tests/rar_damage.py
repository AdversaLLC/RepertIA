"""Damage tests for `recoverx rar`: the rules recovered from Remo Repair RAR
(E3 skip by size, E4 resync by 1 byte, E7 rebuild) plus our CRC gate.
Independent oracle: 7-Zip (`7z l -slt`, `7z t`), which lists RAR4/RAR5 and
tests stored entries (this build has no RAR decompressor, so compressed
entries are "not checked").

Usage: python3 rar_damage.py RECOVERX FIXTURE_DIR WORKDIR
Each check prints pass / fail / not checked."""
import json, os, random, shutil, subprocess, sys, pathlib

RX, FX, WD = sys.argv[1], pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3])
CASES = ["rar5-dups.rar", "rar3-subdirs.rar", "rar5-subdirs.rar", "seektest.rar", "rar5-crc.rar",
         "rar3-owner.rar", "unicode2.rar", "rar202-comment-nopsw.rar", "rar5-hlink.rar"]
results = []

def rec(name, ok, note=""):
    st = "pass" if ok is True else ("fail" if ok is False else "not checked")
    results.append((name, st, note))
    print(f"{st:12} {name} {note}")

def rx(*args):
    p = subprocess.run([RX, "rar", *map(str, args)], capture_output=True, text=True)
    j = json.loads(p.stdout) if p.stdout.strip().startswith("{") else None
    return p.returncode, j, p.stderr

def files(j):
    return [e for e in j["entries"] if not e["service"]]

def seven_list(path):
    p = subprocess.run(["7z", "l", "-slt", str(path)], capture_output=True, text=True)
    names, cur = [], {}
    for line in p.stdout.splitlines():
        if line.startswith("Path = "):
            if cur: names.append(cur)
            cur = {"path": line[7:]}
        elif line.startswith("CRC = ") and cur:
            cur["crc"] = line[6:]
        elif line.startswith("Folder = ") and cur:
            cur["dir"] = line[9:] == "+"
    if cur: names.append(cur)
    return [n for n in names[1:]], p.returncode  # first Path is the archive itself

def corrupt(src, dst, off, xor=0xFF):
    b = bytearray(src.read_bytes())
    b[off] ^= xor
    dst.write_bytes(bytes(b))

shutil.rmtree(WD, ignore_errors=True); WD.mkdir(parents=True)
random.seed(7)
for case in CASES:
    src = FX / case
    rc, j0, _ = rx("--json", src)
    base = files(j0)
    names0 = [e["name"] for e in base]
    rec(f"{case}: clean walk has no damage", j0["damaged"] == [] , f"{len(base)} entries")
    # --- header damage at every entry: resync must find all the others
    for k, e in enumerate(base):
        bad = WD / f"{case}.hdr{k}"
        corrupt(src, bad, e["offset"] + 6)
        rc, j, _ = rx("--json", bad)
        got = [x["name"] for x in files(j)]
        want = names0[:k] + names0[k + 1:]
        ok = got == want and j["damaged"] != []
        rec(f"{case}: header of entry {k} damaged -> other {len(want)} entries recovered", ok, "" if ok else f"got {got}")
        # rebuild and check with the independent oracle
        out = WD / f"{case}.hdr{k}.rebuilt.rar"
        rc, _, err = rx("--rebuild", out, bad)
        rc2, j2, _ = rx("--json", out)
        clean = j2 is not None and j2["damaged"] == [] and [x["name"] for x in files(j2)] == want
        sl, src7 = seven_list(out)
        oracle = [x["path"].replace("\\", "/") for x in sl if not x.get("dir")]
        mine = [x["name"] for x in files(j2) if not x["dir"]] if j2 else []
        same = sorted(oracle) == sorted(n for n in mine if ";" not in n) or sorted(oracle) == sorted(mine)
        rec(f"{case}: rebuild after entry {k} damage re-walks clean", clean)
        rec(f"{case}: rebuild after entry {k} damage listed by 7-Zip identically", same if src7 == 0 else False,
            "" if same else f"7z={oracle} ours={mine} rc={src7}")
    # --- data damage on a stored entry
    stored = [e for e in base if e["method"] == 0 and not e["dir"] and e["packed"] > 0 and e["status"] == "ok"]
    if stored:
        e = stored[0]
        bad = WD / f"{case}.data"
        corrupt(src, bad, e["offset"] + e["hdr_len"] + e["packed"] // 2)
        rc, j, _ = rx("--json", bad)
        st = {x["name"]: x["status"] for x in files(j)}
        rec(f"{case}: stored data damage -> crc-mismatch on {e['name']}", st.get(e["name"]) == "crc-mismatch" and rc == 5, f"rc={rc}")
        out = WD / f"{case}.data.strict.rar"
        rx("--rebuild", out, "--strict", bad)
        rc2, j2, _ = rx("--json", out)
        rec(f"{case}: --strict rebuild drops the bad entry only", [x["name"] for x in files(j2)] == [n for n in names0 if n != e["name"]])
        t = subprocess.run(["7z", "t", str(out)], capture_output=True, text=True)
        comp = any(x["method"] != 0 for x in files(j2))
        rec(f"{case}: 7-Zip test of strict rebuild", (t.returncode == 0) if not comp else None,
            "has compressed entries: this 7-Zip build cannot decompress RAR" if comp else "")
        # extraction writes only verified files, with a manifest row for every entry
        xd = WD / f"{case}.x"
        rx("--extract", xd, bad)
        man = (xd / "manifest.csv").read_text().splitlines()
        rec(f"{case}: manifest has a row for every file entry", len(man) - 1 == len([x for x in base if not x["dir"]]), f"{len(man)-1} rows")
    else:
        rec(f"{case}: stored data damage", None, "no stored entries")
    # --- truncation inside the last entry's data
    last = base[-1]
    if last["packed"] > 1:
        tr = WD / f"{case}.trunc"
        tr.write_bytes(src.read_bytes()[: last["offset"] + last["hdr_len"] + last["packed"] // 2])
        rc, j, _ = rx("--json", tr)
        rec(f"{case}: truncated last entry -> 'truncated'", files(j)[-1]["status"] == "truncated" if files(j) else False)
    # --- SFX / junk prefix: signature found anywhere
    pre = WD / f"{case}.sfx"
    pre.write_bytes(bytes(random.getrandbits(8) for _ in range(4096)).replace(b"Rar!", b"Rax!") + src.read_bytes())
    rc, j, _ = rx("--json", pre)
    rec(f"{case}: 4 KiB junk prefix -> same entries", [x["name"] for x in files(j)] == names0 and j["sig_off"] == 4096)

# edge cases from Remo's state machine (Section 3 of its CLONE_SPEC)
z = WD / "zero.rar"; z.write_bytes(b"")
rc, _, err = rx(z); rec("zero-byte input rejected (exit 2, 'file size is zero')", rc == 2 and "zero" in err)
n = WD / "not.rar"; n.write_bytes(b"hello world" * 100)
rc, _, err = rx(n); rec("non-RAR input rejected (exit 2)", rc == 2 and "not a RAR" in err)
rc, _, err = rx(FX / "rar5-hpsw.rar"); rec("encrypted headers reported, not mis-parsed (exit 3)", rc == 3 and "encrypted" in err)
o = WD / "exists.rar"; o.write_bytes(b"x")
rc, _, err = rx("--rebuild", o, FX / "rar5-crc.rar"); rec("existing output refused without --force (exit 4)", rc == 4 and o.read_bytes() == b"x")
rc, _, err = rx("--rebuild", FX / "rar5-crc.rar", FX / "rar5-crc.rar", "--force"); rec("writing onto the source refused (exit 4)", rc == 4)
# crafted RAR5 archives (stored entries, valid CRCs) for cases the fixtures do not cover
import struct, zlib
def _vint(v):
    o = b""
    while True:
        x = v & 0x7F; v >>= 7
        if v: o += bytes([x | 0x80])
        else: return o + bytes([x])
def _blk(body, data=b""):
    x = _vint(len(body)) + body
    return struct.pack("<I", zlib.crc32(x)) + x + data
def _file(name, data, size=None):
    body = _vint(2) + _vint(2) + _vint(len(data) if size is None else size) + _vint(4) + _vint(len(data)) + _vint(0) \
        + struct.pack("<I", zlib.crc32(data)) + _vint(0) + _vint(0) + _vint(len(name)) + name
    return _blk(body, data)
_head = b"Rar!\x1a\x07\x01\x00" + _blk(_vint(1) + _vint(0) + _vint(0))
evil_names = [b"../../evil1.txt", b"/abs/evil2.txt", b"a/../../evil3.txt", b"ok/fine.txt"]
tr = WD / "trav.rar"; tr.write_bytes(_head + b"".join(_file(n, b"payload " + n) for n in evil_names))
nest = WD / "nest" / "a" / "b"; nest.mkdir(parents=True)
before = {p for p in WD.rglob("*") if p.is_file()}
rx("--extract", nest / "x", tr)
new = {p for p in WD.rglob("*") if p.is_file()} - before
inside = [p for p in new if (nest / "x") in p.parents]
rec("path traversal: all 4 entries extracted, every new file is inside the extract folder",
    len(inside) == len(new) == len(evil_names) + 1 and not pathlib.Path("/abs/evil2.txt").exists(), f"{len(inside)} inside of {len(new)} new")
hg = WD / "huge.rar"; hg.write_bytes(_head + _file(b"a.txt", b"x" * 50, size=(1 << 64) - 1))
rc, j, _ = rx("--json", hg)
rec("data size 2^64-1 is reported truncated, not ok (no integer wrap)", files(j)[0]["status"] == "truncated" and rc == 5, f"status={files(j)[0]['status']} rc={rc}")

fails = sum(1 for _, s, _ in results if s == "fail")
nc = sum(1 for _, s, _ in results if s == "not checked")
print(f"\n{len(results)} checks: {len(results)-fails-nc} pass, {fails} fail, {nc} not checked")
sys.exit(1 if fails else 0)
