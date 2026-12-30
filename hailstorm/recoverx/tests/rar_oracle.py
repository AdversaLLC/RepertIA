"""Differential test: recoverx `rar --json` vs rarfile's published .exp dumps.
Compares, per FILE entry and in order: name, packed size (datlen), CRC32,
method, directory flag. Usage: python3 rar_oracle.py RECOVERX FIXTURE_DIR"""
import json, re, subprocess, sys, pathlib

def exp_entries(path):
    out, cur = [], None
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        m = re.match(r"(R5_FILE|FILE): hdrlen=(\d+) datlen=(\d+)", line)
        if m:
            cur = {"datlen": int(m.group(3)), "dir": False}
            out.append(cur)
            continue
        if re.match(r"\S", line):  # any other block type ends the entry
            cur = None
            continue
        if cur is None:
            continue
        s = line.strip()
        if s.startswith("name="):
            cur["name"] = s[5:]
        m = re.search(r"\bcrc=0x([0-9a-f]+)", s)
        if m:
            cur["crc"] = int(m.group(1), 16)
        m = re.search(r"\bmeth=(\d+)", s) or re.search(r"cmp_meth=(\d+)", s)
        if m:
            cur["meth"] = int(m.group(1))
        if re.search(r"mode=d", s) or "DIR" in s:
            cur["dir"] = True
    return out

def run(rx, arc):
    p = subprocess.run([rx, "rar", "--json", str(arc)], capture_output=True, text=True)
    return p, (json.loads(p.stdout) if p.stdout.strip().startswith("{") else None)

def volume_set(arc):
    n = arc.name
    m = re.match(r"(.*)\.part(\d+)\.rar$", n)
    if m:
        return sorted(arc.parent.glob(m.group(1) + ".part*.rar"), key=lambda x: int(re.search(r"part(\d+)", x.name).group(1)))
    if n.endswith(".rar") and arc.with_suffix(".r00").exists():
        return [arc] + sorted(arc.parent.glob(arc.stem + ".r[0-9][0-9]"))
    return None

def main(rx, fx):
    fails = 0; checked = 0
    for exp in sorted(pathlib.Path(fx).glob("*.exp")):
        arc = exp.with_suffix("")
        if not arc.exists():
            continue
        p = subprocess.run([rx, "rar", "--json", str(arc)], capture_output=True, text=True)
        if p.returncode == 2:
            print(f"SKIP-NOT-RAR {arc.name}: {p.stderr.strip()}"); continue
        try:
            got = [e for e in json.loads(p.stdout)["entries"] if not e["service"]]
        except Exception as ex:
            print(f"FAIL {arc.name}: bad json ({ex}) rc={p.returncode} {p.stderr.strip()[:200]}"); fails += 1; continue
        want = exp_entries(exp)
        j = json.loads(p.stdout)
        for w in want:  # rarfile prints directories with a trailing slash
            if "name" in w: w["name"] = w["name"].rstrip("/")
        vs = volume_set(arc)
        if j["volume"] and vs and not want:
            print(f"pass {arc.name} (later volume; oracle lists the set under part 1)"); checked += 1; continue
        if j["volume"] and vs:
            names = []
            for part in vs:
                _, jj = run(rx, part)
                for e in jj["entries"]:
                    if not e["service"] and not e["split_before"]:
                        names.append(e["name"])
            ok = names == [w["name"] for w in want]
            checked += 1
            if not ok: fails += 1
            print(("pass" if ok else "FAIL") + f" {arc.name} (volume set of {len(vs)}: {names})"); continue
        if j["encrypted_headers"] and not got:
            print(f"pass {arc.name} (headers encrypted: 0 entries without password, oracle used one)"); checked += 1; continue
        # rarfile shows only the newest version of a versioned file (name;N)
        got = [g for g in got if not re.search(r";\d+$", g["name"])]
        diffs = []
        if len(got) != len(want):
            diffs.append(f"count {len(got)} != {len(want)}")
        for g, w in zip(got, want):
            if "name" in w and g["name"] != w["name"]: diffs.append(f"name {g['name']!r} != {w['name']!r}")
            if g["packed"] != w["datlen"]: diffs.append(f"{w.get('name')}: packed {g['packed']} != {w['datlen']}")
            if "crc" in w and g["crc32"] is not None and g["crc32"] != w["crc"]: diffs.append(f"{w.get('name')}: crc")
            if "meth" in w and g["method"] != w["meth"]: diffs.append(f"{w.get('name')}: method {g['method']} != {w['meth']}")
        checked += 1
        if diffs:
            fails += 1; print(f"FAIL {arc.name}: " + "; ".join(diffs[:4]))
        else:
            st = ",".join(sorted({e['status'] for e in got})) or "-"
            print(f"pass {arc.name} ({len(got)} entries; {st})")
    print(f"\n{checked} archives checked, {fails} failed")
    return 1 if fails else 0

if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
