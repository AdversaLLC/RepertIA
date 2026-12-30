"""Carving test: text (md/txt/py/json/sh), GGUF, safetensors, HDF5 (old and new
superblock), JPEG-free. Files sit at 4 KiB-aligned offsets in a raw image with
random or zero slack. Each check prints pass / fail.
Usage: python3 carve_text_models.py RECOVERX WORKDIR"""
import csv, hashlib, json, os, random, shutil, struct, subprocess, sys, pathlib
RX, WD = sys.argv[1], pathlib.Path(sys.argv[2])
shutil.rmtree(WD, ignore_errors=True); WD.mkdir(parents=True)
random.seed(3)
files = {}
files["notes.md"] = ("# Recovery notes\n\n## Steps\n- image first\n- [docs](http://x)\n" + "Lorem ipsum dolor sit amet.\n" * 300).encode()
files["readme.txt"] = ("Plain text file, small.\nSecond line with unicode: café ☕\n").encode()
files["tool.py"] = ("#!/usr/bin/env python3\nimport os\nimport sys\n\ndef main():\n    print('hi')\n\nif __name__ == '__main__':\n    main()\n" * 40).encode()
files["lib.py"] = ("import json\nfrom pathlib import Path\n\nclass A:\n    def f(self):\n        return 1\n" * 30).encode()
files["cfg.json"] = json.dumps({"a": [1, 2, 3], "name": "hailstorm", "nested": {"k": "v" * 50}}, indent=1).encode()
files["run.sh"] = b"#!/bin/sh\nset -e\necho recovering files now\n"
files["exact.txt"] = (b"line of text 0123456789\n" * 512)[:8192]          # ends exactly on a cluster boundary
# GGUF v3: magic, version, tensor_count=0, kv_count=1, one string kv
def gs(s): return struct.pack("<Q", len(s)) + s
files["model.gguf"] = b"GGUF" + struct.pack("<IQQ", 3, 0, 1) + gs(b"general.architecture") + struct.pack("<I", 8) + gs(b"llama")
files["model.gguf"] += bytes((-len(files["model.gguf"])) % 32)   # GGUF writers pad the header to general.alignment (32)
hdr = json.dumps({"w": {"dtype": "F32", "shape": [4], "data_offsets": [0, 16]}}).encode()
files["model.safetensors"] = struct.pack("<Q", len(hdr)) + hdr + bytes(range(16))
try:
    import h5py, numpy as np
    for name, kw in (("old.h5", {}), ("new.h5", {"libver": "latest"})):
        p = WD / name
        with h5py.File(p, "w", **kw) as f:
            f.create_dataset("model_weights/dense/kernel", data=np.arange(5000, dtype="f4"))
            f.attrs["keras_version"] = "2.15"
        files[name] = p.read_bytes(); p.unlink()
except ImportError:
    print("not checked  HDF5 (h5py not installed)")
# decoys that must NOT be carved as text
decoy_strtab = b"libexample.so.1\0GLIBC_2.34\0__cxa_finalize\0" + os.urandom(4000)   # text then binary in same sector
decoy_short = b"tiny" + bytes(4092)
img = bytearray(os.urandom(4096) * 2)
truth = {}
for i, (name, data) in enumerate(files.items()):
    off = len(img); truth[name] = (off, data)
    pad = (-len(data)) % 4096
    img += data + bytes(pad)
    img += os.urandom(4096) if i % 2 else bytes(4096)          # gap: random or zero
d1 = len(img); img += decoy_strtab + bytes((-len(decoy_strtab)) % 4096)
d2 = len(img); img += decoy_short
d3 = len(img); img += b"\xff" * (16 << 20)     # erased flash: every byte passes the text-byte test but is not UTF-8
(WD / "t.img").write_bytes(img)
out = WD / "out"
import time; t0 = time.time()
p = subprocess.run([RX, "carve", str(WD / "t.img"), "-o", str(out), "--align", "4096"], capture_output=True, text=True)
elapsed = time.time() - t0
got = {}
for f in out.rglob("*"):
    if f.is_file() and "+" in f.name:
        off = int(f.name.split("+")[0]); got[off] = f
fails = 0
def rec(ok, msg):
    global fails; fails += (not ok); print(("pass" if ok else "fail").ljust(12), msg)
want_ext = {"notes.md": "md", "readme.txt": "txt", "tool.py": "py", "lib.py": "py", "cfg.json": "json", "run.sh": "sh", "exact.txt": "txt",
            "model.gguf": "gguf", "model.safetensors": "safetensors", "old.h5": "h5", "new.h5": "h5"}
for name, (off, data) in truth.items():
    f = got.get(off)
    ok = f is not None and f.read_bytes() == data
    rec(ok, f"{name}: byte-exact at offset {off}" + ("" if ok else f" (got {f.stat().st_size if f else None} of {len(data)})"))
    rec(f is not None and f.suffix == "." + want_ext[name], f"{name}: extension .{want_ext[name]}" + ("" if f is None else f" (got {f.suffix})"))
rec(d1 not in got, "decoy: string table followed by binary is not carved as text")
rec(d2 not in got, "decoy: 4-byte text is not carved")
rec(not any(o >= d3 for o in got), "decoy: 16 MiB of 0xFF is not carved")
rec(elapsed < 20, f"16 MiB of 0xFF does not stall the text scan ({elapsed:.1f}s; was 77 s for 24 MiB before the fix)")
extra = set(got) - {o for o, _ in truth.values()}
rec(not extra, f"no extra carved files (extra at {sorted(extra)})")
print(f"\n{'FAIL' if fails else 'all pass'}: {fails} failed")
sys.exit(1 if fails else 0)
