#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Hailstorm contributors
"""Confronto fra il riconoscimento in Python (src/custodian, il riferimento) e la conversione in Julia (julia/Esame).

Stessi file alle due versioni, poi si confrontano tipo certo, stima, entropia, stampabili, struttura e dettaglio. Oltre alle
cartelle indicate si provano file costruiti e le loro varianti troncate e alterate (seme fisso; CONFRONTO_N e CONFRONTO_SEME li cambiano). Ogni differenza è un errore;
«non convertito» si conta a parte e non vale come accordo. Esce con 1 se c'è una differenza.
Uso:  python3 tools/confronto_julia.py [cartella o file …]"""
import collections
import os
import random
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.dont_write_bytecode = True
RADICE = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(RADICE / "src"), str(RADICE / "tools")]
import prova_esame_recuperati as prova  # noqa: E402
from custodian import identify, validate  # noqa: E402

NC = "non convertito"


def costruiti(cartella, n, seme):
    import struct
    caso = random.Random(seme)
    semi = [d for _n, d, _a in prova.FILE]
    mp4 = struct.pack(">I", 16) + b"ftypisom\0\0\0\0" + struct.pack(">I", 12) + b"moov\0\0\0\0"
    semi += [b"GIF89a\1\0\1\0;", b"RIFF" + struct.pack("<I", 8) + b"WAVEdata", mp4, b"ID3\4\0\0\0\0\0\2ab" + b"\xff\xfb" + b"\0" * 2100,
             b"SQLite format 3\0\x10\0" + b"\0" * 10 + b"\0\0\0\1" + b"\0" * 4064, b"7z\xbc\xaf\x27\x1c" + b"\0" * 26, b"{\\rtf1 a}",
             b"From: a\nSubject: x\n", b"a,b,c\n1,2,3\n4,5,6\n", b"# Titolo\n\ntesto", b"<!DOCTYPE HTML><html></html>", b"<?xml version='1.0'?><a/>",
             b"#!/bin/sh\necho", b"#!/usr/bin/env python3\n", "città è\u2028a,b,c,d,e\n".encode(), b"\x1f" + b"testo", b"Rar!\x1a\7\0" + b"\0" * 30,
             b"\x08\x07\x12\7pytorch" + b"\0" * 20, b"\x80\4\x95abc", b"", b"M", b"MZ", bytes(range(256)) * 16]
    # valori esattamente al limite: senza questi, errori di un solo byte nella conversione non si vedevano
    voc = prova.voc()[:26]
    semi += [struct.pack("<Q", 8) + b"{      }", struct.pack("<Q", 9) + b"{      }", voc + b"\x09\1\0\0a\0", voc + b"\x0a\1\0\0a\0", voc + b"\x09\1\0\0a",
             b"MZ" + struct.pack("<4H", 511, 1, 0, 4) + b"\0" * 501, b"MZ" + struct.pack("<4H", 512, 1, 0, 4) + b"\0" * 502]
    semi += [("a,b,c,d,e\n1,2,3" + sep + "senza virgola " * 6 + "\n1,2\n").encode() for sep in "\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029\x1f"]
    out = []
    for i in range(n):
        b = bytearray(semi[i % len(semi)])
        if i >= len(semi):
            for _ in range(caso.choice((0, 1, 1, 2, 8))):
                if b:
                    b[caso.randrange(min(len(b), caso.choice((32, 256, 1 << 20))))] = caso.randrange(256)
            m = caso.random()
            if m < .5:
                del b[caso.randrange(len(b) + 1):]
            elif m < .7:
                b += caso.randbytes(caso.randrange(1, 40))
        p = cartella / f"c{i:05d}"
        p.write_bytes(b)
        out.append(p)
    return out


def in_python(p):
    i = identify.sniff(p)
    t = identify.final_type(i)
    v = validate.check(p, t)
    d = v["validation_detail"]
    return [i["type_is"] or "", i["type_acts_like"] or "", str(i["entropy_head"]), str(i["printable"]), v["structure"], d]


def main():
    with tempfile.TemporaryDirectory() as tmp:
        file = costruiti(Path(tmp), int(os.environ.get("CONFRONTO_N", 6000)), int(os.environ.get("CONFRONTO_SEME", 20261230)))
        fatti, testa = len(file), {p: p.read_bytes()[:160] for p in file}
        for a in sys.argv[1:]:
            a = Path(a)
            file += [a] if a.is_file() else sorted(p for p in a.rglob("*") if p.is_file() and not p.is_symlink())
        file = [p for p in file if "\n" not in str(p)]
        t0 = time.time()
        py = [in_python(p) for p in file]
        t1 = time.time()
        r = subprocess.run(["julia", "--startup-file=no", f"--project={RADICE / 'julia' / 'Esame'}", str(RADICE / "julia" / "Esame" / "esamina.jl")],
                           input="\n".join(map(str, file)) + "\n", capture_output=True, encoding="utf-8", env=dict(os.environ, LC_ALL="C.UTF-8"))
        t2 = time.time()
    jl = [x.split("\t") for x in r.stdout.split("\n")[:-1]]
    if r.returncode or len(jl) != len(file):
        print(f"Julia si è fermata al file {len(jl) + 1} di {len(file)}: {file[min(len(jl), len(file) - 1)]}\n{r.stderr[-3000:]}")
        return 1
    diff, conti, nc = [], collections.Counter(), collections.Counter()
    for p, a, b in zip(file, py, jl):
        if NC in b[:1]:
            nc["tipo"] += 1
            continue
        conti["tipo"] += 1
        uguali = a[:2] == b[:2] and all(float(x) == float(y) for x, y in zip(a[2:4], b[2:4]))
        if b[4] == NC:
            nc["struttura di " + (b[0] or b[1])] += 1
        else:
            conti["struttura"] += 1
            err = a[5].startswith("parser error") and b[5].startswith("parser error")    # il nome dell'errore cambia col linguaggio
            uguali = uguali and a[4] == b[4] and (err or a[5] == b[5])
        if not uguali:
            diff.append((p, a, b))
    print(f"{len(file)} file ({fatti} costruiti): tipo confrontato su {conti['tipo']}, struttura su {conti['struttura']}")
    print("non convertiti: " + ", ".join(f"{k} {v}" for k, v in nc.most_common()))
    print(f"tempo: Python {t1 - t0:.1f} s, Julia {t2 - t1:.1f} s (avvio compreso)")
    for p, a, b in diff[:12]:
        print(f"DIVERSO {p} {testa.get(p, b'')!r}\n  Python {a}\n  Julia  {b}")
    print("NESSUNA DIFFERENZA" if not diff else f"{len(diff)} DIFFERENZE")
    return 1 if diff else 0


if __name__ == "__main__":
    sys.exit(main())
