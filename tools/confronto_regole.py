#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Hailstorm contributors
"""Le regole Just.jl (julia/Regole) contro la decisione in Python, con SWI-Prolog e con Scryer Prolog.

Si provano tutte le combinazioni dei valori che contano, compresi quelli esattamente al limite. I due motori devono dare
gli stessi motivi, e «almeno un motivo» deve coincidere con false_positive_carve. Esce con 1 se c'è una differenza.
Uso:  python3 tools/confronto_regole.py"""
import itertools
import os
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
RADICE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RADICE / "src"))
from custodian import validate  # noqa: E402

CASI = list(itertools.product(("doc", "msg", "jpeg", "png", "binary", "random-like"), (0, 1023, 1024, 1535, 1536),
                              ("complete", "header-size", "truncated", "damaged", "not checkable"), (None, "f", "b", "t"),
                              (0, 1), ("txt", "py", "jpg", ""), (0.699, 0.7, 1.0)))


def main():
    atteso = [validate.false_positive_carve(t, {"type_is": t if c else None, "ext_original": e, "printable": r}, b, s, p)
              for t, b, s, p, c, e, r in CASI]
    righe = "".join("\t".join(map(str, (t, b, s, p or "", c, e, r))) + "\n" for t, b, s, p, c, e, r in CASI)
    dato, falliti = {}, 0
    for m in ("swi", "scryer"):
        x = subprocess.run(["julia", "--startup-file=no", f"--project={RADICE / 'julia' / 'Regole'}", str(RADICE / "julia" / "Regole" / "decidi.jl"), m],
                           input=righe, capture_output=True, encoding="utf-8", env=dict(os.environ, LC_ALL="C.UTF-8"))
        dato[m] = x.stdout.split("\n")[:-1]
        if x.returncode or len(dato[m]) != len(CASI):
            print(f"{m}: fermo al caso {len(dato[m]) + 1} di {len(CASI)}\n{x.stderr[-2500:]}")
            return 1
        d = [(c, a, y) for c, a, y in zip(CASI, atteso, dato[m]) if a != bool(y)]
        falliti += len(d)
        print(f"{m}: {len(CASI)} casi, {sum(atteso)} falsi positivi, {len(d)} differenze da Python")
        for c, a, y in d[:5]:
            print("  DIVERSO", c, "Python", a, "regole", y or "nessun motivo")
    n = sum(a != b for a, b in zip(dato["swi"], dato["scryer"]))
    print(f"SWI e Scryer: {n} differenze nei motivi")
    return 1 if falliti or n else 0


if __name__ == "__main__":
    sys.exit(main())
