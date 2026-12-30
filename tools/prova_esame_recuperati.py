#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Hailstorm contributors
"""Prova dell'esame dei file recuperati (src/forense_recuperati.py) su file costruiti apposta.

Costruisce in una cartella temporanea un finto caso con la tabella «carved» e i file che PhotoRec avrebbe lasciato,
esegue l'esame e confronta ogni riga con il valore atteso. Solo libreria standard. Esce con 1 se una prova fallisce.
Uso:  python3 tools/prova_esame_recuperati.py"""
import hashlib
import io
import json
import sqlite3
import struct
import sys
import tempfile
import zipfile
import zlib
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
import forense_recuperati as fr  # noqa: E402


def png():
    def pezzo(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
    return (b"\x89PNG\r\n\x1a\n" + pezzo(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
            + pezzo(b"IDAT", zlib.compress(b"\x00\xff\x00\x00")) + pezzo(b"IEND", b""))


def gguf():
    k = b"general.name"
    return (b"GGUF" + struct.pack("<IQQ", 3, 0, 1) + struct.pack("<Q", len(k)) + k + struct.pack("<I", 8)
            + struct.pack("<Q", 4) + b"prova")


def safetensors(tronca=False):
    dati = b"\x00" * 16
    h = json.dumps({"w": {"dtype": "F32", "shape": [4], "data_offsets": [0, 16]}}).encode()
    b = struct.pack("<Q", len(h)) + h + dati
    return b[:-8] if tronca else b


def pytorch():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("archive/data.pkl", b"\x80\x02}q\x00.")
        z.writestr("archive/version", b"3\n")
        z.writestr("archive/data/0", b"\x00" * 32)
    return buf.getvalue()


def voc():
    return b"Creative Voice File\x1a" + struct.pack("<HHH", 26, 0x10A, (~0x10A + 0x1234) & 0xFFFF) + b"\x01\x04\0\0abcd\0"


def lzh(tronca=False):
    corpo = b"-lh0-" + struct.pack("<IIIBB", 4, 4, 0, 0x20, 0) + b"\x01A" + b"\0\0"
    b = bytes([len(corpo), sum(corpo) & 0xFF]) + corpo + b"dati\0"
    return b[:-3] if tronca else b


def mz(pe=False):
    h = bytearray(b"MZ" + struct.pack("<4H", 128, 1, 0, 4)).ljust(128, b"\0")
    h[60:64] = struct.pack("<I", 64 if pe else 0x00D00000)
    if pe:
        h[64:68] = b"PE\0\0"
    return bytes(h)


def pcxlib():
    voce = b"\0" + b"PROVA   .PCX\0" + struct.pack("<III", 154, 5, 0)
    return b"\x01\xcaCopyright (c) Genus Microprogramming, Inc. 1988-94".ljust(128, b"\0") + voce + b"\x0a\x05\x01\x01\0"


PY_CLASSE = b'"""Strumento di prova."""\nimport os\n\n\nclass RicercaVeloce:\n    def avvia(self):\n        return os.getcwd()\n'
PY_PROG = b'import argparse\np = argparse.ArgumentParser(prog="ordina-reperti")\np.parse_args()\n'
PY_ROTTO = b'import os\n\ndef f(x):\n    return (x +\n'
TESTO = ("Verbale di prova numero 1. " * 40).encode()

# nome, contenuto, atteso: (tipo, struttura, modello_ia, estensione_diversa, nome proposto contiene, duplicato di)
FILE = [
    ("f0001000.png", png(), ("png", "complete", 0, 0, None, None)),
    ("f0001100.txt", png(), ("png", "complete", 0, 1, None, "f0001000.png")),
    ("f0001200.png", png()[:-9], ("png", "truncated", 0, 0, None, None)),
    ("f0002000.gguf", gguf(), ("gguf", None, 1, 0, None, None)),
    ("f0002100", safetensors(), ("safetensors", "complete", 1, None, None, None)),
    ("f0002200", safetensors(True), ("safetensors", "truncated", 1, None, None, None)),
    # un file PyTorch è uno zip: l'estensione .zip data da PhotoRec non è sbagliata, ma il file resta segnato come modello
    ("f0002300.zip", pytorch(), ("pytorch", None, 1, 0, None, None)),
    ("f0003000.py", PY_CLASSE, ("python", "complete", 0, 0, "RicercaVeloce", None)),
    ("f0003100.py", PY_PROG, ("python", "complete", 0, 0, "ordina-reperti", None)),
    ("f0003200.py", PY_ROTTO, ("python", "damaged", 0, 0, None, None)),
    ("f0004000.txt", TESTO, ("text", None, 0, 0, None, None)),
    ("f0005000.voc", voc(), ("voc", "complete", 0, 0, None, None)),
    ("f0005100.voc", voc()[:-3], ("voc", "truncated", 0, 0, None, None)),
    ("f0005200.lzh", lzh(), ("lzh", "complete", 0, 0, None, None)),
    ("f0005300.lzh", lzh(True), ("lzh", "truncated", 0, 0, None, None)),
    ("f0005400.exe", mz(), ("dos-mz", "header-size", 0, 0, None, None)),
    ("f0005500.exe", mz(True), ("pe", None, 0, 0, None, None)),
    ("f0005600.pcl", pcxlib(), ("pcxlib", "complete", 0, 0, None, None)),
    ("f0005700.pcl", pcxlib()[:-2], ("pcxlib", "truncated", 0, 0, None, None)),
]


def main():
    falliti = 0

    def check(cosa, ok, visto=""):
        nonlocal falliti
        falliti += 0 if ok else 1
        print(("OK   " if ok else "FALLITO ") + cosa + ("" if ok else f"  -> {visto}"))

    with tempfile.TemporaryDirectory() as tmp:
        radice = Path(tmp)
        cdir = radice / "carving"
        rec = cdir / "photorec_p0" / "recup.1"
        rec.mkdir(parents=True)
        con = sqlite3.connect(radice / "caso.db")
        con.execute("CREATE TABLE carved(name TEXT, relpath TEXT, part INTEGER, size INTEGER, type TEXT, "
                    "img_offset INTEGER, sha256 TEXT)")
        prima = {}
        for i, (nome, dati, _a) in enumerate(FILE):
            (rec / nome).write_bytes(dati)
            prima[nome] = hashlib.sha256(dati).hexdigest()
            con.execute("INSERT INTO carved VALUES (?,?,?,?,?,?,?)",
                        (nome, str((rec / nome).relative_to(radice)), 0, len(dati), Path(nome).suffix.lstrip(".") or "?",
                         i * 4096, prima[nome]))
        con.execute("INSERT INTO carved VALUES ('f9999999.jpg', 'carving/assente.jpg', 0, 1, 'jpg', 999999, NULL)")
        r = fr.esamina(radice, con, cdir)
        check("riepilogo: tutti i file presenti esaminati, uno mancante, nessun errore",
              r and r["file"] == len(FILE) and r["mancanti"] == 1 and r["errori"] == 0, r)
        righe = {x[0]: x for x in con.execute(
            "SELECT name, tipo, struttura, modello_ia, estensione_diversa, nome_proposto, duplicato_di FROM carved_esame")}
        check("una riga per ogni file presente", set(righe) == {n for n, _d, _a in FILE}, sorted(righe))
        for nome, _dati, (tipo, strutt, ia, est, nel_nome, dup) in FILE:
            x = righe.get(nome) or (None,) * 7
            check(f"{nome}: tipo dal contenuto = {tipo}", x[1] == tipo, x[1])
            if strutt is not None:
                check(f"{nome}: struttura = {strutt}", x[2] == strutt, x[2])
            check(f"{nome}: modello di IA = {ia}", x[3] == ia, x[3])
            if est is not None:
                check(f"{nome}: estensione diversa dal tipo = {est}", x[4] == est, x[4])
            if nel_nome:
                check(f"{nome}: nome proposto contiene «{nel_nome}»", nel_nome in (x[5] or ""), x[5])
            check(f"{nome}: duplicato di = {dup}", x[6] == dup, x[6])
        dopo = {n: hashlib.sha256((rec / n).read_bytes()).hexdigest() for n, _d, _a in FILE}
        check("i file recuperati non sono stati modificati né rinominati",
              dopo == prima and sorted(p.name for p in rec.iterdir()) == sorted(prima))
        check("CSV scritto con una riga per file",
              len((cdir / "file_recuperati_esame.csv").read_text(encoding="utf-8").splitlines()) == len(FILE) + 1)
        r2 = fr.esamina(radice, con, cdir)
        check("ripetere l'esame dà lo stesso risultato, senza righe doppie",
              r2 == r and con.execute("SELECT COUNT(*) FROM carved_esame").fetchone()[0] == len(FILE))
        vuoto = sqlite3.connect(":memory:")
        check("caso senza tabella «carved»: nessun esame, nessun errore", fr.esamina(radice, vuoto) is None)
    print(f"\n{'TUTTE LE PROVE RIUSCITE' if not falliti else str(falliti) + ' PROVE FALLITE'}")
    return 1 if falliti else 0


if __name__ == "__main__":
    sys.exit(main())
