# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Hailstorm contributors
"""Esame dei file recuperati col carving: che cosa sono davvero, se sono interi, se sono doppi.

PhotoRec dà a ogni file un'estensione che è una sua stima. Qui ogni file della tabella «carved» si rilegge dai byte:
  tipo         dal contenuto (firma, struttura), non dal nome; fra i tipi anche i file di modelli di IA
               (GGUF, safetensors, PyTorch, ONNX, HDF5, pickle, npy), che PhotoRec e libmagic chiamano spesso «data»
  struttura    complete / header-size / truncated / damaged / not checkable, con lo strumento che lo dice
  data interna quella scritta nel file (EXIF, proprietà del documento, PDF), con la fonte
  nome proposto dal contenuto; per i file Python dal codice letto con ast, senza eseguirlo
  duplicato    stesso SHA-256 di un altro file recuperato: si indica il primo per offset

Non si rinomina, non si sposta e non si cancella niente: i risultati vanno nella tabella «carved_esame» e in un CSV.
I modelli non si caricano mai (niente pickle.load, niente torch.load): si leggono solo le intestazioni.
Solo libreria standard, più Pillow se presente (date EXIF)."""
import ast
import csv
import re
import sqlite3
from pathlib import Path

from custodian import identify, meta, validate

SCHEMA = """
CREATE TABLE IF NOT EXISTS carved_esame(name TEXT, part INTEGER, tipo TEXT, classe TEXT, tipo_certo INTEGER,
    estensione_diversa INTEGER, struttura TEXT, strumento TEXT, dettaglio TEXT, falso_positivo INTEGER,
    modello_ia INTEGER, data_interna TEXT, fonte_data TEXT, titolo TEXT, autore TEXT, nome_proposto TEXT,
    duplicato_di TEXT);
CREATE INDEX IF NOT EXISTS idx_carved_esame ON carved_esame(part, name);
"""
COLONNE = ["name", "part", "tipo", "classe", "tipo_certo", "estensione_diversa", "struttura", "strumento", "dettaglio",
           "falso_positivo", "modello_ia", "data_interna", "fonte_data", "titolo", "autore", "nome_proposto",
           "duplicato_di"]
MAX_PY = 2_000_000
_PULITO = re.compile(r"[^A-Za-z0-9._-]+")


def nome_python(testo):
    """-> (nome, fonte, sintassi_ok) per un sorgente Python, letto con ast (mai eseguito).

    Ordine: nome dichiarato a setup()/ArgumentParser(prog=...), prima classe pubblica, prima funzione pubblica,
    prime parole della docstring del modulo. None se il codice non dice un nome."""
    try:
        albero = ast.parse(testo)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None, None, False
    for n in ast.walk(albero):
        if isinstance(n, ast.Call):
            f = n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", "")
            chiave = {"setup": "name", "ArgumentParser": "prog"}.get(f)
            for k in n.keywords if chiave else ():
                if k.arg == chiave and isinstance(k.value, ast.Constant) and isinstance(k.value.value, str) \
                        and k.value.value.strip():
                    return k.value.value.strip(), f"{f}({chiave}=)", True
    for tipo, fonte in ((ast.ClassDef, "class"), ((ast.FunctionDef, ast.AsyncFunctionDef), "def")):
        for n in albero.body:
            if isinstance(n, tipo) and not n.name.startswith("_") and n.name != "main":
                return n.name, fonte, True
    doc = ast.get_docstring(albero)
    if doc and doc.strip():
        return " ".join(doc.strip().splitlines()[0].split()[:6]), "docstring", True
    return None, None, True


def _nome(tipo, est_orig, data, titolo):
    est = (identify.CLASSES.get(tipo, ("", []))[1] or [est_orig or "bin"])[0] or est_orig or "bin"
    t = _PULITO.sub("-", titolo or "").strip("-.")[:60]
    return f"{(data or 'undated')[:10]}_{tipo}" + (f"_{t}" if t else "") + f".{est}"


def esamina_file(percorso, nome):
    """Una riga di esame per un file recuperato (senza «part» e «duplicato_di»). Non scrive niente."""
    p = Path(percorso)
    info = identify.sniff(p)
    tipo = identify.final_type(info)
    est = p.suffix.lower().lstrip(".")
    pr = identify.photorec_name(Path(nome).name) or {}
    v = validate.check(p, tipo)
    struttura, strumento, dettaglio = v["structure"], v["validation_tool"], v["validation_detail"]
    m = meta.extract(p, tipo)
    titolo, fonte_nome = m.get("title") or pr.get("title") or m.get("camera"), None
    if tipo == "python" and p.stat().st_size <= MAX_PY:
        n, fonte_nome, ok = nome_python(p.read_text("utf-8", "replace"))
        titolo = n or titolo
        struttura, strumento = (validate.COMPLETE if ok else validate.DAMAGED), "ast.parse"
        dettaglio = ("sintassi valida" + (f"; nome da {fonte_nome}" if fonte_nome else "")) if ok \
            else "il codice non si analizza: troncato o non Python"
    info["ext_original"] = est
    falso = validate.false_positive_carve(tipo, info, p.stat().st_size, struttura, pr.get("prefix"))
    classe = identify.class_for(tipo)
    return {"name": nome, "tipo": tipo, "classe": classe, "tipo_certo": int(info.get("type_is") is not None),
            "estensione_diversa": int(identify.ext_mismatch(tipo, est)), "struttura": struttura,
            "strumento": strumento, "dettaglio": dettaglio, "falso_positivo": int(falso),
            "modello_ia": int(classe == "AI-Models"), "data_interna": m.get("date_best"),
            "fonte_data": m.get("date_source"), "titolo": titolo, "autore": m.get("author"),
            "nome_proposto": _nome(tipo, est, m.get("date_best"), titolo)}


def esamina(radice, con, cdir=None):
    """Esamina tutti i file di «carved» e riempie «carved_esame». -> riepilogo, o None se non c'è niente da esaminare."""
    radice = Path(radice)
    try:
        righe = con.execute("SELECT name, relpath, part, sha256 FROM carved ORDER BY img_offset IS NULL, img_offset, "
                            "name").fetchall()
    except sqlite3.OperationalError:
        return None
    if not righe:
        return None
    con.executescript(SCHEMA)
    con.execute("DELETE FROM carved_esame")
    primo, conti, mancanti, errori = {}, {}, 0, 0

    def piu(k):
        conti[k] = conti.get(k, 0) + 1

    for name, rel, part, sha in righe:
        f = radice / rel
        if not f.is_file():
            mancanti += 1
            continue
        try:
            r = esamina_file(f, name)
        except Exception as e:  # noqa: BLE001 - un file ostile non deve fermare l'esame degli altri
            errori += 1
            r = dict.fromkeys(COLONNE)
            r.update(name=name, tipo="?", struttura=validate.NOT_CHECKABLE, strumento="-",
                     dettaglio=f"esame non riuscito: {type(e).__name__}: {e}"[:200])
        r["part"] = part
        r["duplicato_di"] = primo.get(sha) if sha else None
        if sha:
            primo.setdefault(sha, name)
        con.execute(f"INSERT INTO carved_esame({', '.join(COLONNE)}) VALUES ({', '.join('?' * len(COLONNE))})",
                    [r.get(c) for c in COLONNE])
        piu("struttura: " + str(r["struttura"]))
        for chiave, etichetta in (("modello_ia", "modelli di IA"), ("estensione_diversa", "estensione diversa dal tipo"),
                                  ("falso_positivo", "probabili falsi positivi"), ("duplicato_di", "duplicati")):
            if r.get(chiave):
                piu(etichetta)
    con.commit()
    if cdir is not None:
        with open(Path(cdir) / "file_recuperati_esame.csv", "w", newline="", encoding="utf-8") as fh:
            wr = csv.writer(fh)
            wr.writerow(COLONNE)
            wr.writerows(con.execute(f"SELECT {', '.join(COLONNE)} FROM carved_esame ORDER BY part, name"))
    return {"file": len(righe) - mancanti, "mancanti": mancanti, "errori": errori, "conti": dict(sorted(conti.items()))}
