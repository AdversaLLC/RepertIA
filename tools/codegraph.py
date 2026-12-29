#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Hailstorm contributors
"""codegraph: a tree-sitter code graph (files, definitions, imports, calls) in SQLite, with text outlines.

Build:  codegraph.py build --db graph.db --outline DIR  name=/path/to/root [name=/path ...]
Query:  codegraph.py q --db graph.db summary
        codegraph.py q --db graph.db find NAME [ROOT]        definitions whose name contains NAME
        codegraph.py q --db graph.db callers NAME [ROOT]     where NAME is called (file:line, enclosing definition)
        codegraph.py q --db graph.db calls FILE_SUBSTR DEF   what a definition calls
        codegraph.py q --db graph.db file FILE_SUBSTR        definitions and imports of matching files
        codegraph.py q --db graph.db hubs ROOT [N]           most-called names defined in ROOT, and biggest files
        codegraph.py q --db graph.db importers MODULE [ROOT] files whose imports mention MODULE
Calls are matched by simple name only (no type resolution): treat a hit as a lead and confirm it in the source.
"""
import os
import re
import sqlite3
import sys
from pathlib import Path

import tree_sitter
import tree_sitter_language_pack as tsp

sys.dont_write_bytecode = True
LANG = {".py": "python", ".java": "java", ".rs": "rust", ".ts": "typescript", ".tsx": "tsx", ".js": "javascript",
        ".mjs": "javascript", ".sh": "bash", ".jl": "julia", ".go": "go", ".c": "c", ".h": "c", ".cpp": "cpp"}
SKIP = {".git", "node_modules", "website", "__pycache__", "target", "dist", ".venv", "venv", "site-packages"}
JS_DEF = {"function_declaration": "function", "class_declaration": "class", "method_definition": "method",
          "generator_function_declaration": "function"}
DEFS = {
    "python": {"function_definition": "function", "class_definition": "class"},
    "java": {"class_declaration": "class", "interface_declaration": "interface", "enum_declaration": "enum",
             "record_declaration": "record", "method_declaration": "method", "constructor_declaration": "constructor"},
    "rust": {"function_item": "function", "struct_item": "struct", "enum_item": "enum", "trait_item": "trait",
             "impl_item": "impl", "mod_item": "module"},
    "javascript": JS_DEF,
    "typescript": dict(JS_DEF, interface_declaration="interface", type_alias_declaration="type",
                       enum_declaration="enum"),
    "bash": {"function_definition": "function"},
    "julia": {"function_definition": "function", "struct_definition": "struct", "module_definition": "module",
              "macro_definition": "macro", "abstract_definition": "abstract"},
    "go": {"function_declaration": "function", "method_declaration": "method", "type_declaration": "type"},
    "c": {"function_definition": "function", "struct_specifier": "struct"},
}
DEFS["tsx"] = DEFS["typescript"]
DEFS["cpp"] = dict(DEFS["c"], class_specifier="class")
CALLS = {"python": ("call", "function"), "java": ("method_invocation", "name"), "rust": ("call_expression", "function"),
         "javascript": ("call_expression", "function"), "typescript": ("call_expression", "function"),
         "tsx": ("call_expression", "function"), "julia": ("call_expression", None), "go": ("call_expression", "function"),
         "c": ("call_expression", "function"), "cpp": ("call_expression", "function")}
IMPORTS = {"python": ("import_statement", "import_from_statement"), "java": ("import_declaration",),
           "rust": ("use_declaration", "extern_crate_declaration"), "javascript": ("import_statement",),
           "typescript": ("import_statement",), "tsx": ("import_statement",),
           "julia": ("import_statement", "using_statement"), "go": ("import_declaration",),
           "c": ("preproc_include",), "cpp": ("preproc_include",)}
SCHEMA = """
CREATE TABLE files(id INTEGER PRIMARY KEY, root TEXT, path TEXT, lang TEXT, lines INTEGER, bytes INTEGER, test INTEGER);
CREATE TABLE defs(id INTEGER PRIMARY KEY, file_id INTEGER, kind TEXT, name TEXT, parent TEXT, l1 INTEGER, l2 INTEGER, doc TEXT);
CREATE TABLE imports(file_id INTEGER, text TEXT);
CREATE TABLE calls(file_id INTEGER, def_id INTEGER, callee TEXT, line INTEGER);
CREATE INDEX i_defs_name ON defs(name); CREATE INDEX i_calls_callee ON calls(callee); CREATE INDEX i_defs_file ON defs(file_id);
"""
_parsers = {}


def parser(lang):
    if lang not in _parsers:
        try:
            _parsers[lang] = tree_sitter.Parser(tsp.get_language(lang))
        except Exception:  # noqa: BLE001 - grammar not available: the language is skipped
            _parsers[lang] = None
    return _parsers[lang]


def text(node, src, limit=200):
    return src[node.start_byte:node.end_byte][:limit].decode("utf-8", "replace")


def first_line(s, limit=140):
    s = re.sub(r'^[\s#/*!"\'`-]+', "", s.strip())
    return " ".join(s.split("\n", 1)[0].split())[:limit]


def def_name(node, src, lang):
    n = node.child_by_field_name("name")
    if n is None and lang == "rust" and node.type == "impl_item":
        t, tr = node.child_by_field_name("type"), node.child_by_field_name("trait")
        return (text(tr, src, 80) + " for " if tr is not None else "") + (text(t, src, 80) if t is not None else "?")
    if n is None and lang in ("c", "cpp"):
        d = node.child_by_field_name("declarator")
        while d is not None and d.child_by_field_name("declarator") is not None:
            d = d.child_by_field_name("declarator")
        n = d
    if n is None and lang == "julia":
        for c in node.children:
            if c.type in ("signature", "call_expression", "identifier", "type_head"):
                return re.split(r"[({\s]", text(c, src, 120).strip())[0]
    return text(n, src, 120) if n is not None else None


def doc_of(node, src, lang):
    if lang == "python":
        body = node.child_by_field_name("body")
        if body is not None and body.named_child_count:
            st = body.named_children[0]
            if st.type == "expression_statement" and st.named_child_count and st.named_children[0].type == "string":
                return first_line(text(st.named_children[0], src, 400))
        return ""
    p = node.prev_sibling
    if p is not None and "comment" in p.type:
        return first_line(text(p, src, 400))
    return ""


def callee_name(node, src, field):
    f = node.child_by_field_name(field) if field else (node.named_children[0] if node.named_child_count else None)
    if f is None:
        return None
    t = re.split(r"[^\w.:!?]", text(f, src, 160).strip())[0]
    t = re.split(r"[.:]+", t)[-1]
    return t if t and re.match(r"[A-Za-z_]\w*[!?]?$", t) else None


def index_file(con, root, base, path, lang):
    try:
        src = path.read_bytes()
    except OSError:
        return
    if len(src) > 1_500_000:
        return
    p = parser(lang)
    if p is None:
        return
    rel = str(path.relative_to(base))
    is_test = int(bool(re.search(r"(^|/)(tests?|__tests__|spec)(/|$)|(^|/)test_|_test\.|\.test\.|\.spec\.", rel)))
    fid = con.execute("INSERT INTO files(root, path, lang, lines, bytes, test) VALUES (?,?,?,?,?,?)",
                      (root, rel, lang, src.count(b"\n") + 1, len(src), is_test)).lastrowid
    defs, calls, imps = DEFS.get(lang, {}), CALLS.get(lang), IMPORTS.get(lang, ())
    stack = [(p.parse(src).root_node, None, None)]
    while stack:
        node, parent, did = stack.pop()
        t = node.type
        if t in defs:
            name = def_name(node, src, lang)
            if name:
                did = con.execute("INSERT INTO defs(file_id, kind, name, parent, l1, l2, doc) VALUES (?,?,?,?,?,?,?)",
                                  (fid, defs[t], name, parent, node.start_point[0] + 1, node.end_point[0] + 1,
                                   doc_of(node, src, lang))).lastrowid
                parent = name
        elif lang in ("javascript", "typescript", "tsx") and t == "variable_declarator":
            v = node.child_by_field_name("value")
            if v is not None and v.type in ("arrow_function", "function_expression", "function"):
                name = def_name(node, src, lang)
                if name:
                    did = con.execute("INSERT INTO defs(file_id, kind, name, parent, l1, l2, doc) VALUES (?,?,?,?,?,?,?)",
                                      (fid, "function", name, parent, node.start_point[0] + 1, node.end_point[0] + 1,
                                       "")).lastrowid
                    parent = name
        elif calls and t == calls[0]:
            c = callee_name(node, src, calls[1])
            if c:
                con.execute("INSERT INTO calls VALUES (?,?,?,?)", (fid, did, c, node.start_point[0] + 1))
        elif t in imps:
            con.execute("INSERT INTO imports VALUES (?,?)", (fid, " ".join(text(node, src, 240).split())))
            continue
        for ch in node.children:
            stack.append((ch, parent, did))


def build(db, outline, roots):
    if os.path.exists(db):
        os.remove(db)
    con = sqlite3.connect(db)
    con.executescript(SCHEMA)
    for spec in roots:
        root, base = spec.split("=", 1)
        base = Path(base)
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP)
            for fn in sorted(filenames):
                lang = LANG.get(Path(fn).suffix.lower())
                if lang:
                    index_file(con, root, base, Path(dirpath) / fn, lang)
        con.commit()
    if outline:
        Path(outline).mkdir(parents=True, exist_ok=True)
        for (root,) in con.execute("SELECT DISTINCT root FROM files").fetchall():
            with open(Path(outline) / f"{root}.md", "w", encoding="utf-8") as fh:
                fh.write(f"# Outline of `{root}` (tree-sitter; line ranges; nested definitions indented)\n")
                for fid, path, lang, lines, test in con.execute(
                        "SELECT id, path, lang, lines, test FROM files WHERE root=? ORDER BY path", (root,)).fetchall():
                    fh.write(f"\n## {path} ({lang}, {lines} lines{', test' if test else ''})\n")
                    rows = con.execute("SELECT kind, name, parent, l1, l2, doc FROM defs WHERE file_id=? ORDER BY l1",
                                       (fid,)).fetchall()
                    for kind, name, parent, l1, l2, doc in rows[:80]:
                        fh.write(f"{'  ' if parent else ''}- L{l1}-{l2} {kind} {name}" + (f" - {doc}" if doc else "") + "\n")
                    if len(rows) > 80:
                        fh.write(f"- ... {len(rows) - 80} more definitions (use `file` query)\n")
    summary(con)


def summary(con):
    print("root | lang | files | lines | defs | calls")
    for r in con.execute(
            "SELECT f.root, f.lang, COUNT(*), SUM(f.lines), (SELECT COUNT(*) FROM defs d JOIN files g ON g.id=d.file_id "
            "WHERE g.root=f.root AND g.lang=f.lang), (SELECT COUNT(*) FROM calls c JOIN files g ON g.id=c.file_id "
            "WHERE g.root=f.root AND g.lang=f.lang) FROM files f GROUP BY 1, 2 ORDER BY 1, 4 DESC"):
        print(" | ".join(str(x) for x in r))


def query(db, args):
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    cmd, a = args[0], args[1:]
    root = lambda i: (" AND f.root=?", [a[i]]) if len(a) > i else ("", [])  # noqa: E731

    def show(sql, params, fmt, cap=60):
        rows = con.execute(sql, params).fetchall()
        for r in rows[:cap]:
            print(fmt(r))
        print(f"({len(rows)} rows" + (f", first {cap} shown" if len(rows) > cap else "") + ")")

    if cmd == "summary":
        summary(con)
    elif cmd == "find":
        w, p = root(1)
        show("SELECT f.root, f.path, d.l1, d.l2, d.kind, d.name, d.parent, d.doc FROM defs d JOIN files f ON f.id=d.file_id "
             f"WHERE d.name LIKE ?{w} ORDER BY f.root, f.path, d.l1", ["%" + a[0] + "%"] + p,
             lambda r: f"{r[0]}:{r[1]}:{r[2]}-{r[3]} {r[4]} {(r[6] + '.') if r[6] else ''}{r[5]}" + (f" - {r[7]}" if r[7] else ""))
    elif cmd == "callers":
        w, p = root(1)
        show("SELECT f.root, f.path, c.line, d.name FROM calls c JOIN files f ON f.id=c.file_id LEFT JOIN defs d ON d.id=c.def_id "
             f"WHERE c.callee=?{w} ORDER BY f.root, f.path, c.line", [a[0]] + p,
             lambda r: f"{r[0]}:{r[1]}:{r[2]} in {r[3] or '(top level)'}")
    elif cmd == "calls":
        show("SELECT DISTINCT c.callee, MIN(c.line) FROM calls c JOIN defs d ON d.id=c.def_id JOIN files f ON f.id=c.file_id "
             "WHERE f.path LIKE ? AND d.name=? GROUP BY 1 ORDER BY 2", ["%" + a[0] + "%", a[1]],
             lambda r: f"L{r[1]} {r[0]}", 120)
    elif cmd == "file":
        for fid, rt, path, lang, lines in con.execute("SELECT id, root, path, lang, lines FROM files WHERE path LIKE ? LIMIT 6",
                                                      ("%" + a[0] + "%",)).fetchall():
            print(f"== {rt}:{path} ({lang}, {lines} lines)")
            print("imports: " + "; ".join(x[0] for x in con.execute("SELECT text FROM imports WHERE file_id=? LIMIT 40", (fid,))))
            for kind, name, parent, l1, l2, doc in con.execute(
                    "SELECT kind, name, parent, l1, l2, doc FROM defs WHERE file_id=? ORDER BY l1 LIMIT 200", (fid,)):
                print(f"{'  ' if parent else ''}L{l1}-{l2} {kind} {name}" + (f" - {doc}" if doc else ""))
    elif cmd == "hubs":
        n = int(a[1]) if len(a) > 1 else 25
        print("most-called names defined in this root (name, call sites, defined at):")
        show("SELECT d.name, COUNT(c.rowid), MIN(f.path || ':' || d.l1) FROM defs d JOIN files f ON f.id=d.file_id "
             "JOIN calls c ON c.callee=d.name JOIN files g ON g.id=c.file_id AND g.root=f.root "
             "WHERE f.root=? AND f.test=0 AND LENGTH(d.name)>3 GROUP BY d.name ORDER BY 2 DESC LIMIT ?", [a[0], n],
             lambda r: f"{r[1]:5d}  {r[0]}  ({r[2]})", n)
        print("largest non-test files (lines, definitions):")
        show("SELECT f.path, f.lines, (SELECT COUNT(*) FROM defs d WHERE d.file_id=f.id) FROM files f WHERE f.root=? AND f.test=0 "
             "ORDER BY f.lines DESC LIMIT ?", [a[0], n], lambda r: f"{r[1]:6d} {r[2]:4d}  {r[0]}", n)
    elif cmd == "importers":
        w, p = root(1)
        show(f"SELECT DISTINCT f.root, f.path FROM imports i JOIN files f ON f.id=i.file_id WHERE i.text LIKE ?{w} ORDER BY 1, 2",
             ["%" + a[0] + "%"] + p, lambda r: f"{r[0]}:{r[1]}")
    else:
        print(__doc__)


if __name__ == "__main__":
    argv = sys.argv[1:]
    if not argv or argv[0] not in ("build", "q"):
        sys.exit(__doc__)
    db = argv[argv.index("--db") + 1]
    if argv[0] == "build":
        outline = argv[argv.index("--outline") + 1] if "--outline" in argv else None
        build(db, outline, [x for x in argv[1:] if "=" in x and not x.startswith("--")])
    else:
        query(db, [x for i, x in enumerate(argv[1:]) if x != "--db" and argv[i] != "--db"])
