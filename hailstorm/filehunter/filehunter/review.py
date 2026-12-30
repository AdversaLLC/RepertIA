"""Review recovered files against what is on the drive now, then act on them.

For every recovered file:
  on-drive   identical bytes already exist on the drive        -> nothing to do (hidden by default)
  changed    a file with the same path/name exists but differs  -> diff it; revert or keep both
  deleted    nothing like it is on the drive                    -> restore (to its old place if known)
  duplicate  same bytes as another recovered file               -> hidden
plus: integrity (complete/truncated/damaged -> repair), photo-vs-icon classification,
project provenance (git blob match), encrypted-file detection.

All actions copy, never move or delete originals; anything they overwrite is backed
up first, and every action is journaled so it can be undone.
"""
from __future__ import annotations

import csv
import difflib
import hashlib
import json
import os
import shutil
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field

from . import encrypted, imageclass, integrity, provenance, repair
from .scanner import Excluder, human, iter_files
from .signatures import TYPES, detect, entropy

IMAGE_TYPES = {"jpeg", "png", "gif", "bmp", "webp", "tiff", "heic"}
TEXT_TYPES = {"python", "markdown", "json", "html", "txt", "code", "ipynb"}


@dataclass
class Item:
    id: int
    path: str                      # recovered file
    size: int
    type: str = ""
    label: str = ""
    note: str = ""
    sha256: str = ""
    original: str = ""             # original path, if the recovery tool knew it
    status: str = ""               # on-drive | changed | deleted | duplicate
    live_path: str = ""
    similarity: float | None = None
    diff: str = ""                 # e.g. "+12 -3 lines"
    integrity: str = ""
    integrity_note: str = ""
    image: dict = field(default_factory=dict)
    provenance: dict = field(default_factory=dict)
    encrypted: dict = field(default_factory=dict)
    dup_of: int | None = None
    actions: list = field(default_factory=list)
    done: list = field(default_factory=list)


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(4 << 20), b""):
            h.update(b)
    return h.hexdigest()


def _original_paths(rec_dir: str) -> dict:
    """recoverx's recovery_report.csv maps each written file to its original path."""
    out = {}
    rep = os.path.join(rec_dir, "recovery_report.csv")
    if os.path.exists(rep):
        with open(rep, newline="", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                if row.get("output") and row.get("method", "") != "carve":
                    out[os.path.abspath(row["output"])] = row["path"]
    return out


def _text(path, limit=400_000):
    with open(path, "rb") as f:
        return f.read(limit).decode("utf-8", "replace")


class Session:
    def __init__(self, recovered, live_roots, session_dir, repo_roots=None, workers=8, log=print):
        self.recovered = [os.path.abspath(r) for r in recovered]
        self.live_roots = [os.path.abspath(r) for r in live_roots]
        self.dir = os.path.abspath(session_dir)
        self.repo_roots = [os.path.abspath(r) for r in (repo_roots or live_roots)]
        self.workers = workers
        self.log = log
        self.items: list[Item] = []
        self.projects = []
        os.makedirs(self.dir, exist_ok=True)

    # ------------------------------------------------------------------ analysis
    def analyze(self):
        t0 = time.time()
        origin = {}
        for rd in self.recovered:
            origin.update(_original_paths(rd))
        excl = Excluder([self.dir], default_skips=False)
        paths = []
        for rd in self.recovered:
            for p, st in iter_files([rd], excl):
                bn = os.path.basename(p)
                # skip only the recovery tools' own reports in the top folder, never recovered CSVs
                if os.path.dirname(os.path.abspath(p)) == rd and (bn == "recovery_report.csv" or
                                                                  (bn.startswith("carved-") and bn.endswith(".csv"))):
                    continue
                paths.append((p, st.st_size))
        self.log(f"Reviewing {len(paths):,} recovered files ...")

        def first_pass(arg):
            i, (p, size) = arg
            it = Item(i, p, size)
            it.type, it.note = detect(p, size)
            it.label = TYPES[it.type].label
            it.original = origin.get(os.path.abspath(p), "")
            it.sha256 = _sha256(p)
            st, msg = integrity.check(p, it.type, it.note, size)
            it.integrity, it.integrity_note = st, msg
            if it.type in IMAGE_TYPES:
                it.image = imageclass.classify(p)
            enc = encrypted.detect(p)
            if not enc and it.type in ("unknown",) and encrypted.looks_like_container(p, size, entropy):
                enc = {"kind": "possible VeraCrypt/TrueCrypt container", "detail": "pure random data, no header",
                       "open_with": "veracrypt --text --mount FILE /mnt/vc --mount-options=readonly"}
            it.encrypted = enc or {}
            return it

        with ThreadPoolExecutor(self.workers) as pool:
            self.items = list(pool.map(first_pass, enumerate(paths)))

        # duplicates among recovered files
        first: dict[str, Item] = {}
        for it in sorted(self.items, key=lambda x: (not x.original, x.path)):
            if it.sha256 in first:
                it.status, it.dup_of = "duplicate", first[it.sha256].id
            else:
                first[it.sha256] = it

        # index the live drive
        self.log("Indexing the live drive ...")
        by_size, by_name = {}, {}
        lex = Excluder(self.recovered + [self.dir], default_skips=True)
        for p, st in iter_files(self.live_roots, lex):
            by_size.setdefault(st.st_size, []).append(p)
            by_name.setdefault(os.path.basename(p).lower(), []).append(p)
        live_hash: dict[str, str] = {}

        def lhash(p):
            if p not in live_hash:
                try:
                    live_hash[p] = _sha256(p)
                except OSError:
                    live_hash[p] = ""
            return live_hash[p]

        for it in self.items:
            if it.status == "duplicate":
                continue
            same = next((p for p in by_size.get(it.size, []) if lhash(p) == it.sha256), None)
            if same:
                it.status, it.live_path = "on-drive", same
                continue
            cand = None
            if it.original:
                for root in self.live_roots:
                    p = os.path.join(root, it.original)
                    if os.path.isfile(p):
                        cand = p
                        break
            name = os.path.basename(it.original or it.path).lower()
            if not cand and by_name.get(name) and not name.startswith(("_", "f0", "f1")):
                opts = by_name[name]
                parent = os.path.basename(os.path.dirname(it.original)).lower() if it.original else ""
                cand = next((p for p in opts if os.path.basename(os.path.dirname(p)).lower() == parent), None) or \
                    (opts[0] if len(opts) == 1 else None)
            if cand:
                it.live_path = cand
                if it.type in TEXT_TYPES:
                    a, b = _text(it.path).splitlines(), _text(cand).splitlines()
                    sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
                    it.similarity = round(sm.ratio(), 3)
                    plus = minus = 0
                    for tag, i1, i2, j1, j2 in sm.get_opcodes():
                        if tag != "equal":
                            minus += j2 - j1
                            plus += i2 - i1
                    it.diff = f"recovered has +{plus} / -{minus} lines vs the live file"
                it.status = "changed" if (it.similarity is None or it.similarity >= 0.3) else "deleted"
                if it.status == "deleted":
                    it.live_path = ""
            else:
                it.status = "deleted"

        # provenance for code / text
        self.log("Matching code to projects ...")
        self.projects = provenance.find_projects(self.repo_roots)
        blobs = provenance.BlobIndex(self.projects)
        for it in self.items:
            if it.status != "duplicate" and (it.type in TEXT_TYPES or os.path.splitext(it.original or it.path)[1].lower() in provenance.CODE_EXT):
                if it.size <= 5_000_000:
                    with open(it.path, "rb") as f:
                        it.provenance = provenance.attribute(os.path.basename(it.original or it.path), f.read(), self.projects, blobs)
        for it in self.items:
            it.actions = self._suggest(it)
        self.save()
        self.log(f"Done in {time.time() - t0:.1f}s.")
        return self

    def _suggest(self, it: Item) -> list:
        acts = []
        if it.status == "deleted":
            acts.append("restore")
        if it.status == "changed":
            acts += ["revert", "save-copy"]
        if it.integrity in ("truncated", "damaged", "suspect") or "extra after the end" in it.integrity_note:
            acts.append("repair")
        if it.encrypted:
            acts.append("decrypt")
        return acts

    # ------------------------------------------------------------------ persistence
    def save(self):
        with open(os.path.join(self.dir, "session.json"), "w", encoding="utf-8") as fh:
            json.dump({"recovered": self.recovered, "live_roots": self.live_roots,
                       "projects": [{"name": p.name, "root": p.root, "remote": p.remote, "kinds": p.kinds} for p in self.projects],
                       "items": [asdict(i) for i in self.items]}, fh, indent=1)
        with open(os.path.join(self.dir, "review.csv"), "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["id", "status", "type", "size", "recovered_path", "original", "live_path", "diff",
                        "integrity", "image_kind", "project", "project_path", "provenance", "encrypted", "suggested"])
            for i in self.items:
                w.writerow([i.id, i.status, i.type, i.size, i.path, i.original, i.live_path, i.diff, i.integrity,
                            i.image.get("kind", ""), i.provenance.get("project", ""), i.provenance.get("path", ""),
                            i.provenance.get("how", ""), i.encrypted.get("kind", ""), " ".join(i.actions)])

    @classmethod
    def load(cls, session_dir, log=print):
        d = json.load(open(os.path.join(session_dir, "session.json"), encoding="utf-8"))
        s = cls(d["recovered"], d["live_roots"], session_dir, log=log)
        s.items = [Item(**x) for x in d["items"]]
        s.projects_info = d.get("projects", [])
        return s

    # ------------------------------------------------------------------ actions
    def _journal(self, rec: dict):
        rec["time"] = time.strftime("%Y-%m-%d %H:%M:%S")
        with open(os.path.join(self.dir, "actions.jsonl"), "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec) + "\n")

    def item(self, iid: int) -> Item:
        return self.items[iid]

    def restore_target(self, it: Item) -> str:
        if it.original and self.live_roots:
            p = os.path.join(self.live_roots[0], it.original)
            if not os.path.exists(p):
                return p
        rel = it.original or os.path.basename(it.path)
        return os.path.join(self.dir, "restored", rel)

    def act(self, iid: int, action: str, dest: str = "", password: str = "") -> tuple[bool, str]:
        it = self.item(iid)
        if action == "restore":
            dst = dest or self.restore_target(it)
            if os.path.exists(dst):
                return False, f"{dst} already exists; nothing overwritten"
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(it.path, dst)
            self._journal({"op": "restore", "id": iid, "dst": dst, "sha256": it.sha256})
            it.done.append(f"restored to {dst}")
            msg = f"restored to {dst}"
        elif action == "revert":
            if not it.live_path or not os.path.isfile(it.live_path):
                return False, "no live file to revert"
            bdir = os.path.join(self.dir, "backups")
            os.makedirs(bdir, exist_ok=True)
            backup = os.path.join(bdir, f"{iid}-{int(time.time())}-{os.path.basename(it.live_path)}")
            shutil.copy2(it.live_path, backup)
            shutil.copy2(it.path, it.live_path)
            self._journal({"op": "revert", "id": iid, "dst": it.live_path, "backup": backup, "sha256": it.sha256})
            it.done.append(f"reverted {it.live_path} (backup {backup})")
            msg = f"reverted {it.live_path}; previous version backed up"
        elif action == "save-copy":
            base = dest or (os.path.splitext(it.live_path or it.path)[0] + ".recovered" + os.path.splitext(it.path)[1])
            dst, n = base, 2
            while os.path.exists(dst):
                stem, ext = os.path.splitext(base)
                dst, n = f"{stem} ({n}){ext}", n + 1
            shutil.copy2(it.path, dst)
            self._journal({"op": "restore", "id": iid, "dst": dst, "sha256": it.sha256})
            it.done.append(f"saved copy as {dst}")
            msg = f"saved as {dst}"
        elif action == "repair":
            out = os.path.join(self.dir, "repaired", f"{iid}-{os.path.basename(it.original or it.path)}")
            os.makedirs(os.path.dirname(out), exist_ok=True)
            ok, msg = repair.repair(it.path, out, it.type)
            if not ok:
                return False, msg
            st, note = integrity.check(out, it.type, it.note, os.path.getsize(out))
            self._journal({"op": "repair", "id": iid, "dst": out, "result": st})
            it.done.append(f"repaired -> {out} ({st or 'unchecked'})")
            msg = f"{msg}; result: {st or 'not structurally checkable'} -> {out}"
        elif action == "decrypt":
            if "ZIP" not in it.encrypted.get("kind", ""):
                return False, f"open it with: {it.encrypted.get('open_with', '')}"
            out = os.path.join(self.dir, "decrypted", str(iid))
            ok, msg, files = encrypted.decrypt_zip(it.path, password, out)
            if not ok:
                return False, msg
            self._journal({"op": "decrypt", "id": iid, "dst": out, "files": files})
            it.done.append(f"decrypted into {out}")
            msg = f"{msg} into {out}"
        else:
            return False, f"unknown action {action}"
        self.save()
        return True, msg

    def undo_last(self) -> tuple[bool, str]:
        jp = os.path.join(self.dir, "actions.jsonl")
        if not os.path.exists(jp):
            return False, "nothing to undo"
        lines = open(jp, encoding="utf-8").read().splitlines()
        while lines:
            rec = json.loads(lines[-1])
            if rec.get("undone"):
                lines.pop()
                continue
            op, dst = rec["op"], rec["dst"]
            if op == "restore":
                if os.path.exists(dst) and _sha256(dst) == rec["sha256"]:
                    os.remove(dst)
                    msg = f"removed restored file {dst}"
                else:
                    return False, f"{dst} changed since it was restored; left alone"
            elif op == "revert":
                shutil.copy2(rec["backup"], dst)
                msg = f"put back the previous {dst}"
            elif op == "repair":
                if os.path.exists(dst):
                    os.remove(dst)
                msg = f"removed repaired copy {dst}"
            elif op == "decrypt":
                shutil.rmtree(dst, ignore_errors=True)
                msg = f"removed decrypted folder {dst}"
            else:
                msg = "skipped"
            rec["undone"] = True
            lines[-1] = json.dumps(rec)
            open(jp, "w", encoding="utf-8").write("\n".join(lines) + "\n")
            it = self.items[rec["id"]]
            it.done.append(f"undone: {op}")
            self.save()
            return True, msg
        return False, "nothing to undo"

    def summary(self) -> str:
        from collections import Counter
        live = [i for i in self.items if i.status != "duplicate"]
        st = Counter(i.status for i in self.items)
        img = Counter(i.image.get("kind") for i in live if i.image)
        lines = [f"{len(self.items):,} recovered files: {st['deleted']:,} not on the drive (restorable), "
                 f"{st['changed']:,} older/different versions of live files, {st['on-drive']:,} already on the drive, "
                 f"{st['duplicate']:,} duplicates of other recovered files."]
        if img:
            lines.append("Images: " + ", ".join(f"{n} {k}" for k, n in img.most_common()))
        prov = [i for i in live if i.provenance]
        if prov:
            exact = sum(1 for i in prov if i.provenance.get("how") == "git blob match")
            lines.append(f"Code: {len(prov)} files traced to projects ({exact} exact git matches) across "
                         f"{len({i.provenance['project'] for i in prov})} projects.")
        bad = [i for i in live if i.integrity in ("truncated", "damaged", "suspect")]
        if bad:
            lines.append(f"{len(bad)} damaged/truncated files can be repaired.")
        enc = [i for i in live if i.encrypted]
        if enc:
            lines.append(f"{len(enc)} encrypted files/containers (need their key).")
        return "\n".join(lines)
