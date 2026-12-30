#!/usr/bin/env python3
"""Self-verifying data recovery pipeline.

    sudo python3 recover_verify.py SOURCE OUTDIR [--recoverx PATH] [--no-carve]

SOURCE is a device (/dev/sdX) or an existing image. The source is only ever READ
(by ddrescue); everything else works on the image copy.

Steps (each result lands in OUTDIR/manifest.csv and OUTDIR/SUMMARY.md):
 1 image   ddrescue fast pass + 3 retry passes with a mapfile; sha256 of the image
 2 recover TSK (fls/tsk_recover) per partition: allocated + deleted, with paths;
           recoverx undelete as an independent second engine (if available);
           carving: PhotoRec (DFXML byte runs) and foremost (audit offsets)
 3 sort    bucket by true type (magic bytes) / original path, else type/offset;
           SHA-256 dedupe (one kept copy; duplicates still get manifest rows)
 4 verify  allocated: hashdeep audit vs. the image mounted read-only
           deleted:   parses + agreement between TSK and recoverx
           carved:    re-extract the byte runs from the image and compare the
                      SHA-256; parses; blkstat says the first block is unallocated
 5 report  manifest.csv (recovered_path, sha256, source, method, verified, notes)
           + SUMMARY.md with counts and every failure reason
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
for cand in (os.path.join(HERE, "..", "filehunter"), os.path.join(HERE, "filehunter")):
    if os.path.isdir(os.path.join(cand, "filehunter")):
        sys.path.insert(0, os.path.abspath(cand))
from filehunter import integrity                   # noqa: E402  structural parse checks
from filehunter.signatures import TYPES, detect    # noqa: E402  true type from magic bytes

PRIORITY = {"tsk-allocated": 0, "tsk-deleted": 1, "recoverx": 2, "photorec": 3, "foremost": 4}


def sh(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, errors="replace", **kw)


def sha256(path, chunk=4 << 20):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(chunk), b""):
            h.update(b)
    return h.hexdigest()


class Pipeline:
    def __init__(self, source, out, recoverx=None, carve=True, log=print, imager="ddrescue", inject_bad=None):
        self.source, self.out = os.path.abspath(source), os.path.abspath(out)
        self.recoverx, self.carve, self.log = recoverx, carve, log
        # imager: "ddrescue" (default) or "recoverx" (same mapfile format; also
        # the only way to fault-test here, via its --inject-bad test hook)
        self.imager, self.inject_bad = imager, inject_bad
        self.rows: list[dict] = []
        self.checks: list[tuple] = []          # (check, status, detail)
        self.case = {}
        os.makedirs(self.out, exist_ok=True)

    # ------------------------------------------------------------------ 1. image
    def image(self):
        img, mapf = os.path.join(self.out, "image.img"), os.path.join(self.out, "image.mapfile")
        if self.imager == "recoverx":
            self.log("[1] imaging with recoverx image ...")
            extra = ["--inject-bad", self.inject_bad] if self.inject_bad else []
            r1 = sh([self.recoverx, "image", self.source, img, "--map", mapf, "--retries", "3", *extra])
            r2 = r1
        else:
            self.log("[1] imaging with ddrescue ...")
            direct = ["-d"] if self.source.startswith("/dev/") else []
            r1 = sh(["ddrescue", "-n", *direct, self.source, img, mapf])
            r2 = sh(["ddrescue", "-r3", *direct, self.source, img, mapf])
        bad = nontried = 0
        for line in open(mapf):
            m = re.match(r"\s*(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+([?*/\-+])", line)
            if m:
                size = int(m.group(2), 16)
                bad += size if m.group(3) == "-" else 0
                nontried += size if m.group(3) in "?*/" else 0
        self.img = img
        self.case.update(source=self.source, image=img, mapfile=mapf, image_size=os.path.getsize(img),
                         image_sha256=sha256(img), bad_bytes=bad, untried_bytes=nontried,
                         ddrescue_rc=[r1.returncode, r2.returncode])
        if not self.source.startswith("/dev/") and bad == 0:
            same = sha256(self.source) == self.case["image_sha256"]
            self.checks.append(("image == source (sha256)", "pass" if same else "fail",
                                "source re-hashed after imaging"))
        else:
            self.checks.append(("image == source (sha256)", "not checked",
                                "source is a device or has bad sectors; image hash recorded instead"))
        self.checks.append(("unreadable bytes in source", "pass" if bad == 0 else "fail",
                            f"{bad:,} bad bytes, {nontried:,} untried (mapfile)"))
        json.dump(self.case, open(os.path.join(self.out, "case.json"), "w"), indent=1)

    # ------------------------------------------------------------------ partitions
    def partitions(self):
        parts = []
        mm = sh(["mmls", self.img])
        for line in mm.stdout.splitlines():
            m = re.match(r"\s*\d+:\s+(\d+:\d+|Meta|-------)\s+(\d+)\s+(\d+)\s+(\d+)\s+(.*)", line)
            if m and m.group(1) not in ("Meta", "-------"):
                parts.append({"start_sector": int(m.group(2)), "length": int(m.group(4)), "desc": m.group(5).strip()})
        if not parts:
            parts = [{"start_sector": 0, "length": self.case["image_size"] // 512, "desc": "whole image"}]
        for i, p in enumerate(parts):
            p["id"] = f"p{i + 1}"
            p["ftype"] = []
            fs = sh(["fsstat", "-o", str(p["start_sector"]), self.img]).stdout
            t = re.search(r"File System Type:\s*(\S+)", fs)
            if not t:   # TSK autodetect can refuse a healthy volume; retry with the partition table's hint
                d = p["desc"].lower()
                for hint, ft in (("fat32", "fat32"), ("fat16", "fat16"), ("fat12", "fat12"), ("fat", "fat"),
                                 ("ntfs", "ntfs"), ("exfat", "exfat"), ("linux", "ext")):
                    if hint in d:
                        fs = sh(["fsstat", "-f", ft, "-o", str(p["start_sector"]), self.img]).stdout
                        t = re.search(r"File System Type:\s*(\S+)", fs)
                        if t:
                            p["ftype"] = ["-f", ft]
                            break
            p["fs"] = t.group(1) if t else ""
            unit = re.search(r"Cluster Size:\s*(\d+)", fs) or re.search(r"Block Size:\s*(\d+)", fs)
            sect = re.search(r"Sector Size:\s*(\d+)", fs)
            # TSK addresses FAT by sector, NTFS by cluster, ext by block
            p["unit"] = int(sect.group(1)) if p["fs"].startswith("FAT") and sect else (int(unit.group(1)) if unit else 512)
        self.parts = [p for p in parts if p["fs"]]
        self.log(f"    partitions with a file system: {[(p['id'], p['fs']) for p in self.parts]}")

    # ------------------------------------------------------------------ 2a. TSK
    def tsk(self):
        self.log("[2] file-system recovery (TSK) ...")
        for p in self.parts:
            off = str(p["start_sector"])
            listing = sh(["fls", *p["ftype"], "-r", "-p", "-o", off, self.img]).stdout
            meta = {}
            for line in listing.splitlines():
                m = re.match(r"(\S)/(\S)\s+(\*\s+)?([\d-]+)(?:\(realloc\))?:\s+(.*)", line)
                if m and m.group(1) == "r":
                    meta.setdefault(m.group(5), []).append({"inode": m.group(4).split("-")[0], "deleted": bool(m.group(3))})
            p["meta"] = meta
            for mode, method in (("-a", "tsk-allocated"), ("", "tsk-deleted")):
                dst = os.path.join(self.out, "raw", p["id"], method)
                os.makedirs(dst, exist_ok=True)
                sh(["tsk_recover", *p["ftype"], *([mode] if mode else []), "-o", off, self.img, dst])
                for dp, _, fs in os.walk(dst):
                    for f in fs:
                        full = os.path.join(dp, f)
                        rel = os.path.relpath(full, dst).replace(os.sep, "/")
                        cands = [x for x in meta.get(rel, []) if x["deleted"] == (method == "tsk-deleted")] or meta.get(rel, [{}])
                        self._add(full, method, p, src_path=rel, inode=cands[0].get("inode", ""))

    # ------------------------------------------------------------------ 2b. recoverx
    def run_recoverx(self):
        if not (self.recoverx and os.path.exists(self.recoverx)):
            self.checks.append(("second undelete engine (recoverx)", "not checked", "recoverx binary not given"))
            return
        self.log("[2] independent undelete (recoverx) ...")
        dst = os.path.join(self.out, "raw", "recoverx")
        sh([self.recoverx, "undelete", self.img, "-o", dst])
        rep = os.path.join(dst, "recovery_report.csv")
        if not os.path.exists(rep):
            return
        for row in csv.DictReader(open(rep, newline="")):
            if row.get("status") == "recovered" and row.get("output"):
                part = next((p for p in self.parts if f"_{p['start_sector'] * 512}" in row["partition"]), None)
                self._add(row["output"], "recoverx", part, src_path=row["path"], note=row.get("layout", ""))

    # ------------------------------------------------------------------ 2c. carving
    def carving(self):
        if not self.carve:
            return
        self.log("[2] carving (PhotoRec, foremost) ...")
        pr = os.path.join(self.out, "raw", "photorec")
        os.makedirs(pr, exist_ok=True)
        sh(["photorec", "/log", "/d", os.path.join(pr, "recup"), "/cmd", self.img, "partition_none,search"], cwd=pr)
        for rep in sorted(p for p in (os.path.join(pr, d, "report.xml") for d in os.listdir(pr)) if os.path.exists(p)):
            for fo in ET.parse(rep).getroot().iter():
                if not fo.tag.endswith("fileobject"):
                    continue
                name = next((c.text for c in fo if c.tag.endswith("filename")), None)
                runs = [(int(br.get("img_offset")), int(br.get("len"))) for br in fo.iter()
                        if br.tag.endswith("byte_run") and br.get("img_offset")]
                path = os.path.join(os.path.dirname(rep), name) if name and not os.path.isabs(name) else name
                if path and os.path.exists(path):
                    self._add(path, "photorec", None, runs=runs)
        fm = os.path.join(self.out, "raw", "foremost")
        sh(["foremost", "-Q", "-i", self.img, "-o", fm])
        audit = os.path.join(fm, "audit.txt")
        if os.path.exists(audit):
            for line in open(audit, errors="replace"):
                m = re.match(r"\s*\d+:\s+(\S+)\s+(\S+ \S+|\S+)\s+(\d+)", line)
                if m:
                    name, off = m.group(1), int(m.group(3))
                    ext = os.path.splitext(name)[1].lstrip(".")
                    path = os.path.join(fm, ext, name)
                    if os.path.exists(path):
                        self._add(path, "foremost", None, runs=[(off, os.path.getsize(path))])

    # ------------------------------------------------------------------ helpers
    def _add(self, path, method, part, src_path="", inode="", runs=None, note=""):
        size = os.path.getsize(path)
        typ, _ = detect(path, size)
        self.rows.append({"raw": path, "size": size, "sha256": sha256(path), "type": typ, "method": method,
                          "part": part, "src_path": src_path, "inode": inode, "runs": runs or [],
                          "notes": [note] if note else [], "verified": "", "status": ""})

    def _part_of(self, offset):
        for p in self.parts:
            s = p["start_sector"] * 512
            if s <= offset < s + p["length"] * 512:
                return p
        return None

    def _allocated(self, offset) -> str:
        p = self._part_of(offset)
        if not p:
            return "outside any file system"
        blk = (offset - p["start_sector"] * 512) // p["unit"]
        out = sh(["blkstat", *p["ftype"], "-o", str(p["start_sector"]), self.img, str(blk)]).stdout
        return "unallocated" if "Not Allocated" in out else ("allocated" if "Allocated" in out else "unknown")

    # ------------------------------------------------------------------ 3. sort + dedupe
    def organise(self):
        self.log("[3] sorting and de-duplicating ...")
        keep: dict[str, dict] = {}
        for r in sorted(self.rows, key=lambda r: PRIORITY[r["method"]]):
            if r["size"] == 0:
                r["status"], r["verified"] = "empty", "N"
                r["notes"].append("zero-length file")
                continue
            if r["sha256"] in keep:
                k = keep[r["sha256"]]
                r["status"], r["dest"] = "duplicate", k["dest"]
                r["notes"].append(f"same bytes as {k['method']} copy")
                k.setdefault("also", []).append(r["method"])
                continue
            keep[r["sha256"]] = r
            if r["method"] == "tsk-deleted" and os.path.basename(r["src_path"]).startswith("_"):
                better = next((x for x in self.rows if x["method"] == "recoverx" and x["sha256"] == r["sha256"]
                               and not os.path.basename(x["src_path"]).startswith("_")), None)
                if better:
                    r["notes"].append(f"name from recoverx (TSK lost the first letter: {os.path.basename(r['src_path'])})")
                    r["src_path"] = better["src_path"]
            folder = TYPES[r["type"]].category.replace(" & ", "_and_").replace(" ", "_") + "/" + r["type"]
            if r["src_path"]:
                rel = f"{folder}/{r['part']['id'] if r['part'] else 'disk'}/{r['src_path']}"
            else:
                off = r["runs"][0][0] if r["runs"] else 0
                rel = f"{folder}/carved/{off:012d}{TYPES[r['type']].ext}"
            dest = os.path.join(self.out, "recovered", rel)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            n, base = 2, dest
            while os.path.exists(dest):
                stem, ext = os.path.splitext(base)
                dest, n = f"{stem} ({n}){ext}", n + 1
            shutil.copy2(r["raw"], dest)
            r["dest"], r["status"] = dest, "kept"

    # ------------------------------------------------------------------ 4. verify
    def verify(self):
        self.log("[4] verifying against the image ...")
        # 4a allocated: hashdeep audit vs. image mounted read-only
        for p in self.parts:
            alloc = [r for r in self.rows if r["method"] == "tsk-allocated" and r["part"] is p]
            if not alloc:
                continue
            mnt = os.path.join(self.out, "work", f"mnt-{p['id']}")
            os.makedirs(mnt, exist_ok=True)
            mounted = self._mount(p, mnt)
            if not mounted:
                for r in alloc:
                    r["verified"] = r["verified"] or "N"
                    r["notes"].append("could not mount image read-only to audit")
                self.checks.append((f"{p['id']} allocated: hashdeep audit", "not checked", "read-only mount failed"))
                continue
            known = os.path.join(self.out, "work", f"known-{p['id']}.txt")
            with open(known, "w") as fh:
                fh.write(sh(["hashdeep", "-c", "sha256", "-r", "-l", "."], cwd=mnt).stdout)
            truth = {}
            for line in open(known):
                parts = line.rstrip("\n").split(",", 2)
                if len(parts) == 3 and not line.startswith(("%", "#")):
                    truth[parts[2][2:] if parts[2].startswith("./") else parts[2]] = parts[1]
            raw_alloc = os.path.join(self.out, "raw", p["id"], "tsk-allocated")
            audit = sh(["hashdeep", "-c", "sha256", "-r", "-l", "-a", "-k", known, "."], cwd=raw_alloc)
            audit_line = (audit.stdout.strip().splitlines() or ["(no output)"])[-1]
            matched = mismatched = 0
            for r in alloc:
                want = truth.get(r["src_path"])
                if want is None:
                    r["verified"] = "N"
                    r["notes"].append("not present in mounted image")
                elif want == r["sha256"]:
                    r["verified"], matched = "Y", matched + 1
                    r["notes"].append("hashdeep: matches mounted image")
                else:
                    r["verified"], mismatched = "N", mismatched + 1
                    r["notes"].append("hashdeep: DIFFERS from mounted image")
            got = {r["src_path"] for r in alloc}
            missing = [k for k in truth if k not in got and not k.startswith(("$", "System Volume Information"))]
            self._umount(mnt, mounted)
            status = "pass" if mismatched == 0 and not missing else "fail"
            self.checks.append((f"{p['id']} allocated: hashdeep audit", status,
                                f"{matched} matched, {mismatched} mismatched, {len(missing)} missing; hashdeep says: {audit_line}"
                                + (f"; missing: {missing[:5]}" if missing else "")))
        # 4b deleted: parse + two-engine agreement (by original path)
        engine_hashes = defaultdict(set)
        for r in self.rows:
            if r["method"] in ("recoverx", "tsk-deleted"):
                engine_hashes[r["method"]].add(r["sha256"])
        for r in self.rows:
            if r["method"] not in ("tsk-deleted", "recoverx"):
                continue
            ok, why = self._parses(r)
            other = "recoverx" if r["method"] == "tsk-deleted" else "tsk-deleted"
            peers = engine_hashes.get(other, set())
            agree = r["sha256"] in peers
            r["notes"].append(why)
            if peers:
                r["notes"].append(f"{other} {'recovered identical bytes' if agree else 'did not recover these bytes'}")
            if ok is False:
                r["verified"] = "N"
            elif agree and ok is not False:
                r["verified"] = "Y"
            else:
                r["verified"] = "partial"
        # 4c carved: re-extract byte runs from the image, compare sha256, parse, allocation
        with open(self.img, "rb") as img:
            for r in self.rows:
                if r["method"] not in ("photorec", "foremost"):
                    continue
                h, total = hashlib.sha256(), 0
                for off, ln in r["runs"]:          # PhotoRec rounds runs up to whole sectors:
                    take = min(ln, r["size"] - total)  # read only up to the file's real size
                    if take <= 0:
                        break
                    img.seek(off)
                    h.update(img.read(take))
                    total += take
                exact = bool(r["runs"]) and total == r["size"] and h.hexdigest() == r["sha256"]
                ok, why = self._parses(r)
                where = self._allocated(r["runs"][0][0]) if r["runs"] else "unknown"
                runs = ";".join(f"{o}+{l}" for o, l in r["runs"])
                r["src_runs"] = runs
                r["notes"] += [f"re-extracted from image {'== byte-for-byte' if exact else '!= (mismatch)'}", why,
                               f"first block {where}", f"{len(r['runs'])} fragment(s)"]
                r["verified"] = "Y" if exact and ok is not False else ("partial" if exact or ok else "N")
        for r in self.rows:
            r["verified"] = r["verified"] or "N"

    def _parses(self, r):
        st, msg = integrity.check(r["raw"], r["type"], "", r["size"])
        if st == "":
            if r["type"] in ("unknown", "zeros"):
                return False, "parse: content type not recognised"
            return None, "parse: no structural check for this type (not checked)"
        if st == "ok":
            return True, "parse: complete" + (f" ({msg})" if msg and msg != "complete" else "")
        return False, f"parse: {st} ({msg})"

    def _mount(self, p, mnt):
        off = p["start_sector"] * 512
        r = sh(["mount", "-o", f"ro,loop,offset={off},sizelimit={p['length'] * 512}", self.img, mnt])
        if r.returncode == 0:
            return "kernel"
        # FUSE fallback works without loop devices: carve the partition into a slice, mount that read-only
        slice_ = os.path.join(self.out, "work", f"slice-{p['id']}.img")
        if not os.path.exists(slice_):
            with open(self.img, "rb") as s, open(slice_, "wb") as d:
                s.seek(off)
                left = p["length"] * 512
                while left:
                    b = s.read(min(left, 8 << 20))
                    if not b:
                        break
                    d.write(b)
                    left -= len(b)
        if p["fs"] == "NTFS" and shutil.which("ntfs-3g"):
            if sh(["ntfs-3g", "-o", "ro", slice_, mnt]).returncode == 0:
                return "fuse"
        if p["fs"].startswith("FAT") and shutil.which("mcopy"):
            env = dict(os.environ, MTOOLS_SKIP_CHECK="1")
            r = subprocess.run(["mcopy", "-s", "-n", "-m", "-i", slice_, "::/*", mnt], capture_output=True, env=env)
            if r.returncode == 0:
                return "mtools-copy"
        return None

    def _umount(self, mnt, how):
        if how == "kernel":
            sh(["umount", mnt])
        elif how == "fuse":
            sh(["fusermount", "-u", mnt])

    # ------------------------------------------------------------------ 5. report
    def report(self):
        self.log("[5] writing manifest and summary ...")
        man = os.path.join(self.out, "manifest.csv")
        with open(man, "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["recovered_path", "sha256", "source", "method", "verified", "notes"])
            for r in sorted(self.rows, key=lambda r: (r["status"] != "kept", r.get("dest", ""), PRIORITY[r["method"]])):
                if r["src_path"]:
                    src = f"{r['part']['id'] if r['part'] else 'disk'}:/{r['src_path']}" + (f" (inode {r['inode']})" if r["inode"] else "")
                else:
                    src = f"image offset {r.get('src_runs') or ';'.join(f'{o}+{l}' for o, l in r['runs'])}"
                path = r.get("dest") or r["raw"]
                status = {"kept": "", "duplicate": "[duplicate - not copied again] ", "empty": "[empty] "}[r["status"]]
                w.writerow([path, r["sha256"], src, r["method"], r["verified"], status + "; ".join(n for n in r["notes"] if n)])
        kept = [r for r in self.rows if r["status"] == "kept"]
        by_v = Counter(r["verified"] for r in kept)
        by_m = Counter((r["method"], r["verified"]) for r in kept)
        dups = sum(1 for r in self.rows if r["status"] == "duplicate")
        fails = [r for r in kept if r["verified"] != "Y"]
        lines = [f"# Recovery summary", "",
                 f"- Source: `{self.case['source']}`",
                 f"- Image: `{self.case['image']}`  sha256 `{self.case['image_sha256']}`  ({self.case['image_size']:,} bytes)",
                 f"- Mapfile: {self.case['bad_bytes']:,} bad bytes, {self.case['untried_bytes']:,} untried", "",
                 f"**{len(self.rows)} recovered items -> {len(kept)} distinct files kept, {dups} duplicates not copied again.**", "",
                 "| verified | files |", "|---|---|"] + [f"| {k} | {v} |" for k, v in sorted(by_v.items())] + \
                ["", "| method | verified | files |", "|---|---|---|"] + \
                [f"| {m} | {v} | {n} |" for (m, v), n in sorted(by_m.items())] + \
                ["", "## Checks", "", "| check | result | detail |", "|---|---|---|"] + \
                [f"| {c} | {s} | {d} |" for c, s, d in self.checks] + \
                ["", "## Not fully verified, and why", ""] + \
                ([f"- `{os.path.relpath(r['dest'], self.out)}` ({r['method']}, {r['verified']}): {'; '.join(r['notes'])}" for r in fails] or ["- none"])
        open(os.path.join(self.out, "SUMMARY.md"), "w").write("\n".join(lines) + "\n")
        return man

    def run(self):
        self.image()
        self.partitions()
        self.tsk()
        self.run_recoverx()
        self.carving()
        self.organise()
        self.verify()
        return self.report()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("source")
    ap.add_argument("out")
    ap.add_argument("--recoverx", default=shutil.which("recoverx"))
    ap.add_argument("--no-carve", action="store_true")
    ap.add_argument("--imager", choices=["ddrescue", "recoverx"], default="ddrescue")
    ap.add_argument("--inject-bad", help="TEST ONLY (needs --imager recoverx): LBAs to fail, e.g. 100,2048-2055")
    a = ap.parse_args()
    if a.inject_bad and a.imager != "recoverx":
        sys.exit("--inject-bad needs --imager recoverx")
    for tool in (("ddrescue",) if a.imager == "ddrescue" else ()) + ("mmls", "fls", "tsk_recover", "fsstat", "blkstat", "hashdeep") + (() if a.no_carve else ("photorec", "foremost")):
        if not shutil.which(tool):
            sys.exit(f"missing tool: {tool}")
    t0 = time.time()
    man = Pipeline(a.source, a.out, a.recoverx, not a.no_carve, imager=a.imager, inject_bad=a.inject_bad).run()
    print(f"\nDone in {time.time() - t0:.0f}s. Manifest: {man}\nSummary: {os.path.join(a.out, 'SUMMARY.md')}")


if __name__ == "__main__":
    main()
