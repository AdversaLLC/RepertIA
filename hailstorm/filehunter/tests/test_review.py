"""Review stage: recovered-vs-drive, photo-vs-icon, git provenance, repair, encryption, UI.
Run: python tests/test_review.py"""
import csv
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from filehunter import integrity                       # noqa: E402
from filehunter.review import Session                  # noqa: E402

from PIL import Image                                  # noqa: E402


def camera_jpeg(seed, size=(1600, 1200), make="Canon", model="EOS 80D"):
    im = Image.effect_noise(size, 70 + seed).convert("RGB")
    ex = Image.Exif()
    ex[0x010F], ex[0x0110], ex[0x0132] = make, model, "2025:07:14 10:22:31"
    sub = ex.get_ifd(0x8769)
    sub[0x829A], sub[0x829D], sub[0x8827], sub[0x9003] = (1, 250), (28, 10), 400, "2025:07:14 10:22:31"
    b = io.BytesIO()
    im.save(b, "JPEG", exif=ex, quality=90)
    return b.getvalue()


def icon_png(color, n=32):
    im = Image.new("RGBA", (n, n), (0, 0, 0, 0))
    for x in range(6, n - 6):
        for y in range(6, n - 6):
            im.putpixel((x, y), color)
    b = io.BytesIO()
    im.save(b, "PNG")
    return b.getvalue()


def git(*a, cwd):
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *a], cwd=cwd, check=True, capture_output=True)


def build(base):
    live, rec = os.path.join(base, "live"), os.path.join(base, "recovered")
    w = lambda root, rel, data: (os.makedirs(os.path.dirname(os.path.join(root, rel)), exist_ok=True),
                                 open(os.path.join(root, rel), "wb").write(data if isinstance(data, bytes) else data.encode()))
    # --- live drive -------------------------------------------------------------
    repo = os.path.join(live, "projects", "coolproj")
    app = "import os\nfrom coolproj import utils\n\ndef main():\n    print(utils.greet('x'))\n"
    utils = "def greet(n):\n    return 'hello ' + n\n\ndef add(a, b):\n    return a + b\n"
    gone = "# helper that was later deleted\ndef legacy_parse(s):\n    return s.split(',')\n"
    w(repo, "coolproj/__init__.py", "")
    w(repo, "coolproj/app.py", app)
    w(repo, "coolproj/utils.py", utils)
    w(repo, "coolproj/legacy.py", gone)
    w(repo, "pyproject.toml", '[project]\nname = "coolproj"\n')
    git("init", "-q", cwd=repo)
    git("remote", "add", "origin", "git@github.com:someone/coolproj.git", cwd=repo)
    git("add", "-A", cwd=repo)
    git("commit", "-qm", "init", cwd=repo)
    git("rm", "-q", "coolproj/legacy.py", cwd=repo)
    git("commit", "-qm", "remove legacy", cwd=repo)
    w(live, "Documents/notes.txt", "Shopping\nmilk\neggs\nbread\nNEW LINE ADDED LATER\n")
    holiday = camera_jpeg(1)
    w(live, "Photos/holiday.jpg", holiday)
    w(live, "Program Files/App/icons/gear.png", icon_png((90, 90, 90, 255)))
    # --- recovered files (as recoverx would write them) ---------------------------
    files = {
        "p1/Photos/holiday.jpg": (holiday, "Photos/holiday.jpg"),
        "p1/Documents/notes.txt": ("Shopping\nmilk\neggs\nbread\n", "Documents/notes.txt"),
        "p1/projects/coolproj/coolproj/legacy.py": (gone, "projects/coolproj/coolproj/legacy.py"),
        "p1/projects/coolproj/coolproj/app.py": (app, "projects/coolproj/coolproj/app.py"),
        "p1/old/utils.py": (utils.replace("hello", "hi there") + "\ndef sub(a, b):\n    return a - b\n", "old/utils.py"),
        "p1/Photos/vacation.jpg": (camera_jpeg(2, make="NIKON CORPORATION", model="NIKON D750"), "Photos/vacation.jpg"),
        "carved/jpeg/1234+5678.jpg": (None, ""),     # duplicate of vacation.jpg, carved
        "carved/png/9+9.png": (icon_png((200, 30, 30, 255)), ""),
        "carved/png/screen.png": (None, ""),
    }
    files["carved/jpeg/1234+5678.jpg"] = (files["p1/Photos/vacation.jpg"][0], "")
    b = io.BytesIO(); Image.effect_noise((1920, 1080), 30).convert("RGB").quantize(64).convert("RGB").save(b, "PNG")
    files["carved/png/screen.png"] = (b.getvalue(), "")
    # damaged things
    d = io.BytesIO()
    with zipfile.ZipFile(d, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("word/document.xml", "<w:document>" + "important text " * 400 + "</w:document>")
        z.writestr("word/styles.xml", "<styles/>")
    docx = d.getvalue()
    files["p1/Docs/report.docx"] = (docx[: len(docx) - 60], "Docs/report.docx")          # central directory cut
    files["p1/Photos/cut.jpg"] = (camera_jpeg(3)[:-4000], "Photos/cut.jpg")
    files["carved/png/padded.png"] = (icon_png((10, 200, 10, 255), 48) + b"\0" * 3000, "")
    import pyzipper
    e = io.BytesIO()
    with pyzipper.AESZipFile(e, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as z:
        z.setpassword(b"s3cret")
        z.writestr("secret/plan.txt", "the plan")
    files["p1/Docs/vault.zip"] = (e.getvalue(), "Docs/vault.zip")
    rows = []
    for rel, (data, orig) in files.items():
        w(rec, rel, data)
        if orig:
            rows.append({"method": "ntfs-undelete", "path": orig, "output": os.path.join(rec, rel)})
    with open(os.path.join(rec, "recovery_report.csv"), "w", newline="") as fh:
        wr = csv.DictWriter(fh, ["method", "partition", "path", "output"])
        wr.writeheader()
        for r in rows:
            wr.writerow({**r, "partition": "p1"})
    return live, rec, repo


def by(sess, rel):
    return next(i for i in sess.items if i.path.replace(os.sep, "/").endswith(rel))


def test_review_end_to_end():
    base = tempfile.mkdtemp()
    try:
        live, rec, repo = build(base)
        s = Session([rec], [live], os.path.join(base, "session"), log=lambda *_: None).analyze()

        # recovered vs drive
        assert by(s, "p1/Photos/holiday.jpg").status == "on-drive"
        assert by(s, "p1/projects/coolproj/coolproj/app.py").status == "on-drive"
        n = by(s, "p1/Documents/notes.txt")
        assert n.status == "changed" and n.live_path.endswith("Documents/notes.txt") and "-1" in n.diff, (n.status, n.diff)
        assert by(s, "p1/projects/coolproj/coolproj/legacy.py").status == "deleted"
        v1, v2 = by(s, "p1/Photos/vacation.jpg"), by(s, "carved/jpeg/1234+5678.jpg")
        assert {v1.status, v2.status} == {"deleted", "duplicate"}

        # photo vs icon vs screenshot
        assert v1.image["kind"] == "photo" and "NIKON" in v1.image["camera"], v1.image
        assert by(s, "carved/png/9+9.png").image["kind"] == "icon", by(s, "carved/png/9+9.png").image
        assert by(s, "carved/png/screen.png").image["kind"] == "screenshot", by(s, "carved/png/screen.png").image

        # provenance
        lg = by(s, "legacy.py").provenance
        assert lg["how"] == "git blob match" and lg["project"] == "coolproj" and lg["path"] == "coolproj/legacy.py", lg
        assert "history" in lg["detail"] and lg["remote"] == "https://github.com/someone/coolproj", lg
        assert by(s, "app.py").provenance["detail"].startswith("identical")
        ut = by(s, "old/utils.py").provenance
        assert ut["how"] == "heuristic" and ut["project"] == "coolproj" and ut["path"].endswith("utils.py"), ut

        # integrity + repair
        dx, cj, pp = by(s, "report.docx"), by(s, "cut.jpg"), by(s, "padded.png")
        assert "repair" in dx.actions and "repair" in cj.actions and "repair" in pp.actions, (dx.actions, cj.actions, pp.actions)
        ok, msg = s.act(dx.id, "repair"); assert ok, msg
        out = next(p for p in dx.done if "repaired" in p).split("-> ")[1].split(" (")[0]
        with zipfile.ZipFile(out) as z:
            assert "word/document.xml" in z.namelist() and b"important text" in z.read("word/document.xml")
        ok, msg = s.act(cj.id, "repair"); assert ok, msg
        out = next(p for p in cj.done if "repaired" in p).split("-> ")[1].split(" (")[0]
        assert open(out, "rb").read()[-2:] == b"\xff\xd9"
        ok, msg = s.act(pp.id, "repair"); assert ok and "padding" in msg, msg

        # encryption: detected; wrong key refused; right key opens it
        vz = by(s, "vault.zip")
        assert "encrypted ZIP" in vz.encrypted["kind"] and "decrypt" in vz.actions
        assert not s.act(vz.id, "decrypt", password="wrong")[0]
        ok, msg = s.act(vz.id, "decrypt", password="s3cret"); assert ok, msg
        assert open(os.path.join(s.dir, "decrypted", str(vz.id), "secret", "plan.txt")).read() == "the plan"

        # restore to original place, then undo
        lgi = by(s, "legacy.py")
        ok, msg = s.act(lgi.id, "restore"); assert ok, msg
        target = os.path.join(live, "projects/coolproj/coolproj/legacy.py")
        assert os.path.exists(target)
        # revert the changed document, then undo restores the newer one
        ok, msg = s.act(n.id, "revert"); assert ok, msg
        assert "NEW LINE" not in open(n.live_path).read()
        ok, msg = s.undo_last(); assert ok, msg
        assert "NEW LINE" in open(n.live_path).read()
        ok, msg = s.undo_last(); assert ok, msg          # undo the decrypt
        ok, msg = s.undo_last(); assert ok, msg          # undo... repairs/restores in reverse order
        print(s.summary())
    finally:
        shutil.rmtree(base)


def test_ui_security_and_actions():
    from filehunter.webui import serve
    base = tempfile.mkdtemp()
    try:
        live, rec, repo = build(base)
        s = Session([rec], [live], os.path.join(base, "session"), log=lambda *_: None).analyze()
        srv, url, token = serve(s, 0, open_browser=False, block=False)
        get = lambda path, host=None: urllib.request.urlopen(urllib.request.Request(url.rstrip("/") + path, headers={"Host": host} if host else {}))
        page = get("/").read().decode()
        assert token in page and "filehunter review" in page
        try:
            get("/api/state"); raise AssertionError("no token must be refused")
        except urllib.error.HTTPError as e:
            assert e.code == 403
        try:
            get(f"/api/state?t={token}", host="evil.example"); raise AssertionError("foreign Host must be refused")
        except urllib.error.HTTPError as e:
            assert e.code == 403
        state = json.loads(get(f"/api/state?t={token}").read())
        photo = next(i for i in state["items"] if i["status"] == "deleted" and i["path"].endswith("p1/Photos/vacation.jpg"))
        img = get(f"/file?id={photo['id']}&t={token}")
        assert img.headers["Content-Type"] == "image/jpeg" and img.read()[:3] == b"\xff\xd8\xff"
        note = next(i for i in state["items"] if i["status"] == "changed" and i["path"].endswith("notes.txt"))
        d = json.loads(get(f"/api/diff?id={note['id']}&t={token}").read())["diff"]
        assert "-NEW LINE ADDED LATER" in d, d
        req = urllib.request.Request(f"{url}api/act?t={token}", data=json.dumps({"id": photo["id"], "action": "restore"}).encode(),
                                     headers={"Content-Type": "application/json"})
        r = json.loads(urllib.request.urlopen(req).read())
        assert r["ok"] and os.path.exists(os.path.join(live, "Photos", "vacation.jpg")), r
        srv.shutdown()
    finally:
        shutil.rmtree(base)


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("PASS", name)
