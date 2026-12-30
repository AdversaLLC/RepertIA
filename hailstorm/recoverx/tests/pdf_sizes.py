"""PDF sizing test: plain, incrementally updated (2 and 3 revisions), linearized,
object-stream (xref stream) PDFs, each followed by a text file that mentions
%%EOF. Every PDF must be carved byte-exact and the text file must survive.
Usage: python3 pdf_sizes.py RECOVERX WORKDIR"""
import io, pathlib, shutil, subprocess, sys
import pikepdf
from reportlab.pdfgen import canvas
from pypdf import PdfReader, PdfWriter
RX, WD = sys.argv[1], pathlib.Path(sys.argv[2])
shutil.rmtree(WD, ignore_errors=True); WD.mkdir(parents=True)
def base(pages=3):
    b = io.BytesIO(); c = canvas.Canvas(b)
    for i in range(pages):
        c.drawString(72, 720, f"Hailstorm test page {i}"); c.showPage()
    c.save(); return b.getvalue()
def incremental(data, rounds):
    for r in range(rounds):
        w = PdfWriter(io.BytesIO(data), incremental=True)
        w.add_metadata({"/Title": f"revision {r}"})
        o = io.BytesIO(); w.write(o); data = o.getvalue()
    return data
def pike(data, **kw):
    o = io.BytesIO()
    with pikepdf.open(io.BytesIO(data)) as p: p.save(o, **kw)
    return o.getvalue()
plain = base()
pdfs = {"plain": plain, "incremental2": incremental(plain, 1), "incremental3": incremental(plain, 2),
        "linearized": pike(base(12), linearize=True),
        "xref_stream": pike(plain, object_stream_mode=pikepdf.ObjectStreamMode.generate)}
note = b"# notes about PDF\nA PDF file ends with the marker %%EOF on its own line.\nstartxref 12345\n%%EOF\nmore text after it\n"
img = bytearray(); truth = {}
for name, data in pdfs.items():
    truth[name] = (len(img), data); img += data + bytes((-len(data)) % 4096)
    n = note + f"after {name}\n".encode()      # unique, or the carver's duplicate filter would skip it
    truth[name + "+note"] = (len(img), n); img += n + bytes((-len(n)) % 4096)
(WD / "p.img").write_bytes(img)
subprocess.run([RX, "carve", str(WD / "p.img"), "-o", str(WD / "out"), "--align", "4096"], capture_output=True, check=True)
got = {int(f.name.split("+")[0]): f for f in (WD / "out").rglob("*") if f.is_file() and "+" in f.name}
fails = 0
for name, (off, data) in truth.items():
    f = got.get(off); ok = f is not None and f.read_bytes() == data
    fails += not ok
    eofs = data.count(b"%%EOF")
    print(("pass" if ok else "fail").ljust(6), f"{name}: byte-exact ({len(data)} B, {eofs} %%EOF markers)" + ("" if ok else f" got {f.stat().st_size if f else None}"))
print(f"\n{'FAIL' if fails else 'all pass'}: {fails} failed"); sys.exit(1 if fails else 0)
