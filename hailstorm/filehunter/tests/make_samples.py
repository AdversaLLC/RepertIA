"""Build a sample tree of REAL files (made with the official libraries where
possible), saved under misleading names or none, plus duplicates and a hard link.
Returns {relative_path: expected_type}."""
import io
import os
import pickle
import struct
import sys
import zipfile

import numpy as np


def build(root):
    exp = {}
    os.makedirs(root, exist_ok=True)

    def put(rel, data, typ):
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data)
        exp[rel] = typ
        return p

    def from_file(rel, src, typ):
        with open(src, "rb") as f:
            return put(rel, f.read(), typ)

    tmp = os.path.join(root, "..", "_build")
    os.makedirs(tmp, exist_ok=True)

    # GGUF via the official gguf-py writer
    import gguf
    g = os.path.join(tmp, "m.gguf")
    w = gguf.GGUFWriter(g, "llama")
    w.add_name("Tiny Test Llama")
    w.add_file_type(15)  # Q4_K_M
    w.add_token_list([b"<s>", b"</s>", b"hello"] * 1000)  # string array to skip over
    w.add_tensor("tok_embd.weight", np.ones((8, 8), dtype=np.float32))
    w.write_header_to_file(); w.write_kv_data_to_file(); w.write_tensors_to_file(); w.close()
    from_file("models/llama.gguf", g, "gguf")
    from_file("ollama/blobs/sha256-9f8e7d6c5b4a", g, "gguf")          # Ollama style, no extension
    from_file("downloads/model.gguf.part", g, "gguf")                 # renamed / partial name
    data = open(g, "rb").read()
    put("downloads/broken.gguf", data[:200], "gguf")                   # truncated download

    # safetensors via the official library
    from safetensors.numpy import save
    st = save({"w": np.zeros((4, 4), np.float16), "b": np.zeros(4, np.float32)})
    put("hf/model.safetensors", st, "safetensors")
    put("hf/weights_no_ext", st, "safetensors")

    # PyTorch zip layout (what torch.save writes) and legacy format
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("archive/data.pkl", pickle.dumps({"a": 1}, protocol=2))
        z.writestr("archive/data/0", b"\0" * 64)
        z.writestr("archive/version", "3\n")
    put("torch/pytorch_model.bin", buf.getvalue(), "pytorch")
    put("torch/legacy.pt", pickle.dumps(0x1950a86a20f9469cfc6c, protocol=2) + b"\x80\x02}q\x00." + b"\x01" * 50, "pytorch")
    put("torch/sk_model.joblib", pickle.dumps({"coef": [1.0, 2.0]}, protocol=4), "pickle")

    # ONNX via the official library
    import onnx
    from onnx import helper, TensorProto
    node = helper.make_node("Relu", ["x"], ["y"])
    graph = helper.make_graph([node], "g", [helper.make_tensor_value_info("x", TensorProto.FLOAT, [1])],
                              [helper.make_tensor_value_info("y", TensorProto.FLOAT, [1])])
    m = helper.make_model(graph, producer_name="pytorch")
    put("onnx/model.onnx", m.SerializeToString(), "onnx")
    put("onnx/exported_model", m.SerializeToString(), "onnx")

    # HDF5 via h5py, numpy formats, tflite header, legacy ggml
    import h5py
    h = os.path.join(tmp, "w.h5")
    with h5py.File(h, "w") as f:
        f["x"] = np.arange(10)
    from_file("keras/weights.dat", h, "hdf5")
    b = io.BytesIO(); np.save(b, np.arange(5)); put("np/arr.npy", b.getvalue(), "npy")
    b = io.BytesIO(); np.savez(b, a=np.arange(3), b=np.arange(2)); put("np/arrs_renamed.zip", b.getvalue(), "npz")
    put("tf/model.bin", b"\x1c\x00\x00\x00TFL3" + b"\0" * 100, "tflite")
    put("old/ggml-model-q4_0.bin", struct.pack("<I", 0x67676A74) + b"\x03\0\0\0" + b"\0" * 100, "ggml")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("config.json", "{}"); z.writestr("metadata.json", "{}"); z.writestr("model.weights.h5", b"x")
    put("keras/model.keras", buf.getvalue(), "keras")

    # Code & text
    py = b"#!/usr/bin/env python3\nimport os\n\ndef main():\n    print('hi')\n"
    put("code/script.py", py, "python")
    put("code/script_renamed.txt", b"import os\nimport sys\nfrom x import y\n\ndef a():\n    pass\n\nclass B:\n    def c(self):\n        self.v = 1\n", "python")
    put("code/no_extension_script", b"import numpy as np\nfrom pathlib import Path\n\ndef f(x):\n    return x\n", "python")
    md = b"# Title\n\nSome text with a [link](https://example.com).\n\n- item one\n- item two\n\n```python\nimport os\n```\n"
    put("notes/README.md", md, "markdown")
    put("notes/readme_noext", md, "markdown")
    put("notes/plain.txt", b"Just a shopping list\nmilk\neggs\n", "txt")
    put("notes/unicode.txt", "Caf\u00e9 \u2014 na\u00efve \u65e5\u672c\u8a9e\n".encode("utf-8") * 10, "txt")
    put("code/app.rb", b"require 'x'\nclass Foo\n  def bar(x)\n    x\n  end\nend\n" * 3, "code")
    put("code/PDFHeader.js", b"import { x } from './y';\nconst H = '%PDF-1.7';\nexport default H;\n", "code")
    put("notes/data.json", b'{"a": [1, 2, 3]}', "json")
    put("notes/nb_without_ext", b'{"cells": [], "nbformat": 4, "metadata": {}}', "ipynb")

    # Documents
    put("docs/report.pdf", b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\ntrailer\n%%EOF\n", "pdf")
    put("docs/scan.jpg.pdf.bak", b"%PDF-1.4\n%%EOF\n", "pdf")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("[Content_Types].xml", "<x/>"); z.writestr("word/document.xml", "<w/>")
    put("docs/letter.zip", buf.getvalue(), "docx")
    for mt, rel, typ in [("application/vnd.oasis.opendocument.spreadsheet-template", "docs/budget_template.ots", "ots"),
                         ("application/vnd.oasis.opendocument.spreadsheet-template", "docs/template_noext", "ots"),
                         ("application/vnd.oasis.opendocument.text", "docs/essay.odt", "odt")]:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr(zipfile.ZipInfo("mimetype"), mt, compress_type=zipfile.ZIP_STORED)
            z.writestr("content.xml", "<x/>", compress_type=zipfile.ZIP_DEFLATED)
        put(rel, buf.getvalue(), typ)
    # Minimal CFB (.doc) with a WordDocument stream name in the root directory
    hdr = bytearray(512)
    hdr[:8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    struct.pack_into("<H", hdr, 0x1E, 9)      # 512-byte sectors
    struct.pack_into("<I", hdr, 0x30, 1)      # directory at sector 1
    sector0 = bytearray(512)
    dirsec = bytearray(512)
    dirsec[128:128 + 24] = "WordDocument".encode("utf-16-le")
    put("docs/old_word_file", bytes(hdr + sector0 + dirsec), "doc")

    # Images, archives
    from PIL import Image
    b = io.BytesIO(); Image.new("RGB", (8, 8), "red").save(b, "JPEG"); jpg = b.getvalue()
    put("photos/IMG_0001.jpg", jpg, "jpeg")
    put("photos/IMG_0001 (copy).jpg", jpg, "jpeg")             # duplicate
    put("photos/backup/holiday.png", jpg, "jpeg")              # duplicate + wrong ext
    b = io.BytesIO(); Image.new("RGB", (8, 8), "blue").save(b, "PNG"); put("photos/blue.png", b.getvalue(), "png")
    import py7zr
    a = os.path.join(tmp, "a.7z")
    with py7zr.SevenZipFile(a, "w") as z:
        z.writestr("hello", "x.txt")
    from_file("archives/backup.7z", a, "7z")
    from_file("archives/mystery.dat", a, "7z")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("a.txt", "a")
    put("archives/stuff.zip", buf.getvalue(), "zip")
    put("archives/empty.txt", b"", "empty")

    # Duplicate model in another folder + hard link (same physical file)
    from_file("backup/models/llama-copy.gguf", g, "gguf")
    os.link(os.path.join(root, "models/llama.gguf"), os.path.join(root, "models/llama-hardlink.gguf"))
    exp["models/llama-hardlink.gguf"] = "gguf"
    return exp


if __name__ == "__main__":
    print(build(sys.argv[1]))
