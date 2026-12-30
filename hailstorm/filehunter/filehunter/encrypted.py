"""Find encrypted volumes, containers and files, and open them WITH THE KEY.

Encrypted data cannot be carved or searched without its key: the ciphertext is
indistinguishable from random bytes. What we can do:
  * recognise what is encrypted and with what (so you know which key to find);
  * with your password, decrypt (read-only, into a scratch folder) and then run the
    normal scan/carve/review on the plaintext.
Volumes (BitLocker, LUKS, VeraCrypt) are opened with the standard tools in
read-only mode; the exact commands are given.
"""
from __future__ import annotations

import os
import shutil
import struct
import subprocess
import zipfile


def detect(path: str, head: bytes | None = None) -> dict | None:
    """{'kind', 'detail', 'open_with'} if the file/volume is encrypted, else None."""
    try:
        if head is None:
            with open(path, "rb") as f:
                head = f.read(65536)
    except OSError:
        return None
    if head[3:11] == b"-FVE-FS-":
        return {"kind": "BitLocker volume", "detail": "needs the password or 48-digit recovery key",
                "open_with": f"sudo dislocker -r -V {path} -u -- /mnt/bl   (then: recoverx recover /mnt/bl/dislocker-file)"}
    if head[:6] == b"LUKS\xba\xbe":
        ver = struct.unpack(">H", head[6:8])[0]
        return {"kind": f"LUKS{ver} volume", "detail": "needs the passphrase or a key file",
                "open_with": f"sudo cryptsetup open --readonly {path} rescued   (then: recoverx recover /dev/mapper/rescued)"}
    if head[:4] == b"PK\x03\x04":
        flag = struct.unpack("<H", head[6:8])[0]
        if flag & 1:
            method = struct.unpack("<H", head[8:10])[0]
            return {"kind": "encrypted ZIP" + (" (AES)" if method == 99 else " (ZipCrypto)"),
                    "detail": "entry data is encrypted; file names are still readable",
                    "open_with": "filehunter --decrypt FILE --password ..."}
    if head[:6] == b"7z\xbc\xaf\x27\x1c" and b"\x06\xf1\x07\x01" in head:
        return {"kind": "encrypted 7z (AES-256)", "detail": "needs the password", "open_with": "7z x -pPASSWORD FILE"}
    if head[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" and "EncryptedPackage".encode("utf-16-le") in head:
        return {"kind": "encrypted Office document", "detail": "needs the document password",
                "open_with": "pip install msoffcrypto-tool; msoffcrypto-tool FILE out.docx -p PASSWORD"}
    if head[:5] == b"%PDF-" and b"/Encrypt" in head:
        return {"kind": "encrypted PDF", "detail": "may open without a password if only permissions are set",
                "open_with": "qpdf --password=PASSWORD --decrypt FILE out.pdf"}
    if head[:7] == b"Rar!\x1a\x07\x01" and b"\x03\x00" in head[8:40]:
        return {"kind": "RAR5 (possibly encrypted)", "detail": "check with unrar l", "open_with": "unrar x -pPASSWORD FILE"}
    return None


def looks_like_container(path: str, size: int, entropy_fn) -> bool:
    """VeraCrypt/TrueCrypt containers have no header at all: a large file of pure
    randomness whose size is a multiple of 512. Report as 'possible', never certain."""
    if size < (1 << 20) or size % 512:
        return False
    try:
        with open(path, "rb") as f:
            a = f.read(65536)
            f.seek(size // 2)
            b = f.read(65536)
    except OSError:
        return False
    return entropy_fn(a) > 7.99 and entropy_fn(b) > 7.99


def decrypt_zip(path: str, password: str, out_dir: str):
    """Extract an encrypted ZIP with the user's password (ZipCrypto via the standard
    library; AES via pyzipper if installed). Returns (ok, message, extracted paths)."""
    os.makedirs(out_dir, exist_ok=True)
    try:
        import pyzipper
        opener = pyzipper.AESZipFile
    except ImportError:
        opener = zipfile.ZipFile
    try:
        with opener(path) as z:
            z.setpassword(password.encode())
            done = []
            for info in z.infolist():
                name = os.path.normpath(info.filename)
                if name.startswith("..") or os.path.isabs(name) or info.is_dir():
                    continue
                target = os.path.join(out_dir, name)
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with open(target, "wb") as o:
                    o.write(z.read(info))
                done.append(target)
        return True, f"decrypted {len(done)} files", done
    except RuntimeError as e:
        return False, f"wrong password? ({e})", []
    except NotImplementedError:
        return False, "AES-encrypted ZIP: pip install pyzipper", []
    except (zipfile.BadZipFile, OSError) as e:
        return False, str(e), []


def tool_available(name: str) -> bool:
    return shutil.which(name) is not None
