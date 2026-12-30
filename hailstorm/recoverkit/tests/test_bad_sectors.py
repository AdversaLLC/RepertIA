"""Fault-injection test for recoverkit's imaging stage (handoff next step #4).
dm-error / scsi_debug are not available in this container, so read errors are
injected by `recoverx image --inject-bad` (a wrapper that fails reads of the
listed LBAs with EIO). The mapfile it writes uses GNU ddrescue's format, which
is exactly what recover_verify parses.
Run: RECOVERX=/path/to/recoverx python3 -m pytest -q tests/test_bad_sectors.py"""
import hashlib, os, shutil, subprocess, sys, pathlib
import pytest

HERE = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
import recover_verify as rv  # noqa: E402

RX = os.environ.get("RECOVERX") or shutil.which("recoverx")
pytestmark = pytest.mark.skipif(not RX, reason="set RECOVERX to the recoverx binary")


def make_source(tmp, mib=8):
    p = tmp / "src.bin"
    p.write_bytes(os.urandom(mib << 20))
    return p


def test_bad_sectors_reported_and_zeroed(tmp_path):
    src = make_source(tmp_path)
    bad = {5, 6, 7, 4096, 16383}
    pipe = rv.Pipeline(src, tmp_path / "out", RX, carve=False, log=lambda *a: None, imager="recoverx", inject_bad="5-7,4096,16383")
    pipe.image()
    checks = dict((c, (s, d)) for c, s, d in pipe.checks)
    assert checks["unreadable bytes in source"][0] == "fail"
    assert pipe.case["bad_bytes"] == len(bad) * 512
    assert pipe.case["untried_bytes"] == 0
    assert checks["image == source (sha256)"][0] == "not checked"
    img, s = pathlib.Path(pipe.img).read_bytes(), src.read_bytes()
    differ = {i for i in range(len(s) // 512) if s[i * 512:(i + 1) * 512] != img[i * 512:(i + 1) * 512]}
    assert differ == bad
    assert all(img[i * 512:(i + 1) * 512] == bytes(512) for i in bad)
    if shutil.which("ddrescuelog"):  # independent parser of the same mapfile
        out = subprocess.run(["ddrescuelog", "-t", pipe.case["mapfile"]], capture_output=True, text=True).stdout
        assert "bad-sector:     2560 B" in out


def test_clean_source_passes(tmp_path):
    src = make_source(tmp_path, 2)
    pipe = rv.Pipeline(src, tmp_path / "out", RX, carve=False, log=lambda *a: None, imager="recoverx")
    pipe.image()
    checks = dict((c, s) for c, s, d in pipe.checks)
    assert checks["unreadable bytes in source"] == "pass"
    assert checks["image == source (sha256)"] == "pass"
