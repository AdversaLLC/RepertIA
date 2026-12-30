"""Robustness: zip repair must never crash on libzip's regression corpus
(162 deliberately odd/corrupt archives, BSD-3, shipped inside ai-file-sorter's
external/libzip/regress). Set LIBZIP_REGRESS to that folder to enable."""
import glob, os, sys, pathlib, pytest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from filehunter import repair  # noqa: E402

D = os.environ.get("LIBZIP_REGRESS")


@pytest.mark.skipif(not D, reason="set LIBZIP_REGRESS")
def test_repair_zip_never_crashes(tmp_path):
    files = sorted(glob.glob(os.path.join(D, "*.zip")))
    assert len(files) > 100
    outcomes = {"rebuilt": 0, "nothing": 0}
    for z in files:
        ok, msg = repair.repair_zip(z, str(tmp_path / os.path.basename(z)))
        outcomes["rebuilt" if ok else "nothing"] += 1
    print(outcomes)
    assert sum(outcomes.values()) == len(files)
