"""Resync benchmark: insert N MiB of seeded random junk after entry 1 of a
fixture and measure time and whether every entry is still found.
Usage: python3 rar_bench.py RECOVERX FIXTURE_DIR [MiB] [runs]"""
import json, random, subprocess, sys, time, pathlib

RX, FX = sys.argv[1], pathlib.Path(sys.argv[2])
MB = int(sys.argv[3]) if len(sys.argv) > 3 else 64
RUNS = int(sys.argv[4]) if len(sys.argv) > 4 else 8
for fx in ("rar3-subdirs.rar", "rar202-comment-nopsw.rar", "rar3-owner.rar", "rar5-dups.rar", "rar5-subdirs.rar"):
    src = (FX / fx).read_bytes()
    j = json.loads(subprocess.run([RX, "rar", "--json", str(FX / fx)], capture_output=True, text=True).stdout)
    cut, n = j["entries"][1]["offset"], len(j["entries"])
    ok, times = 0, []
    for seed in range(RUNS):
        random.seed(1000 + seed)
        pathlib.Path("/tmp/rx_junk.rar").write_bytes(src[:cut] + random.randbytes(MB << 20) + src[cut:])
        t = time.time()
        jj = json.loads(subprocess.run([RX, "rar", "--json", "/tmp/rx_junk.rar"], capture_output=True, text=True).stdout)
        times.append(time.time() - t)
        ok += len(jj["entries"]) == n
    print(f"{fx:28} {MB} MiB junk x{RUNS}: all entries found {ok}/{RUNS}; mean {sum(times)/RUNS:.2f}s ({MB*RUNS/sum(times):.0f} MiB/s)")
