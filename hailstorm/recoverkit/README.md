# recoverkit: self-verifying data recovery

```bash
sudo python3 recover_verify.py /dev/sdX  OUT     # or an existing image instead of /dev/sdX
python3 make_test_drive.py td && python3 recover_verify.py td/test_drive.img run1   # dry run with ground truth
```
It needs: gddrescue, sleuthkit, testdisk (PhotoRec), foremost, hashdeep; optionally recoverx (`--recoverx PATH`) as a second undelete engine, and filehunter alongside it (for type detection and parse checks).

| Step | What happens | Proof recorded |
|---|---|---|
| 1 image | ddrescue fast pass + `-r3` retries with a mapfile. Nothing else touches the source. | image sha256; bad/untried bytes from the mapfile; image == source re-hash when the source is a file |
| 2 recover | per partition: `fls` (names, inodes, deleted flag), `tsk_recover -a` (allocated) and default (deleted); recoverx undelete; PhotoRec (DFXML byte runs) and foremost (audit offsets) | method and source (path + inode, or image byte runs) per file |
| 3 sort | true type from magic bytes -> `recovered/<category>/<type>/<partition>/<original path>`; carved files -> `.../carved/<image offset>` | SHA-256 dedupe: one kept copy, priority allocated > deleted > recoverx > PhotoRec > foremost; every duplicate still gets a manifest row |
| 4 verify | allocated: **hashdeep audit** against hashes from the partition mounted read-only (kernel loop, else ntfs-3g/mtools fallback). Deleted: parse check + **identical bytes from a second engine**. Carved: **re-extract the byte runs from the image and compare SHA-256**, parse check, `blkstat` on the first block | matched/mismatched/missing per partition; Y / partial / N per file with reasons |
| 5 report | `manifest.csv` (recovered_path, sha256, source, method, verified, notes), `SUMMARY.md` (counts by status, checks pass/fail/not checked, every non-Y file and why), `case.json` | |

Dry-run result (`sample-run/`): 15/15 ground-truth files byte-exact, 8/8 deleted files, 13/14 original names (the miss is a FAT 8.3 name whose first letter deletion destroyed), 47 manifest rows, all checks pass.

Limits: bad-sector behaviour was not exercised (no faulty device here); fragmented carving relies on PhotoRec's byte runs; encrypted volumes need decrypting first (read-only) and the pipeline then runs on the plaintext.
