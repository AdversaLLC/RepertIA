# 006 verification: agent and pull

Tests: `recsort/tests/test_remote.py` (10). Raw output: `evidence/test_runs_2026-12-14f.txt`. All on the loopback interface of one machine.

| ID | Result | Evidence |
|---|---|---|
| A1 | pass | 5 MiB + 12,345 byte random source; image byte-identical; both hashes equal |
| A2 | pass | agent with another key: client refuses, nothing written. Client with another key: agent closes and logs it. The agent's nonce differs on every connection; the key does not appear in the handshake |
| A3 | pass | changed, dropped, replayed and reflected frames each fail the check; a relay that flips one byte of the stream stops the pull, the damaged chunk is not written, every range marked done equals the source |
| A4 | pass | client outside `--allow` refused and logged; default listen address and allow list are this machine only (read from the code) |
| A5 | pass | source hash, size and mtime unchanged; one read-only open in the code; unknown operations (including "write") are refused |
| A6 | pass | stopped after 2 MiB, resumed, byte-identical; the agent served exactly the remaining bytes; a different source of the same size is refused; a finished image is never overwritten |
| A7 | pass | injected unreadable range: the 1 MiB chunk holding it is zero-filled and listed, exit 1, hash check reported as not checked |
| A8 | pass | at 16 Mbit/s the pull took at least the computed time; reported rate within 25% of the limit |
| A9 | pass | 9 bad requests and a non-JSON frame refused inside a live session, which then still served a read; 5 kinds of junk connection; the agent kept serving |
| A10 | pass | log lines carry UTC times, the connection, refusals and bytes served |
| A11 | pass | new key is 32 bytes, mode 0600, never overwritten; short key refused; loose permissions warned |
| A12 | pass | 82 of 82 recsort tests |

## Not checked
- Two machines. Every test ran over 127.0.0.1.
- A real block device, a failing drive, a source larger than 5 MiB, a slow or lossy link.
- Several clients at once.
- A bad range is a whole 1 MiB chunk; it is not narrowed to the failing sectors.
- Timing side channels; a determined attacker; the strength of the design beyond the tests above. It has had no outside review.
- IPv6.
