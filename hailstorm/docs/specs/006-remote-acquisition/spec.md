# 006: remote acquisition (`hailstorm agent`, `hailstorm pull`)

Written 2026-12-14 before the code. The idea, a small agent on the machine that holds the drive, serving it to the recovery
station, is what R-Studio Agent does (seen in its own strings and public description: service, TCP port, password, allowed
IP addresses). Nothing else was taken: the protocol, the code and the checks below are our own design. Master plan P2 asks
for mutual authentication, integrity checks, bandwidth limits and resumable transfers; a password and an IP list is weaker.

## What is built
- `hailstorm agent SOURCE --key-file K [--listen HOST:PORT] [--allow CIDR ...]` serves one image file or device, read-only.
- `hailstorm pull HOST:PORT OUT.img --key-file K [--limit-mbps N]` copies it to a local image, resumably, then checks it.
- Recovery then runs on the local image as before (image first).

## Acceptance criteria
| ID | Criterion |
|---|---|
| A1 | A pulled image is byte-identical to the source, and the pull reports the same SHA-256 the agent computes |
| A2 | Mutual authentication with a shared key: an agent with a different key is rejected by the client, a client with a different key by the agent; neither side sends the key or anything that lets a listener replay the session |
| A3 | Every frame carries a keyed check over a sequence number and the payload: a flipped byte, a dropped frame or a replayed frame ends the session with an error, and no unchecked data is written to the image |
| A4 | The agent refuses clients outside `--allow`; the default listen address is 127.0.0.1 and nothing but an explicit `--listen` exposes it |
| A5 | The protocol has no operation that writes; the source is opened read-only; its SHA-256, size and mtime are the same after a pull |
| A6 | A pull that is interrupted resumes from its map without re-reading finished ranges, refuses to resume against a different source, and ends byte-identical |
| A7 | A range the agent cannot read is recorded as bad in the map and the report, filled with zeros, and the pull exits 1 and does not claim a hash match |
| A8 | `--limit-mbps` holds the average rate at or under the limit (within 25%) |
| A9 | Requests outside the source, oversized reads and malformed frames are refused without ending the agent |
| A10 | The agent logs each connection, each refusal and the totals served, with UTC times |
| A11 | Key files: `--new-key` writes 32 random bytes as hex with mode 0600; a key shorter than that is refused |
| A12 | All earlier tests pass |

## Stated limits (not goals)
- Frames are authenticated, not encrypted. Someone on the path can read the disk contents. Use a tunnel (SSH, WireGuard) on an untrusted network.
- One shared key, no per-user accounts, no key rotation.
- The agent is Python on Linux. No Windows service.
- A source that changes while it is pulled (a live device) will fail the final hash check; that is the intended result.
