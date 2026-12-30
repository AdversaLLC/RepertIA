# archaeologist-linux: Phase 1 notes
sha256 760505f7cf739d8249d25f95637c89edbafe43e0c4084e05ba7ff9d4e816e19a, 62,920 B (identical to the earlier upload c26a3241)

## What it is [seen]
- ELF64 x86-64 PIE, C++ (GCC 13.3.0 Ubuntu 24.04), NOT stripped, BIND_NOW, full RELRO, NX stack.
- NEEDED: libstdc++, libm, libgcc_s, libc. All logic is in `main` (10,476 B) plus `readfile()`; helpers are inlined.
- Usage: archaeologist [options] <file>; options --json --deep --stats --strings --hex --partitions --hash --entropy --report --find --find-hex --base64-encode/decode --scan --carve --unknown --mime --timeline --quiet.

## Capability map from imports [seen]
- libc: memcmp/memcpy/memmove/memset/strlen/tolower/strtoull/log2 -> parsing and entropy only.
- C++: ifstream/ofstream, std::filesystem::recursive_directory_iterator + status -> reads files, walks dirs.
- NONE: sockets/connect/getaddrinfo, exec*/system/popen/fork, dlopen, ptrace, setuid, chmod, unlink/rename.
  (The 8 risk-grep hits were std::filesystem symbols matching "system"; verified via c++filt.)

## I/O surface
- Read: readfile() @0x7fbf opens with mode 0xc = in|binary [seen].
- Write: one ofstream in main @0x5bae, mode 0x10 = out [seen]. Observed: --report FILE -> openat(O_WRONLY|O_CREAT|O_TRUNC) [seen at runtime].
- Network/IPC/persistence: none in imports [seen]; none in strace across 3 runs under unshare -n [seen].

## Behaviour checks (strace, unshare -n, read-only input)
- --carve OUTDIR on a blob with a JPEG @1000 and a ZIP: exit 0, 0 files written [seen] -> carving advertised but not functional for this input.
- --deep / --json: format detected only at offset 0 ("Unknown binary format") [seen].

## Risks
- --report silently truncates an existing file at the given path [seen].
- Claims (carving, "evidence scoring", "CRC32-ready") exceed observed behaviour [seen for carving].

## Open questions [unknown]
- Does --carve need another argument order, or only work with --scan? Not established.
- --partitions / --timeline accuracy not tested.

## Docker sandbox reproduction (as specified): FROM scratch image (binary + libc/libm/libstdc++/libgcc_s + ld.so),
## --network none --read-only --cap-drop ALL --security-opt no-new-privileges, USER nobody, samples mounted :ro, one writable /out
- --carve /out FILE and --scan /in --carve /out: 0 files written [seen]
- --report /out/report.txt: 1 file written (352 B, owner nobody) [seen]
- --find-hex ffd8ff: "FOUND at byte offset 1000" -> the JPEG is located, so search works but carving doesn't [seen]
- input sha256 unchanged afterwards (c8b4659e...) [seen]
