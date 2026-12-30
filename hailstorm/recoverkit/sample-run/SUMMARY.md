# Recovery summary

- Source: `/home/claude/recoverkit/td/test_drive.img`
- Image: `/home/claude/recoverkit/run1/image.img`  sha256 `04467426977b667eefcafba524534e8f8dd4cd7ce52532b98ac11543f7c298d9`  (122,683,392 bytes)
- Mapfile: 0 bad bytes, 0 untried

**47 recovered items -> 15 distinct files kept, 32 duplicates not copied again.**

| verified | files |
|---|---|
| Y | 15 |

| method | verified | files |
|---|---|---|
| photorec | Y | 1 |
| tsk-allocated | Y | 7 |
| tsk-deleted | Y | 7 |

## Checks

| check | result | detail |
|---|---|---|
| image == source (sha256) | pass | source re-hashed after imaging |
| unreadable bytes in source | pass | 0 bad bytes, 0 untried (mapfile) |
| p1 allocated: hashdeep audit | pass | 5 matched, 0 mismatched, 0 missing; hashdeep says: hashdeep: Audit passed |
| p2 allocated: hashdeep audit | pass | 2 matched, 0 mismatched, 0 missing; hashdeep says: hashdeep: Audit passed |

## Not fully verified, and why

- none
