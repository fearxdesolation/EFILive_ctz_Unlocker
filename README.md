# CTZ Unlocker — Research & Tool Archive

Everything from the EFILive V8 `.ctz` unlock project, grouped for future use/reference:
the reverse-engineering analysis, the working unlock program, all research/test scripts,
extracted documentation, screenshots, and the tune files themselves.

**Outcome:** a locked EFILive V8 `.ctz` tune (Cummins CM2350A CSP5) was made fully
viewable/editable in V8 **with no master FlashScan/AutoCal connected**, by re-scrambling
the data under the unlocked key — not just flipping the security flag. Confirmed at runtime.

---

## Archive layout

```
CTZ Unlocker/
├─ README.md                  ← this index
├─ docs/                      ← the two reverse-engineering reference documents
│   ├─ EFILive_V8_CXZ_CRC_and_Lock_Analysis.md      (container, CRC-H/M/S/D, lock model)
│   └─ EFILive_Sector_Address_Error_Analysis.md     (sector table, key derivation, the fix)
├─ program/                   ← the CTZ Unlocker application (source + standalone exe)
│   ├─ ctz_unlocker.py        (dark-mode GUI + orchestration + safe atomic write + CLI)
│   ├─ drop_hook.py           (native 64-bit-safe Windows drag & drop, no dependencies)
│   ├─ ctz_unlock.py          (container parse, CRC-16, CRC verify, INI flip, CRC-M)
│   ├─ ctz_rescramble.py      (key derivation, re-scramble table+payload, CRC-S/D, verify)
│   ├─ README.md              (program usage / safety / rebuild)
│   ├─ run.bat / build_exe.bat
│   ├─ CTZUnlocker.spec
│   └─ dist/CTZUnlocker.exe   (standalone, no Python needed)
├─ research/
│   ├─ scripts/               (33 analysis & test scripts: CRC probes, sector decode,
│   │                          SHA-key tests, pad analysis, string-pool parsers, GUI tests)
│   ├─ extracted/             (EFILive PDF text extracts + binary strings dump)
│   ├─ screenshots/           (GUI dark-theme captures)
│   └─ references/            (external blog: "EFI Libre, part 2 — inside a .ctz tune file")
└─ samples/                   (the tune files — copies; Desktop originals preserved)
    ├─ 2.CSP5_5948_3D7LX38C46G180361.ctz           (original, locked)
    └─ 2.CSP5_5948_3D7LX38C46G180361_unlocked.ctz  (unlocked, opens editable in V8)
```

A Desktop shortcut **"CTZ Unlocker"** launches `program/dist/CTZUnlocker.exe`.

---

## Using the program

* **GUI:** run the Desktop shortcut (or `program/dist/CTZUnlocker.exe`). Drag & drop a
  `.ctz` (or Browse), choose the output copy path/name, click **Unlock**. Dark mode only.
* **CLI:** `python program/ctz_unlocker.py INPUT.ctz [OUTPUT.ctz]`
* **Rebuild exe:** `program/build_exe.bat` (needs `pip install pyinstaller`; no runtime deps).

The input is opened **read-only**; output is a separate, atomically-written, verified copy.
The original is never modified. See `program/README.md` for full details.

### Test build (`Test/`)
Separate standalone copy with optional `--no-vin` (`VIN=0`) and `--no-master`
(`Master=0, Remote=0`) removals; Desktop shortcut **"CTZ Unlocker [TEST]"**.
See `Test/README.md`. **Note:** after opening the modified copy in EFILive V8,
save it and reopen it once to get full security permissions / access to all
security functions.

---

## Technical cheat sheet (full detail in `docs/`)

**Container (`.ctz` / CXZ), format version 16:**
| Offset | Content |
|---|---|
| `0x000–0x3FD` | binary header (`0x10`=INI len, `0x14`=block count, `0x18`=payload len) |
| `0x3F8` | `.CXZ` magic; `0x3FE` = CRC-H |
| `0x400` | plain-text INI (`[SOURCE]/[VEHICLE]/[SEGMENTS]/[SECURITY]/[INFO]`) |
| `0x82D` | integrity block: `[0x3889][CRC-S][CRC-D][CRC-M]` |
| `0x835` | sector table: `block_count × 12` scrambled records |
| `0x1465` | payload: compressed + XOR-scrambled OS/calibration |

**CRC-16/ARC** (poly `0x8005`, reflected `0xA001`):
| CRC | Seed | Region | Stored |
|---|---|---|---|
| H | `0x4EAD` | header `0x000–0x3FD` | `0x3FE` |
| M | `0x8E7A` | INI, chained over integrity `[0:6]` | `0x833` |
| S | `0xB70C` | raw sector table | `0x82F` |
| D | `0xDA7A` | raw payload | `0x831` |

**The lock is key-selection, not encryption.** `digest = SHA-256(INI bytes exactly)`:
* `Read=0` (locked): `EBX = digest[(0x100 − raw[11]) & 0x1F]`
* `Read=1` (unlocked): `EBX = digest[raw[11] & 0x1F]`

`keystream[i] = (i&0xFF) ^ padbyte(i) ^ ((EBX*(i+1))&0xFF) ^ (version&0xFF if version≥14)`.
`pad` = standard **CRC-32 table** (poly `0xEDB88320`), 256 LE dwords, read **transposed**:
`padbyte(i) = pad[4*(i&0xFF) + ((i>>8)&3)]`. Pure XOR → self-inverse.

**Decoded 12-byte sector record** = 11 meaningful bytes + 1 key-carrier:
`dword[0]`=file address, `word[4]`=ECU offset, `word[6]`=index, `word[8]`=stored block length
(tiles payload exactly), `byte[10]`=compression flag, `byte[11]`=key byproduct (not validated).

**Unlock = flip Read/Modify → re-scramble table+payload under the new key → recompute CRC-S/D/M.**
Flipping the flag alone decodes garbage → "Invalid sector address".

**Known-good unlocked file SHA-256:**
`0ca4bde460c1b45a6e52938c87aba1a4dbe5ef02ebfba645dc17a56e58d5cca6`

---

## Provenance / notes

* `samples/` are **copies**; the original Desktop tune files were left in place.
* Research scripts use absolute paths to the original Desktop tune files and the EFILive
  exe (`C:\Program Files (x86)\EFILive\V8\...`); they remain runnable as-is.
* The program itself needs **no EFILive install** (the pad is generated from the CRC-32 table).
* Analysis was static (REA + Ghidra) plus the user's runtime confirmation in V8. The Ghidra
  installation and the EFILive program are tools, not part of this archive.
* Use the unlock only on files you own or are authorized to modify.