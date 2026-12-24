# CTZ Unlocker v1.2

Standalone version with optional VIN and Master/Remote security-removal features.

Everything is self-contained here: source, `dist/CTZUnlocker.exe`, `run.bat`,
`build_exe.bat`. Your original input files are never modified — output is always
a separate, verified copy.

---

## New features in v1.2

In addition to the standard `Read=1, Modify=1` unlock, two optional checkboxes
(CLI flags) are available:

| Option | CLI flag | `[SECURITY]` change | Reference convention |
|---|---|---|---|
| Remove VIN lock | `--no-vin` | `VIN=3D7LX38C46G......` → `VIN=0` | `1.STOCK_5948_3D7LX38C46G180361.ctz` has `VIN=0` |
| Remove Master/Remote lock | `--no-master` | `Master=003871620943` → `Master=0`, `Remote=003871620943` → `Remote=0` | older `.ctd` has `Remote=0`; modern INI uses `0` for all "no restriction" fields |

Both options are optional and off by default.

> **Important — save & reopen in EFILive V8:**
> After opening the modified copy in V8, the VIN and Master/Remote restrictions are
> already removed, but to get **full security permissions** (access to all security
> functions in V8) you must **save the file in V8 and then reopen it**. V8 rewrites
> the security state on save, so the reopened copy has full access.
>
> This note is also shown under the checkboxes in the GUI.

### Why variable-length INI edits need special handling

The XOR key that scrambles the sector table and payload is `SHA-256(INI bytes)`.
Shortening `VIN`, `Master`, and/or `Remote` changes **both** the INI digest **and**
the INI length, which shifts the integrity block, sector table, and payload.
Therefore this build also:

1. updates the header's INI-length dword at `0x10`,
2. recomputes **CRC-H** (the header CRC covers `0x10`),
3. shifts every decoded sector's absolute file offset by the INI length delta,
4. re-scrambles the sector table and payload under the new SHA-256 key,
5. recomputes **CRC-S / CRC-D / CRC-M**,
6. re-verifies all CRCs and the full 260-record layout before writing.

### Usage

* **GUI:** run `dist/CTZUnlocker.exe`, drop/browse a `.ctz`, tick either option,
  choose the output copy, click **Unlock**.
* **CLI:**
  ```
  python ctz_unlocker.py INPUT.ctz [OUTPUT.ctz] [--no-vin] [--no-master]
  ```

---

## Verification performed

Tested on both `2.CSP5_5948_3D7LX38C46G180361.ctz` (locked) and
`1.STOCK_5948_3D7LX38C46G180361.ctz` (stock/no-VIN-lock):

* Base unlock (no new options) reproduces the known-good production output
  (`0ca4bde460c1b45a6e52938c87aba1a4dbe5ef02ebfba645dc17a56e58d5cca6`).
* All option combinations (`--no-vin`, `--no-master`, both) pass CRC-H/M/S/D,
  simulate a valid 260/260 unlocked V8 load with shifted addresses, and keep the
  calibration payload **plaintext byte-identical** to the original.
* GUI test with both checkboxes enabled and CLI test both produce the expected file.

**Runtime confirmed (user):** EFILive V8 opens the file with the VIN and Master/Remote
locks removed; saving the file in V8 and reopening it then grants full security
permissions / access to all security functions (see note above).

---

## Caveats

* `--no-master` sets `Master=0, Remote=0`. If V8 rejects `0` for this field, the
  alternative is an empty value (`Master=`, `Remote=`) or `.` — easy to change in
  `ctz_unlock.py:set_security_values` and re-test.
* Only keys already present in `[SECURITY]` are modified (no keys added/removed,
  so `[SECURITY],25` stays consistent).
* Format version 16 / 260-block CXZ containers (same scope as the main program).
* Use only on files you own or are authorized to modify.
