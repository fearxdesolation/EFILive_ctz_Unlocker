"""
ctz_unlock.py — core container parsing, CRC-16, and the INI "unlock" step.

Refactored, importable version of the original ctz_unlock.py helper. This module
handles the *metadata* side of unlocking an EFILive V8 .ctz (CXZ) tune:
  - parse/validate the container layout,
  - verify the four container CRCs (H/M/S/D),
  - flip [SECURITY] Read/Modify to 1 (same byte length),
  - recompute CRC-M.

It does NOT touch the scrambled sector table / payload — that is ctz_rescramble.py.
Flipping Read/Modify alone is NOT sufficient (the Read bit also selects the data
XOR key); the full pipeline lives in ctz_rescramble.unlock_bytes().

No side effects on import. Pure standard library.
"""
import struct

MAGIC = b".CXZ"


class CtzError(Exception):
    """Raised when a file is not a supported/valid CXZ container."""


# --- CRC-16/ARC (poly 0x8005, reflected 0xA001), table-driven for speed -------
_CRC16_TBL = []
for _i in range(256):
    _c = _i
    for _ in range(8):
        _c = (_c >> 1) ^ (0xA001 if _c & 1 else 0)
    _CRC16_TBL.append(_c)


def crc16(buf, init):
    crc = init & 0xFFFF
    tbl = _CRC16_TBL
    for b in buf:
        crc = tbl[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return crc & 0xFFFF


# CRC seeds / storage offsets (see EFILive_V8_CXZ_CRC_and_Lock_Analysis.md)
SEED_H, SEED_M, SEED_S, SEED_D = 0x4EAD, 0x8E7A, 0xB70C, 0xDA7A


class CtzFile:
    """Parsed layout + metadata of a CXZ container (read-only view of bytes)."""

    def __init__(self, data: bytes):
        self.data = data
        n = len(data)
        if n < 0x400:
            raise CtzError("File is too small to be a .ctz container.")
        if data[0x3F8:0x3FC] != MAGIC:
            raise CtzError("Not an EFILive .ctz file (missing '.CXZ' magic at 0x3F8).")
        self.version = struct.unpack_from("<H", data, 0x06)[0]
        if not (7 <= self.version <= 18):
            raise CtzError(f"Unsupported container format version {self.version} (expected 7..18).")
        self.ini_len = struct.unpack_from("<I", data, 0x10)[0]
        self.block_count = struct.unpack_from("<I", data, 0x14)[0]
        self.payload_len = struct.unpack_from("<I", data, 0x18)[0]
        if self.block_count == 0 or self.block_count > 100000:
            raise CtzError(f"Implausible block count {self.block_count}.")
        self.ini_start = 0x400
        self.integrity = self.ini_start + self.ini_len          # 8-byte integrity block
        self.table = self.integrity + 8                          # sector table
        self.data_start = self.table + self.block_count * 12     # payload start
        self.data_end = self.data_start + self.payload_len - 1   # last payload byte
        if self.integrity + 8 > n or self.data_end + 1 > n:
            raise CtzError("Declared lengths exceed the file size (corrupt or truncated file).")
        self.ini = data[self.ini_start:self.integrity]
        if b"[SECURITY]" not in self.ini:
            raise CtzError("No [SECURITY] metadata section found "
                           "(file may be V3-encrypted or not a tune file).")

    # --- CRC verification ----------------------------------------------------
    def crc_values(self):
        d = self.data
        cH = crc16(d[0x000:0x3FE], SEED_H)
        sH = struct.unpack_from("<H", d, 0x3FE)[0]
        cM = crc16(d[self.integrity:self.integrity + 6], crc16(self.ini, SEED_M))
        sM = struct.unpack_from("<H", d, self.integrity + 6)[0]
        cS = crc16(d[self.table:self.table + self.block_count * 12], SEED_S)
        sS = struct.unpack_from("<H", d, self.integrity + 2)[0]
        cD = crc16(d[self.data_start:self.data_start + self.payload_len], SEED_D)
        sD = struct.unpack_from("<H", d, self.integrity + 4)[0]
        return {"H": (cH, sH), "M": (cM, sM), "S": (cS, sS), "D": (cD, sD)}

    def verify_crcs(self):
        vals = self.crc_values()
        bad = [k for k, (c, s) in vals.items() if c != s]
        return vals, bad

    # --- [SECURITY] parsing / flipping --------------------------------------
    def security_bounds(self):
        s = self.ini.find(b"[SECURITY]")
        e = self.ini.find(b"[", s + 1)
        if e == -1:
            e = len(self.ini)
        return s, e

    def security_flags(self):
        """Return dict of the Read/Modify integer values (or None if absent)."""
        s, e = self.security_bounds()
        sec = self.ini[s:e]
        out = {}
        for key in (b"Read", b"Modify"):
            i = sec.find(key + b"=")
            if i == -1:
                out[key.decode()] = None
                continue
            j = i + len(key) + 1
            k = j
            while k < len(sec) and sec[k:k + 1] not in (b"\r", b"\n"):
                k += 1
            val = sec[j:k].strip()
            out[key.decode()] = int(val) if val.isdigit() else None
        return out

    def flipped_ini(self):
        """Return a copy of the INI with Read=1 and Modify=1 (same length)."""
        s, e = self.security_bounds()
        sec = bytearray(self.ini[s:e])
        for key in (b"Read", b"Modify"):
            pat = key + b"="
            i = sec.find(pat)
            if i == -1:
                raise CtzError(f"[SECURITY] has no '{key.decode()}' key.")
            j = i + len(pat)
            k = j
            while k < len(sec) and sec[k:k + 1] not in (b"\r", b"\n"):
                k += 1
            if sec[j:k] != b"1":
                sec[j:k] = b"1"          # value -> '1'; keeps length if originally single digit
        new_ini = self.ini[:s] + bytes(sec) + self.ini[e:]
        if len(new_ini) != len(self.ini):
            raise CtzError("Read/Modify value was not a single digit; cannot flip in place.")
        return new_ini

    def forced_locked_ini(self):
        """INI with Read=0/Modify=0 (used to reconstruct the original locked digest)."""
        s, e = self.security_bounds()
        sec = bytearray(self.ini[s:e])
        for key in (b"Read", b"Modify"):
            pat = key + b"="
            i = sec.find(pat)
            if i == -1:
                continue
            j = i + len(pat)
            k = j
            while k < len(sec) and sec[k:k + 1] not in (b"\r", b"\n"):
                k += 1
            sec[j:k] = b"0"
        new_ini = self.ini[:s] + bytes(sec) + self.ini[e:]
        if len(new_ini) != len(self.ini):
            return None
        return new_ini


def compute_crcM(ini: bytes, integrity_first6: bytes) -> int:
    return crc16(integrity_first6, crc16(ini, SEED_M))


def set_security_values(ini: bytes, changes: dict, log=lambda *a: None) -> bytes:
    """Replace key=value lines in [SECURITY]; values may change length.

    Only keys already present are modified (no keys added/removed, so the
    '[SECURITY],N' count stays valid). All CRLF formatting is preserved.
    """
    s = ini.find(b"[SECURITY]")
    if s == -1:
        raise CtzError("No [SECURITY] metadata section found.")
    e = ini.find(b"[", s + 1)
    if e == -1:
        e = len(ini)
    out = bytearray(ini)
    sec = bytes(ini[s:e])
    for key, val in changes.items():
        pat = key + b"="
        i = sec.find(pat)
        # must be at the start of a line
        while i != -1 and i > 0 and sec[i - 1:i] not in (b"\n", b"\r"):
            i = sec.find(pat, i + 1)
        if i == -1:
            log(f"  [SECURITY] has no '{key.decode()}' key (skipped)")
            continue
        j = i + len(pat)
        k = j
        while k < len(sec) and sec[k:k + 1] not in (b"\r", b"\n"):
            k += 1
        old = bytes(sec[j:k])
        if old != val:
            out[s + j:s + k] = val
            sec = bytes(out[s:e])
            log(f"  {key.decode()}={val.decode()} (was {old.decode('ascii', errors='replace')})")
        else:
            log(f"  {key.decode()}={val.decode()} (unchanged)")
    return bytes(out)