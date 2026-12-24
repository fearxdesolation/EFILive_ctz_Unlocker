"""
ctz_rescramble.py — re-scramble the sector table + payload under the unlocked key.

Refactored, importable version of the original ctz_rescramble.py. This is the step
that actually makes an offline unlock work: the [SECURITY] Read bit selects which
SHA-256(INI)-derived XOR key decodes BOTH the 12-byte sector records and the payload
blocks. Flipping Read alone (ctz_unlock.py) decodes the on-disk data with the wrong
key -> "Invalid sector address". Here we re-encode the data under the key V8 will use
when Read=1, derived from the NEW INI, preserving every meaningful decoded byte.

Key facts (see EFILive_Sector_Address_Error_Analysis.md):
  digest = SHA-256(INI bytes exactly as stored)
  Read=0 (locked)  : EBX = digest[(0x100 - raw[11]) & 0x1F]   (negated index)
  Read=1 (unlocked): EBX = digest[ raw[11]          & 0x1F]   (positive index)
  keystream[i] = (i&0xFF) ^ padbyte(i) ^ ((EBX*(i+1))&0xFF) ^ (version&0xFF if version>=14)
  pad = standard CRC-32 table (poly 0xEDB88320), 256 little-endian dwords = 1024 bytes,
        read TRANSPOSED: padbyte(i) = pad[4*(i&0xFF) + ((i>>8)&3)].
  The transform is pure XOR -> self-inverse (same function encodes and decodes).

No side effects on import. Pure standard library (no EFILive install required).
"""
import hashlib
import struct

from ctz_unlock import (CtzFile, CtzError, crc16, compute_crcM,
                        SEED_H, SEED_S, SEED_D, set_security_values)


# --- the 1024-byte XOR pad = standard CRC-32/ISO-HDLC table --------------------
def make_pad() -> bytes:
    tbl = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ (0xEDB88320 if c & 1 else 0)
        tbl.append(c)
    return struct.pack("<256I", *tbl)


PAD = make_pad()


class Scrambler:
    """XOR scrambler with a per-EBX keystream cache (fast bulk transform)."""

    def __init__(self, version: int, pad: bytes = PAD):
        self.version = version
        self.pad = pad
        self.vx = (version & 0xFF) if version >= 14 else 0
        # The decoder reads the 256-dword pad TRANSPOSED: for byte index i it uses
        # dword (i & 0xFF), byte lane ((i >> 8) & 3)  ->  pad[4*(i&0xFF) + ((i>>8)&3)].
        # Precompute that permutation once so the keystream can index it linearly.
        self.eff_pad = bytes(pad[4 * (i & 0xFF) + ((i >> 8) & 3)] for i in range(1024))
        self._cache = {}

    def keystream(self, ebx: int, n: int) -> bytes:
        buf = self._cache.get(ebx)
        if buf is None or len(buf) < n:
            buf = bytearray(max(n, 4096))
            ep, vx = self.eff_pad, self.vx
            for i in range(len(buf)):
                buf[i] = (i & 0xFF) ^ ep[i & 0x3FF] ^ ((ebx * (i + 1)) & 0xFF) ^ vx
            self._cache[ebx] = buf
        return bytes(buf[:n])

    def transform(self, buf: bytes, ebx: int) -> bytes:
        n = len(buf)
        if n == 0:
            return b""
        ks = self.keystream(ebx, n)
        return (int.from_bytes(buf, "big") ^ int.from_bytes(ks, "big")).to_bytes(n, "big")


def _idx(raw11: int, branch: str) -> int:
    # branch 'locked' = Read=0 = negated ; 'unlocked' = Read=1 = positive
    return (0x100 - raw11) & 0xFF if branch == "locked" else raw11


def _ebx(digest: bytes, raw11: int, branch: str) -> int:
    return digest[_idx(raw11, branch) & 0x1F]


def _decode_records(ctz: CtzFile, scr: Scrambler, digest: bytes, branch: str):
    """Decode all sector records; return list of dicts or None if layout invalid."""
    recs = []
    ds, de = ctz.data_start, ctz.data_end
    for k in range(ctz.block_count):
        raw = ctz.data[ctz.table + k * 12: ctz.table + (k + 1) * 12]
        dec = scr.transform(raw, _ebx(digest, raw[11], branch))
        addr, w4, w6, w8 = struct.unpack_from("<IHHH", dec, 0)
        recs.append({"raw": raw, "dec": dec, "addr": addr, "w4": w4,
                     "w6": w6, "w8": w8, "b10": dec[10], "b11": dec[11]})
    # strong structural validation
    if not recs or recs[0]["addr"] != ds:
        return None
    pos = ds
    for k, r in enumerate(recs):
        if r["addr"] != pos:
            return None
        if not (0 < r["w8"] <= 0x1000):
            return None
        if not (ds <= r["addr"] <= de):
            return None
        pos += r["w8"]
    if pos != de + 1:
        return None
    return recs


def find_source_encoding(ctz: CtzFile, scr: Scrambler, log=lambda *a: None):
    """Determine (digest, branch) that correctly decodes the on-disk data.

    Handles: original locked files, properly-unlocked files, and 'naive' unlocks
    (Read/Modify flipped but data still under the old locked key) by reconstructing
    the Read=0 INI digest. Returns (digest, branch, records) or raises CtzError.
    """
    candidates = []
    digest_cur = hashlib.sha256(ctz.ini).digest()
    candidates.append(("current INI", digest_cur))
    locked_ini = ctz.forced_locked_ini()
    if locked_ini is not None and locked_ini != ctz.ini:
        candidates.append(("reconstructed Read=0 INI", hashlib.sha256(locked_ini).digest()))
    for label, digest in candidates:
        for branch in ("locked", "unlocked"):
            recs = _decode_records(ctz, scr, digest, branch)
            if recs is not None:
                log(f"  encoding detected: {label} / {branch} branch "
                    f"({ctz.block_count}/{ctz.block_count} records valid)")
                return digest, branch, recs
    raise CtzError("Could not determine the data encoding. The file may be V3-encrypted, "
                   "corrupted, or use an unsupported layout. Original left untouched.")


def rescramble(ctz: CtzFile, new_ini: bytes, log=lambda *a: None) -> bytes:
    """Re-encode table+payload under the Read=1 key from new_ini; return full new file.

    Supports variable-length INI edits (e.g. VIN=0 / Master=0 / Remote=0):
    the header's INI-length dword and CRC-H are updated, integrity block/table/
    payload shift by delta, and every decoded sector address (absolute file offset)
    is shifted by delta.
    """
    scr = Scrambler(ctz.version)
    src_digest, src_branch, recs = find_source_encoding(ctz, scr, log)
    dst_digest = hashlib.sha256(new_ini).digest()
    dst_branch = "unlocked"                       # Read=1 -> positive index
    delta = len(new_ini) - len(ctz.ini)
    new_data_start = ctz.data_start + delta

    if src_digest == dst_digest and src_branch == dst_branch and delta == 0:
        log("  file already uses the unlocked key; output will be byte-identical.")

    # --- re-encode sector table (with shifted absolute addresses if delta != 0) ---
    new_table = bytearray()
    blocks = []
    for r in recs:
        raw = r["raw"]
        P = bytearray(r["dec"])
        if delta:
            struct.pack_into("<I", P, 0, r["addr"] + delta)
        c = raw[11]                               # keep key-carrier byte
        ebx_src = _ebx(src_digest, c, src_branch)
        ebx_dst = _ebx(dst_digest, c, dst_branch)
        # sanity: decoded record must match the source decode
        assert scr.transform(raw, ebx_src) == r["dec"]
        R = bytearray(12)
        ks = scr.keystream(ebx_dst, 12)
        for i in range(11):
            R[i] = P[i] ^ ks[i]
        R[11] = c
        assert scr.transform(bytes(R), ebx_dst)[:11] == P[:11]
        new_table += R
        blocks.append((r["addr"] + delta, r["w8"], ebx_src, ebx_dst))
    log(f"  re-encoded {len(recs)} sector records"
        + (f" (addresses shifted by {delta:+d})" if delta else ""))

    # --- re-encode payload (contiguous tiling by w8) ---
    payload = ctz.data[ctz.data_start:ctz.data_end + 1]
    new_payload = bytearray()
    pos = 0
    for (addr, L, ebx_src, ebx_dst) in blocks:
        assert addr == new_data_start + pos, "sector tiling mismatch"
        rawblk = payload[pos:pos + L]
        plain = scr.transform(rawblk, ebx_src)
        newblk = scr.transform(plain, ebx_dst)
        assert scr.transform(newblk, ebx_dst) == plain
        new_payload += newblk
        pos += L
    assert pos == ctz.payload_len
    log(f"  re-encoded payload: {len(new_payload):,} bytes")

    # --- header (INI length + CRC-H) ---
    new_header = bytearray(ctz.data[0:0x400])
    if delta:
        struct.pack_into("<I", new_header, 0x10, len(new_ini))
    crcH = crc16(new_header[0:0x3FE], SEED_H)
    struct.pack_into("<H", new_header, 0x3FE, crcH)

    # --- integrity block + CRC-S/D/M ---
    field = ctz.data[ctz.integrity:ctz.integrity + 2]      # keep 0x3889 field
    crcS = crc16(bytes(new_table), SEED_S)
    crcD = crc16(bytes(new_payload), SEED_D)
    integ = bytearray(field + struct.pack("<HH", crcS, crcD))
    crcM = compute_crcM(new_ini, bytes(integ))
    integ += struct.pack("<H", crcM)
    log(f"  CRC-H={crcH:04X}  CRC-S={crcS:04X}  CRC-D={crcD:04X}  CRC-M={crcM:04X}")

    # --- assemble ---
    out = bytearray()
    out += new_header
    out += new_ini
    out += integ
    out += new_table
    out += new_payload
    out += ctz.data[ctz.data_end + 1:]  # footer
    if len(out) != len(ctz.data) + delta:
        raise CtzError("Internal error: unexpected output size.")
    return bytes(out)


def verify_unlocked(data: bytes, log=lambda *a: None) -> bool:
    """Independently verify the output: all CRCs + simulated V8 unlocked decode."""
    ctz = CtzFile(data)
    vals, bad = ctz.verify_crcs()
    for k in ("H", "M", "S", "D"):
        c, s = vals[k]
        log(f"  CRC-{k}: computed={c:04X} stored={s:04X} {'OK' if c == s else 'FAIL'}")
    if bad:
        return False
    scr = Scrambler(ctz.version)
    digest = hashlib.sha256(ctz.ini).digest()
    recs = _decode_records(ctz, scr, digest, "unlocked")
    if recs is None:
        log("  unlocked decode: INVALID sector layout")
        return False
    log(f"  unlocked decode: {len(recs)}/{ctz.block_count} valid sector addresses & sizes")
    # payload round-trip + known-data sanity is done by caller; here confirm decode consistency
    return True


def unlock_bytes(data: bytes, log=lambda *a: None,
                 remove_vin: bool = False,
                 remove_master_remote: bool = False) -> bytes:
    """Top-level pipeline: parse -> verify CRCs -> edit INI -> re-scramble -> verify.

    Always sets [SECURITY] Read=1, Modify=1. Optionally also removes the VIN
    restriction (VIN=0) and/or the Master/Remote license lock (Master=0, Remote=0),
    matching the 'no restriction = 0' convention in the reference files.

    Returns the new (unlocked) file bytes. Raises CtzError on any problem.
    The input bytes are never modified.
    """
    ctz = CtzFile(data)
    log(f"  container: version {ctz.version}, {ctz.block_count} blocks, "
        f"INI {ctz.ini_len} B, payload {ctz.payload_len:,} B")
    vals, bad = ctz.verify_crcs()
    if bad:
        raise CtzError("Input file fails container CRC check(s): "
                       + ", ".join("CRC-" + b for b in bad)
                       + ". It may already be corrupt; refusing to modify.")
    log("  input CRC-H/M/S/D: all valid")
    flags = ctz.security_flags()
    log(f"  security: Read={flags.get('Read')} Modify={flags.get('Modify')}")

    changes = {b"Read": b"1", b"Modify": b"1"}
    if remove_vin:
        changes[b"VIN"] = b"0"
    if remove_master_remote:
        changes[b"Master"] = b"0"
        changes[b"Remote"] = b"0"
    new_ini = set_security_values(ctz.ini, changes, log)
    delta = len(new_ini) - len(ctz.ini)
    if delta:
        log(f"  INI length changed: {len(ctz.ini)} -> {len(new_ini)} ({delta:+d} B); "
            "header and sector addresses adjusted")

    out = rescramble(ctz, new_ini, log)
    log("  verifying output ...")
    if not verify_unlocked(out, log):
        raise CtzError("Output verification failed; nothing written.")
    return out