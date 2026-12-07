#!/usr/bin/env python3
"""
opi6plus_scmi_patch.py - Patch the Orange Pi 6 Plus BIOS (CIX P1 / Sky1) for mainline Linux:
  * ACPI SCMI on (like Radxa O6N "Enable ACPI SCMI"): SCMI.DVFS + SCMI.CLKS enabled,
    SCMI _STA 0x0F, "reg-io-width"=4 on SHM0/SHM1
  * O6N-style display cluster: "cix,linlon-dpu-slave" on DPU0-4, shared DPU IRQs,
    new LNCL (CIXH50C0) device
  * DP02 no longer linked to the eDP panel (EDP0)
  * DPU2 + DP02 (eDP path) disabled and removed from the cluster (they froze the kernel)
Then rebuilds the UEFI firmware volume and re-signs the TBBR content certificate.

Usage:
  python3 opi6plus_scmi_patch.py IN.bin OUT.bin --key oem_privatekey.pem [--only-scmi]

  --only-scmi   only the SCMI part (variant 1: GPU works, display path unchanged)

Requirements: Python 3.8+, python3-cryptography.
Signing key: Platform/CIX/Sky1/PackageTool/Keys/oem_privatekey.pem from
  https://github.com/radxa/edk2-non-osi (branch cix_p1_dev_2026q2)
The script checks that the key matches the certificate already in the image.

Tested with: OPI6PLUS_BIOS_1.4_General.bin. NO WARRANTY - keep a way to reflash (SPI programmer).
"""
import argparse, hashlib, lzma, struct, sys, uuid

# ----------------------------------------------------------------------------- helpers
def die(msg):
    sys.exit("ERROR: " + msg)

def need(cond, msg):
    if not cond:
        die(msg)

def guid_bytes(s):
    return uuid.UUID(s).bytes_le

UUID_BL33      = guid_bytes("a7eed0d6-eafc-4bd5-9782-9934f234b6e4")
UUID_NT_CERT   = guid_bytes("f3c1c48e-635d-11e4-a7a9-87ee40b23fa7")
GUID_ACPITABLE = guid_bytes("7e374e25-8e01-4fee-87f2-390c23c606cd")
FIP_TOC        = struct.pack("<I", 0xAA640001)

# ----------------------------------------------------------------------------- LZMA (EDK2 format)
def lz_dec(raw):
    p = raw[0]; ds = struct.unpack_from("<I", raw, 1)[0]
    f = [{"id": lzma.FILTER_LZMA1, "dict_size": ds, "lc": p % 9, "lp": (p // 9) % 5, "pb": p // 45}]
    return lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=f).decompress(raw[13:])

def lz_enc(data, props, ds):
    f = [{"id": lzma.FILTER_LZMA1, "dict_size": ds, "lc": props % 9, "lp": (props // 9) % 5,
          "pb": props // 45, "preset": 9 | lzma.PRESET_EXTREME}]
    raw = lzma.compress(data, format=lzma.FORMAT_RAW, filters=f)
    return bytes([props]) + struct.pack("<I", ds) + struct.pack("<Q", len(data)) + raw

# ----------------------------------------------------------------------------- FV / FFS
def ffs_hdr_fix(b, fo):
    st, fc = b[fo + 23], b[fo + 17]
    b[fo + 16] = b[fo + 17] = b[fo + 23] = 0
    b[fo + 16] = (-sum(b[fo:fo + 24])) & 0xFF
    b[fo + 17], b[fo + 23] = fc, st

def fv_hdr_fix(b, fv):
    hl = struct.unpack_from("<H", b, fv + 48)[0]
    struct.pack_into("<H", b, fv + 50, 0)
    s = sum(struct.unpack_from("<%dH" % (hl // 2), b, fv)) & 0xFFFF
    struct.pack_into("<H", b, fv + 50, (-s) & 0xFFFF)

def fv_files(b, fv):
    L = struct.unpack_from("<Q", b, fv + 32)[0]
    hl = struct.unpack_from("<H", b, fv + 48)[0]
    ext = struct.unpack_from("<H", b, fv + 52)[0]
    o = fv + hl
    if ext:
        o = fv + ext + struct.unpack_from("<I", b, fv + ext + 16)[0]
    out = []
    while o < fv + L - 24:
        o = (o + 7) & ~7
        if b[o:o + 16] == b"\xff" * 16:
            break
        sz = int.from_bytes(b[o + 20:o + 23], "little")
        need(sz >= 24, "bad FFS file size at %#x" % o)
        out.append((o, sz, b[o + 18], bytes(b[o:o + 16])))
        o += sz
    return out, L

def check_fv(b, fv, name):
    hl = struct.unpack_from("<H", b, fv + 48)[0]
    need(sum(struct.unpack_from("<%dH" % (hl // 2), b, fv)) & 0xFFFF == 0, name + ": FV header checksum")
    files, L = fv_files(b, fv)
    for o, sz, t, g in files:
        h = bytearray(b[o:o + 24]); h[23] = 0; h[17] = 0
        need(sum(h) & 0xFF == 0, name + ": FFS header checksum at %#x" % o)
    return files

# ----------------------------------------------------------------------------- AML helpers
def pl_dec(b, o):
    n = b[o] >> 6
    if n == 0:
        return b[o] & 0x3F, 1
    v = b[o] & 0x0F
    for i in range(n):
        v |= b[o + 1 + i] << (4 + 8 * i)
    return v, n + 1

def pl_enc(v, n):
    if n == 1:
        if v >= 0x40:
            raise ValueError
        return bytes([v])
    out = [((n - 1) << 6) | (v & 0xF)]; v >>= 4
    for _ in range(n - 1):
        out.append(v & 0xFF); v >>= 8
    if v:
        raise ValueError
    return bytes(out)

def bump(b, pl_off, delta):
    """grow/shrink a PkgLength by delta; returns change of the encoding size"""
    l, n = pl_dec(b, pl_off)
    for m in range(n, 5):
        try:
            e = pl_enc(l + delta + (m - n), m); break
        except ValueError:
            continue
    b[pl_off:pl_off + n] = e
    return len(e) - n

def find_dev(b, name):
    hits, i = [], 0
    while True:
        i = b.find(b"\x5b\x82", i)
        if i < 0:
            break
        l, n = pl_dec(b, i + 2)
        if b[i + 2 + n:i + 2 + n + 4] == name:
            hits.append(i)
        i += 1
    need(len(hits) == 1, "device %s not found exactly once (%d)" % (name.decode(), len(hits)))
    return hits[0]

def sb_scope(b):
    o = 36
    while o < len(b):
        l, n = pl_dec(b, o + 1)
        if b[o] == 0x10 and b[o + 1 + n:o + 1 + n + 4] == b"_SB_":
            return o
        need(b[o] in (0x10, 0xA0, 0xA1), "unexpected top-level AML opcode %#x" % b[o])
        o += 1 + l
    die("Scope(_SB) not found")

def finish_table(b, orig_len):
    added = len(b) - orig_len
    sb = sb_scope(b)
    need(bump(b, sb + 1, added) == 0, "Scope(_SB) PkgLength encoding changed")
    struct.pack_into("<I", b, 4, len(b))
    b[9] = 0
    b[9] = (-sum(b)) & 0xFF

# ----------------------------------------------------------------------------- DSDT patches
UUID_DSD = b"\x11\x13\x0a\x10"   # ToUUID buffer header (20 bytes total)
REG_IO   = b"\x12\x12\x02\x0dreg-io-width\x00\x0a\x04"
SLAVE    = b"\x12\x19\x02\x0dcix,linlon-dpu-slave\x00\x01"
LNCL_HEX = ("5b82470b4c4e434c085f4849440d434958483530433000085f55494400142f5f53544108a026919191914745"
            "54560a23474554560a24474554560a25474554560a26474554560a27a40a0ba400085f44534412460602111"
            "30a1014d8ffdaba6e8c4d8a91bc9bbf4aa301124e0401124a04020d6369782c6470752d616370692d706174"
            "6873000d5c5f53422e445055302c5c5f53422e445055312c5c5f53422e445055322c5c5f53422e44505533"
            "2c5c5f53422e4450553400")

def patch_scmi(d):
    n0 = len(d)
    shm0, shm1, scmi, dvfs, clks = [find_dev(d, x) for x in (b"SHM0", b"SHM1", b"SCMI", b"DVFS", b"CLKS")]
    need(shm0 < shm1 < scmi < dvfs < clks, "unexpected SCMI device order")
    # DVFS / CLKS: Name(_STA, Zero) -> Name(_STA, 0x0B)
    for dv in (clks, dvfs):
        l, n = pl_dec(d, dv + 2)
        s = d.find(b"\x08_STA\x00", dv, dv + 2 + l)
        need(s > 0, "DVFS/CLKS _STA Zero not found (already patched?)")
        d[s:s + 6] = b"\x08_STA\x0a\x0b"
        need(bump(d, dv + 2, 1) == 0, "pkglen")
    # SCMI _STA 0x0B -> 0x0F
    s = d.find(b"\x08_STA\x0a\x0b", scmi, scmi + 40); need(s > 0, "SCMI _STA")
    d[s + 6] = 0x0F
    need(bump(d, scmi + 2, 2) == 0, "pkglen")
    # SHM1, SHM0: add reg-io-width = 4
    for sh in (shm1, shm0):
        l, n = pl_dec(d, sh + 2)
        ds = d.find(b"\x08_DSD\x12", sh, sh + 2 + l); po = ds + 5
        pl, pn = pl_dec(d, po + 1); need(d[po + 1 + pn] == 2, "SHM _DSD")
        u = po + 1 + pn + 1; need(d[u:u + 4] == UUID_DSD, "SHM UUID")
        inner = u + 20; need(d[inner] == 0x12, "SHM inner pkg")
        il, inn = pl_dec(d, inner + 1); need(inn == 1 and d[inner + 2] == 1, "SHM already patched?")
        d[inner + 1 + il:inner + 1 + il] = REG_IO
        d[inner + 2] = 2; d[inner + 1] = il + len(REG_IO); need(il + len(REG_IO) < 0x40, "pkglen")
        g = bump(d, po + 1, len(REG_IO))
        need(bump(d, sh + 2, len(REG_IO) + g) == 0, "pkglen")
    finish_table(d, n0)

def patch_display(d):
    n0 = len(d)
    for k in (4, 3, 2, 1, 0):
        off = find_dev(d, b"DPU%d" % k)
        l, n = pl_dec(d, off + 2); end = off + 2 + l
        i = d.find(b"\x89\x06\x00", off, end); need(i > 0, "DPU IRQ")
        d[i + 3] |= 0x08                                   # Exclusive -> Shared
        ds = d.find(b"\x08_DSD\x12", off, end); po = ds + 5
        pl, pn = pl_dec(d, po + 1); need(d[po + 1 + pn] == 4, "DPU _DSD")
        u = po + 1 + pn + 1; need(d[u:u + 4] == UUID_DSD, "DPU UUID")
        inner = u + 20; need(d[inner] == 0x12, "DPU inner pkg")
        il, inn = pl_dec(d, inner + 1); need(d[inner + 1 + inn] == 3, "DPU already patched?")
        d[inner + 1 + il:inner + 1 + il] = SLAVE
        d[inner + 1 + inn] = 4
        ad = len(SLAVE)
        ad += bump(d, inner + 1, ad)
        ad += bump(d, po + 1, ad)
        need(bump(d, off + 2, ad) == 0, "pkglen")
    # LNCL after DPU4
    off = find_dev(d, b"DPU4"); l, n = pl_dec(d, off + 2)
    need(d.find(b"CIXH50C0") < 0, "LNCL already present")
    lncl = bytearray.fromhex(LNCL_HEX)
    # drop DPU2 from cluster path list
    old = b"\\_SB.DPU0,\\_SB.DPU1,\\_SB.DPU2,\\_SB.DPU3,\\_SB.DPU4\x00"
    s = lncl.find(old); new = old.replace(b",\\_SB.DPU2", b""); dl = len(old) - len(new)
    enc = [p for p in range(4, s) if lncl[p] == 0x12 and p + 1 + pl_dec(lncl, p + 1)[0] > s]
    need(len(enc) == 3, "LNCL structure")
    lncl[s:s + len(old)] = new
    for p in enc:
        need(bump(lncl, p + 1, -dl) == 0, "pkglen")
    need(bump(lncl, 2, -dl) == 0, "pkglen")
    ins = off + 2 + l
    d[ins:ins] = lncl
    # DP02: disable device link to EDP0 (rename DLKL -> XLKL)
    dp = find_dev(d, b"DP02"); l, n = pl_dec(d, dp + 2)
    i = d.find(b"\x08DLKL", dp, dp + 2 + l); need(i > 0, "DP02 DLKL")
    d[i + 1:i + 5] = b"XLKL"
    # DPU2, DP02: _STA -> always Zero  (Return(0x0B) -> Return(Zero); Noop)
    for nm in (b"DPU2", b"DP02"):
        o = find_dev(d, nm)
        i = d.find(b"\xa4\x0a\x0b", o, o + 60); need(i > 0, nm.decode() + " _STA")
        d[i:i + 3] = b"\xa4\x00\xa3"
    finish_table(d, n0)

# ----------------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("input"); ap.add_argument("output")
    ap.add_argument("--key", required=True, help="oem_privatekey.pem")
    ap.add_argument("--only-scmi", action="store_true")
    ap.add_argument("--dump-dsdt", help="also write the patched DSDT to this file")
    a = ap.parse_args()
    try:
        from cryptography.hazmat.primitives import serialization, hashes
        from cryptography.hazmat.primitives.asymmetric import padding
    except ImportError:
        die("python3-cryptography missing (pip install cryptography)")

    img = bytearray(open(a.input, "rb").read())

    # --- CIX flash header -> bootloader3 (FIP with BL33)
    H = 0x100000
    need(img[H:H + 4] == b"\xaa\x55\xaa\x55", "no CIX flash header at 0x100000")
    cnt = struct.unpack_from("<I", img, H + 8)[0]
    recs = [struct.unpack_from("<IIII", img, H + 16 + 16 * k) for k in range(cnt)]
    bl3 = [r for r in recs if r[0] == 7]; need(len(bl3) == 1, "bootloader3 record")
    fip = bl3[0][1]
    need(img[fip:fip + 4] == FIP_TOC, "no FIP ToC at bootloader3")
    ent = {}; o = fip + 16
    while img[o:o + 16] != b"\0" * 16:
        off, sz = struct.unpack_from("<QQ", img, o + 16); ent[bytes(img[o:o + 16])] = (fip + off, sz); o += 40
    need(UUID_BL33 in ent and UUID_NT_CERT in ent, "BL33 / NT content cert missing in FIP")
    OFV, BL33_SZ = ent[UUID_BL33]; CERT, CERT_SZ = ent[UUID_NT_CERT]
    old_hash = hashlib.sha256(img[OFV:OFV + BL33_SZ]).digest()
    cert = bytearray(img[CERT:CERT + CERT_SZ])
    HDR = bytes.fromhex("3031300d060960864801650304020105000420")
    need(cert.count(HDR + old_hash) == 1, "BL33 hash not found in content certificate")

    # --- key check
    key = serialization.load_pem_private_key(open(a.key, "rb").read(), None)
    pub = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    need(pub in bytes(cert), "signing key does not match the certificate in this image")

    # --- outer FV -> FV-image file -> LZMA section
    need(img[OFV + 40:OFV + 44] == b"_FVH", "BL33 is not a firmware volume")
    OL = struct.unpack_from("<Q", img, OFV + 32)[0]; need(OL == BL33_SZ, "FV size != BL33 size")
    ofiles = check_fv(img, OFV, "outer FV")
    fvimg = [f for f in ofiles if f[2] == 0x0B]; need(len(fvimg) == 1, "FV image file")
    OFILE, fsz = fvimg[0][0], fvimg[0][1]
    need(OFILE == ofiles[-1][0], "FV image file must be the last file")
    need(img[OFILE + 19] & 0x40 == 0, "outer file uses data checksum (unsupported)")
    sec = OFILE + 24; ssz = int.from_bytes(img[sec:sec + 3], "little")
    need(img[sec + 3] == 0x02 and ssz == fsz - 24, "expected one GUIDed (LZMA) section")
    doff = struct.unpack_from("<H", img, sec + 20)[0]
    ghdr = bytes(img[sec + 4:sec + doff]); raw = bytes(img[sec + doff:sec + ssz])
    props, ds = raw[0], struct.unpack_from("<I", raw, 1)[0]
    inner = bytearray(lz_dec(raw))

    # --- inner: [RAW pad section][FV_IMAGE section]
    need(inner[3] == 0x19 and inner[0xC + 3] == 0x17, "unexpected decompressed layout")
    FV = 0x10
    need(inner[FV + 40:FV + 44] == b"_FVH", "inner FV")
    files = check_fv(inner, FV, "inner FV"); L = struct.unpack_from("<Q", inner, FV + 32)[0]
    need(len(inner) == FV + L and int.from_bytes(inner[0xC:0xF], "little") == L + 4, "inner sizes")
    at = [f for f in files if f[3] == GUID_ACPITABLE]; need(len(at) == 1, "ACPI table file")
    FO, oldfsz = at[0][0], at[0][1]
    need(inner[FO + 19] & 0x40 == 0, "ACPI file uses data checksum (unsupported)")
    # find DSDT raw section (must be last)
    o = FO + 24; DS = None
    while o < FO + oldfsz:
        s = int.from_bytes(inner[o:o + 3], "little")
        if inner[o + 3] == 0x19 and inner[o + 4:o + 8] == b"DSDT":
            DS = o; dsz = s
        o = (o + s + 3) & ~3
    need(DS is not None and DS + dsz == FO + oldfsz, "DSDT section not last in file")
    dsdt = bytearray(inner[DS + 4:DS + dsz])
    need(sum(dsdt) & 0xFF == 0, "DSDT checksum (input already modified?)")

    patch_scmi(dsdt)
    if not a.only_scmi:
        patch_display(dsdt)
    need(sum(dsdt) & 0xFF == 0, "new DSDT checksum")
    if a.dump_dsdt:
        open(a.dump_dsdt, "wb").write(dsdt)
    print("DSDT: %d -> %d bytes" % (dsz - 4, len(dsdt)))

    # --- rebuild ACPI file + inner FV
    newfile = bytearray(inner[FO:DS]) + (len(dsdt) + 4).to_bytes(3, "little") + b"\x19" + dsdt
    struct.pack_into("<I", newfile, 20, len(newfile)); newfile[23] = inner[FO + 23]
    ffs_hdr_fix(newfile, 0)
    tail = bytes(inner[(FO + oldfsz + 7) & ~7:FV + L]).rstrip(b"\xff")
    new = bytearray(inner[:FO]) + newfile
    while len(new) % 8:
        new += b"\xff"
    new += tail
    if len(new) > FV + L:
        ext = (len(new) - (FV + L) + 0xFFF) & ~0xFFF
        nb, bl = struct.unpack_from("<II", new, FV + 56)
        need(nb * bl == L and struct.unpack_from("<II", new, FV + 64) == (0, 0), "block map")
        L += ext
        struct.pack_into("<Q", new, FV + 32, L); struct.pack_into("<I", new, FV + 56, L // bl)
        new[0xC:0xF] = (L + 4).to_bytes(3, "little")
        fv_hdr_fix(new, FV)
        print("inner FV grown by %#x" % ext)
    new += b"\xff" * (FV + L - len(new))
    check_fv(new, FV, "new inner FV")

    # --- recompress + outer file
    comp = lz_enc(bytes(new), props, ds)
    need(lz_dec(comp) == bytes(new), "LZMA roundtrip")
    newsec = (doff + len(comp)).to_bytes(3, "little") + b"\x02" + ghdr + comp
    nf = bytearray(img[OFILE:OFILE + 24]) + newsec
    struct.pack_into("<I", nf, 20, len(nf)); nf[23] = img[OFILE + 23]
    ffs_hdr_fix(nf, 0)
    body = bytearray(img[OFV:OFV + OL])
    rel = OFILE - OFV
    need(set(body[(rel + fsz + 7) & ~7:]) <= {0xFF}, "data after FV image file")
    body = body[:rel] + nf
    need(len(body) <= OL, "outer FV overflow")
    body += b"\xff" * (OL - len(body))
    img[OFV:OFV + OL] = body
    check_fv(img, OFV, "new outer FV")

    # --- re-sign content certificate
    new_hash = hashlib.sha256(img[OFV:OFV + BL33_SZ]).digest()
    i = cert.find(HDR + old_hash); cert[i + len(HDR):i + len(HDR) + 32] = new_hash
    tbs_len = int.from_bytes(cert[6:8], "big"); tbs = bytes(cert[4:8 + tbs_len])
    sig = key.sign(tbs, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
    need(cert[-389:-384] == b"\x03\x82\x01\x81\x00" and len(sig) == 384, "certificate signature layout")
    cert[-384:] = sig
    key.public_key().verify(sig, tbs, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
    img[CERT:CERT + CERT_SZ] = cert

    open(a.output, "wb").write(img)
    print("BL33 sha256: %s -> %s" % (old_hash.hex(), new_hash.hex()))
    print("written %s (sha256 %s)" % (a.output, hashlib.sha256(img).hexdigest()))

if __name__ == "__main__":
    main()
