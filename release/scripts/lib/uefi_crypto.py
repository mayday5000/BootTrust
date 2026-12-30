#!/usr/bin/env python3
"""UEFI Secure Boot cryptographic & binary format helpers (standard library only).

Implements specification-exact primitives required by the host shell scripts:
  - PE/COFF Authenticode SHA-256 digest (Microsoft Authenticode Spec / UEFI 32.5.3.3)
  - X.509 PEM/DER decoding and TBSCertificate SHA-256 extraction
  - EFI_SIGNATURE_LIST builders for:
      * EFI_CERT_SHA256_GUID       (PE/COFF image hashes)
      * EFI_CERT_X509_GUID         (DER X.509 certificates)
      * EFI_CERT_X509_SHA256_GUID  (TBSCertificate SHA-256 + TimeOfRevocation for dbx)
  - EFI_SIGNATURE_LIST parser respecting SignatureHeaderSize and multiple blocks
  - EFI_VARIABLE_AUTHENTICATION_2 (.auth) header/offset parser
  - Multi-certificate PEM splitting (for PKCS#7 certificate chains)
  - 16-byte UEFI EFI_TIME serializer from UTC epoch seconds
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import json
import struct
import sys
import uuid
from pathlib import Path

EFI_CERT_SHA256_GUID = uuid.UUID("c1c41626-504c-4092-aca9-41f936934328")
EFI_CERT_X509_GUID = uuid.UUID("a5c059a1-94e4-4aa7-87b5-ab155c2bf072")
EFI_CERT_X509_SHA256_GUID = uuid.UUID("3bd2a492-96c0-4079-b420-fcf98ef103ed")
EFI_CERT_TYPE_PKCS7_GUID = uuid.UUID("4aafd29d-68df-49ee-8aa9-347d375665a7")


def _read_der_tlv(data: bytes, offset: int) -> tuple[int, int, int, int]:
    """Return (tag, value_start, value_end, tlv_end) for a DER element at offset."""
    if offset >= len(data):
        raise ValueError("truncated DER tag")
    tag = data[offset]
    if offset + 1 >= len(data):
        raise ValueError("truncated DER length")
    first = data[offset + 1]
    if first == 0x80:
        raise ValueError("indefinite-length BER not valid in DER")
    if first < 0x80:
        val_len = first
        val_start = offset + 2
    else:
        n = first & 0x7F
        if n == 0 or n > 4 or offset + 2 + n > len(data):
            raise ValueError("invalid DER length octets")
        if data[offset + 2] == 0x00:
            raise ValueError("non-canonical DER length")
        val_len = int.from_bytes(data[offset + 2 : offset + 2 + n], "big")
        val_start = offset + 2 + n
    val_end = val_start + val_len
    if val_end > len(data):
        raise ValueError("DER element exceeds input buffer")
    return tag, val_start, val_end, val_end


def is_pe_file(data: bytes) -> bool:
    """Return True if data begins with a valid MZ + PE32/PE32+ header."""
    if len(data) < 64 or data[:2] != b"MZ":
        return False
    e_lfanew = struct.unpack_from("<I", data, 60)[0]
    if e_lfanew + 26 > len(data):
        return False
    if data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return False
    magic = struct.unpack_from("<H", data, e_lfanew + 24)[0]
    return magic in (0x10B, 0x20B)


def pe_authenticode_sha256(data: bytes) -> bytes:
    """Compute the Microsoft PE/COFF Authenticode SHA-256 digest.

    Excludes OptionalHeader.CheckSum (4 bytes), DataDirectory[SECURITY] (8 bytes),
    and the trailing certificate table (DataDirectory[SECURITY].Size bytes),
    hashing headers, sorted sections, and any extra non-certificate trailing data.
    """
    if not is_pe_file(data):
        raise ValueError("input is not a valid PE32/PE32+ binary")

    e_lfanew = struct.unpack_from("<I", data, 60)[0]
    _, num_sections, _, _, _, opt_hdr_size, _ = struct.unpack_from("<HHIIIHH", data, e_lfanew + 4)

    opt_off = e_lfanew + 24
    if opt_off + opt_hdr_size > len(data):
        raise ValueError("truncated PE Optional Header")

    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic == 0x10B:  # PE32
        num_rva_off = opt_off + 92
        data_dir_off = opt_off + 96
    elif magic == 0x20B:  # PE32+
        num_rva_off = opt_off + 108
        data_dir_off = opt_off + 112
    else:
        raise ValueError(f"unsupported PE OptionalHeader magic 0x{magic:04x}")

    if opt_off + 68 > len(data) or num_rva_off + 4 > len(data):
        raise ValueError("PE Optional Header too short")

    size_of_headers = struct.unpack_from("<I", data, opt_off + 60)[0]
    checksum_off = opt_off + 64
    num_rva_and_sizes = struct.unpack_from("<I", data, num_rva_off)[0]

    if size_of_headers > len(data) or size_of_headers < opt_off + opt_hdr_size:
        raise ValueError("invalid PE SizeOfHeaders")

    h = hashlib.sha256()

    # 1. Hash DOS header through CheckSum (excluding the 4-byte CheckSum).
    h.update(data[:checksum_off])

    # 2. Hash after CheckSum through DataDirectory[SECURITY] (excluding 8-byte entry if present).
    sec_va = 0
    sec_size = 0
    if num_rva_and_sizes > 4:
        sec_dir_off = data_dir_off + 4 * 8
        if sec_dir_off + 8 > size_of_headers:
            raise ValueError("SECURITY DataDirectory exceeds SizeOfHeaders")
        sec_va, sec_size = struct.unpack_from("<II", data, sec_dir_off)
        h.update(data[checksum_off + 4 : sec_dir_off])
        h.update(data[sec_dir_off + 8 : size_of_headers])
    else:
        h.update(data[checksum_off + 4 : size_of_headers])

    # 3. Sort sections by PointerToRawData ascending and hash each non-empty section.
    sec_table_off = opt_off + opt_hdr_size
    if sec_table_off + num_sections * 40 > len(data):
        raise ValueError("truncated PE section table")

    sections: list[tuple[int, int]] = []
    for idx in range(num_sections):
        entry_off = sec_table_off + idx * 40
        size_of_raw, ptr_to_raw = struct.unpack_from("<II", data, entry_off + 16)
        if size_of_raw > 0:
            if ptr_to_raw + size_of_raw > len(data):
                raise ValueError(f"section {idx} exceeds file size")
            sections.append((ptr_to_raw, size_of_raw))

    sections.sort(key=lambda pair: pair[0])
    sum_hashed = size_of_headers
    for ptr_to_raw, size_of_raw in sections:
        h.update(data[ptr_to_raw : ptr_to_raw + size_of_raw])
        sum_hashed += size_of_raw

    # 4. Hash any extra trailing bytes excluding the certificate table.
    cert_table_size = sec_size if sec_va != 0 else 0
    if sec_va != 0 and (sec_va + sec_size > len(data) or sec_va < sum_hashed):
        raise ValueError("PE certificate table bounds invalid")
    if cert_table_size > len(data) - sum_hashed:
        raise ValueError("PE certificate table size exceeds remaining file bytes")
    extra_size = len(data) - cert_table_size - sum_hashed
    if extra_size > 0:
        h.update(data[sum_hashed : sum_hashed + extra_size])

    return h.digest()


def split_pem_certs(text: str) -> list[str]:
    """Extract every PEM CERTIFICATE block from text in order."""
    blocks: list[str] = []
    current: list[str] = []
    in_block = False
    for line in text.splitlines():
        s = line.strip()
        if s == "-----BEGIN CERTIFICATE-----":
            current = [s]
            in_block = True
        elif s == "-----END CERTIFICATE-----" and in_block:
            current.append(s)
            blocks.append("\n".join(current) + "\n")
            current = []
            in_block = False
        elif in_block:
            current.append(s)
    return blocks


def certs_to_ders(data: bytes) -> list[bytes]:
    """Decode one or more X.509 certificates from PEM or DER bytes into DER blobs."""
    if b"-----BEGIN CERTIFICATE-----" in data:
        pem_blocks = split_pem_certs(data.decode("ascii", errors="strict"))
        if not pem_blocks:
            raise ValueError("no PEM CERTIFICATE blocks found")
        ders = []
        for blk in pem_blocks:
            b64 = "".join(
                ln.strip()
                for ln in blk.splitlines()
                if not ln.startswith("-----")
            )
            der = base64.b64decode(b64)
            tag, _, _, tlv_end = _read_der_tlv(der, 0)
            if tag != 0x30:
                raise ValueError("decoded PEM certificate is not a DER SEQUENCE")
            ders.append(der[:tlv_end])
        return ders

    tag, _, _, tlv_end = _read_der_tlv(data, 0)
    if tag != 0x30:
        raise ValueError("input is neither PEM nor DER X.509 certificate")
    return [data[:tlv_end]]


def x509_tbs_sha256(der_cert: bytes) -> bytes:
    """Extract TBSCertificate from a DER X.509 Certificate and return SHA-256(TBSCertificate)."""
    tag, cert_val_start, cert_val_end, _ = _read_der_tlv(der_cert, 0)
    if tag != 0x30:
        raise ValueError("X.509 certificate is not a DER SEQUENCE")
    tbs_tag, _, _, tbs_end = _read_der_tlv(der_cert, cert_val_start)
    if tbs_tag != 0x30 or tbs_end > cert_val_end:
        raise ValueError("X.509 TBSCertificate is not a valid DER SEQUENCE")
    tbs_bytes = der_cert[cert_val_start:tbs_end]
    return hashlib.sha256(tbs_bytes).digest()


def build_esl_sha256(digest32: bytes, owner: uuid.UUID | None = None) -> bytes:
    """Build an EFI_CERT_SHA256_GUID EFI_SIGNATURE_LIST for a PE/COFF image digest."""
    if len(digest32) != 32:
        raise ValueError(f"SHA-256 digest must be 32 bytes, got {len(digest32)}")
    owner = owner or uuid.uuid4()
    sig_size = 16 + 32
    list_size = 28 + sig_size
    return (
        EFI_CERT_SHA256_GUID.bytes_le
        + struct.pack("<III", list_size, 0, sig_size)
        + owner.bytes_le
        + digest32
    )


def build_esl_x509(der_cert: bytes, owner: uuid.UUID | None = None) -> bytes:
    """Build an EFI_CERT_X509_GUID EFI_SIGNATURE_LIST for a DER X.509 certificate."""
    if not der_cert or der_cert[0] != 0x30:
        raise ValueError("X.509 certificate must be DER-encoded")
    owner = owner or uuid.uuid4()
    sig_size = 16 + len(der_cert)
    list_size = 28 + sig_size
    return (
        EFI_CERT_X509_GUID.bytes_le
        + struct.pack("<III", list_size, 0, sig_size)
        + owner.bytes_le
        + der_cert
    )


def build_esl_x509_sha256(
    tbs_digest32: bytes,
    owner: uuid.UUID | None = None,
    revocation_time: bytes | None = None,
) -> bytes:
    """Build an EFI_CERT_X509_SHA256_GUID ESL (dbx certificate hash revocation).

    Per UEFI Spec Section 32.5.3.3, each entry is:
      SignatureOwner (16B GUID) || ToBeSignedHash (32B SHA-256) || TimeOfRevocation (16B EFI_TIME).
    """
    if len(tbs_digest32) != 32:
        raise ValueError(f"TBSCertificate SHA-256 must be 32 bytes, got {len(tbs_digest32)}")
    if revocation_time is None:
        revocation_time = b"\x00" * 16
    if len(revocation_time) != 16:
        raise ValueError("TimeOfRevocation must be 16-byte EFI_TIME")
    owner = owner or uuid.uuid4()
    sig_size = 16 + 32 + 16
    list_size = 28 + sig_size
    return (
        EFI_CERT_X509_SHA256_GUID.bytes_le
        + struct.pack("<III", list_size, 0, sig_size)
        + owner.bytes_le
        + tbs_digest32
        + revocation_time
    )


def parse_esl_entries(esl_data: bytes) -> list[dict]:
    """Parse all EFI_SIGNATURE_LIST blocks, respecting SignatureHeaderSize."""
    entries: list[dict] = []
    off = 0
    while off < len(esl_data):
        if len(esl_data) - off < 28:
            raise ValueError(f"truncated EFI_SIGNATURE_LIST header at offset {off}")
        sig_type = uuid.UUID(bytes_le=esl_data[off : off + 16])
        list_size, hdr_size, sig_size = struct.unpack_from("<III", esl_data, off + 16)
        if list_size < 28 or off + list_size > len(esl_data):
            raise ValueError(f"invalid SignatureListSize {list_size} at offset {off}")
        if hdr_size > list_size - 28:
            raise ValueError(f"invalid SignatureHeaderSize {hdr_size} at offset {off}")
        payload_len = list_size - 28 - hdr_size
        if sig_size < 16 or sig_size > payload_len:
            raise ValueError(f"invalid SignatureSize {sig_size} at offset {off}")
        count = payload_len // sig_size
        pos = off + 28 + hdr_size
        for _ in range(count):
            owner = uuid.UUID(bytes_le=esl_data[pos : pos + 16])
            sig_data = esl_data[pos + 16 : pos + sig_size]
            entries.append({"type": sig_type, "owner": owner, "data": sig_data})
            pos += sig_size
        off += list_size
    if not entries:
        raise ValueError("ESL contained zero entries")
    return entries


def is_valid_esl(data: bytes) -> bool:
    """Return True if data parses cleanly as one or more EFI_SIGNATURE_LIST blocks."""
    if len(data) < 28:
        return False
    try:
        entries = parse_esl_entries(data)
        return len(entries) > 0
    except ValueError:
        return False


def parse_auth2_offsets(data: bytes) -> dict:
    """Validate and return structural byte ranges of an EFI_VARIABLE_AUTHENTICATION_2 file."""
    if len(data) < 40:
        raise ValueError(f"auth file too small ({len(data)} bytes)")
    dw_length, revision, cert_type = struct.unpack_from("<IHH", data, 16)
    cert_guid = uuid.UUID(bytes_le=data[24:40])
    if cert_type != 0x0EF1 or cert_guid != EFI_CERT_TYPE_PKCS7_GUID:
        raise ValueError("not a PKCS#7 EFI_VARIABLE_AUTHENTICATION_2 packet")
    if dw_length < 24 or 16 + dw_length > len(data):
        raise ValueError(f"invalid WIN_CERTIFICATE_UEFI_GUID.dwLength={dw_length}")
    return {
        "efi_time_hex": data[:16].hex(),
        "dw_length": dw_length,
        "revision": revision,
        "pkcs7_start": 40,
        "pkcs7_end": 16 + dw_length,
        "pkcs7_len": dw_length - 24,
        "esl_start": 16 + dw_length,
        "esl_end": len(data),
        "esl_len": len(data) - (16 + dw_length),
    }


def epoch_to_efi_time(epoch: int) -> bytes:
    """Serialize UTC epoch seconds to a 16-byte UEFI EFI_TIME struct."""
    dt = datetime.datetime.fromtimestamp(epoch, tz=datetime.timezone.utc)
    return struct.pack(
        "<HBBBBBBIhBB",
        dt.year,
        dt.month,
        dt.day,
        dt.hour,
        dt.minute,
        dt.second,
        0,  # Pad1
        0,  # Nanosecond
        0,  # TimeZone
        0,  # Daylight
        0,  # Pad2
    )


def main(argv: list[str]) -> int:
    if len(argv) < 2 or argv[1] in {"-h", "--help"}:
        print(
            "Usage: uefi_crypto.py <command> [args...]\n"
            "Commands:\n"
            "  pe-hash <pe_file>                          Print PE/COFF Authenticode SHA-256 hex\n"
            "  is-pe <file>                               Exit 0 if PE32/PE32+, else 1\n"
            "  is-esl <file>                              Exit 0 if valid ESL chain, else 1\n"
            "  cert-tbs-hash <cert_pem_or_der>            Print SHA-256(TBSCertificate) hex\n"
            "  esl-hash <file.esl>                        Print SHA-256 of first ESL entry (TBS for X.509)\n"
            "  build-esl-sha256 <hex32> <out.esl>         Build EFI_CERT_SHA256 ESL\n"
            "  build-esl-x509 <cert_file> <out.esl>       Build EFI_CERT_X509 ESL (all certs in PEM/DER)\n"
            "  build-esl-x509-sha256 <hex32> <out.esl>    Build EFI_CERT_X509_SHA256 ESL for dbx\n"
            "  split-pem <in.pem> <out_dir>               Split multi-cert PEM into cert_01.pem, ...\n"
            "  auth2-info <file.auth>                     Print JSON offsets of .auth packet\n"
            "  efi-time <epoch_seconds> <out.bin>         Write 16-byte UTC EFI_TIME\n"
        )
        return 0 if (len(argv) >= 2 and argv[1] in {"-h", "--help"}) else 1

    cmd = argv[1]
    try:
        if cmd == "pe-hash" and len(argv) == 3:
            print(pe_authenticode_sha256(Path(argv[2]).read_bytes()).hex())
            return 0
        if cmd == "is-pe" and len(argv) == 3:
            return 0 if is_pe_file(Path(argv[2]).read_bytes()) else 1
        if cmd == "is-esl" and len(argv) == 3:
            return 0 if is_valid_esl(Path(argv[2]).read_bytes()) else 1
        if cmd == "cert-tbs-hash" and len(argv) == 3:
            ders = certs_to_ders(Path(argv[2]).read_bytes())
            print(x509_tbs_sha256(ders[0]).hex())
            return 0
        if cmd == "esl-hash" and len(argv) == 3:
            entries = parse_esl_entries(Path(argv[2]).read_bytes())
            first = entries[0]
            if first["type"] == EFI_CERT_X509_GUID:
                print("x509-tbs " + x509_tbs_sha256(first["data"]).hex())
            elif first["type"] == EFI_CERT_SHA256_GUID:
                print("pe-sha256 " + first["data"][:32].hex())
            elif first["type"] == EFI_CERT_X509_SHA256_GUID:
                print("x509-tbs " + first["data"][:32].hex())
            else:
                print("raw " + hashlib.sha256(first["data"]).hex())
            return 0
        if cmd == "build-esl-sha256" and len(argv) == 4:
            Path(argv[3]).write_bytes(build_esl_sha256(bytes.fromhex(argv[2])))
            return 0
        if cmd == "build-esl-x509" and len(argv) == 4:
            ders = certs_to_ders(Path(argv[2]).read_bytes())
            owner = uuid.uuid4()
            Path(argv[3]).write_bytes(b"".join(build_esl_x509(d, owner) for d in ders))
            return 0
        if cmd == "build-esl-x509-sha256" and len(argv) == 4:
            Path(argv[3]).write_bytes(build_esl_x509_sha256(bytes.fromhex(argv[2])))
            return 0
        if cmd == "split-pem" and len(argv) == 4:
            blocks = split_pem_certs(Path(argv[2]).read_text(encoding="ascii"))
            if not blocks:
                raise ValueError("no PEM CERTIFICATE blocks found")
            out_dir = Path(argv[3])
            out_dir.mkdir(parents=True, exist_ok=True)
            for idx, blk in enumerate(blocks, start=1):
                p = out_dir / f"cert_{idx:02d}.pem"
                p.write_text(blk, encoding="ascii")
                print(p)
            return 0
        if cmd == "auth2-info" and len(argv) == 3:
            info = parse_auth2_offsets(Path(argv[2]).read_bytes())
            print(json.dumps(info))
            return 0
        if cmd == "efi-time" and len(argv) == 4:
            Path(argv[3]).write_bytes(epoch_to_efi_time(int(argv[2])))
            return 0
        print(f"[-] Invalid arguments for {cmd}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"[-] uefi_crypto.py ({cmd}): {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
