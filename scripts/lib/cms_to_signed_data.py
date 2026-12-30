#!/usr/bin/env python3
"""DER helpers for CMS ContentInfo <-> bare PKCS#7 SignedData conversion.

openssl cms -sign emits a CMS ContentInfo wrapper around SignedData.
UEFI / OVMF EFI_VARIABLE_AUTHENTICATION_2 expects the inner bare SignedData
SEQUENCE. Conversely, openssl cms -verify requires a ContentInfo wrapper.

Usage:
  cms_to_signed_data.py FILE               Unwrap FILE in place to bare SignedData.
  cms_to_signed_data.py --wrap IN OUT      Wrap bare SignedData IN into ContentInfo OUT.
"""
from __future__ import annotations

import sys
from pathlib import Path

OID_SIGNED_DATA = bytes.fromhex("2a864886f70d010702")  # 1.2.840.113549.1.7.2


def _read_der_len(data: bytes, i: int) -> tuple[int, int]:
    """Parse a strict DER length field starting at offset i.

    Returns (length_value, next_offset). Rejects truncated inputs, indefinite
    length (0x80), lengths > 4 octets, non-minimal long forms, and overflows.
    """
    if i >= len(data):
        raise ValueError("truncated DER length")
    first = data[i]
    if first == 0x80:
        raise ValueError("indefinite-length BER encoding is not valid DER")
    if first < 0x80:
        val = first
        nxt = i + 1
    else:
        n = first & 0x7F
        if n == 0 or n > 4:
            raise ValueError(f"unsupported DER length octet count: {n}")
        if i + 1 + n > len(data):
            raise ValueError("truncated multi-byte DER length")
        if data[i + 1] == 0x00:
            raise ValueError("non-canonical DER length (leading zero)")
        val = int.from_bytes(data[i + 1 : i + 1 + n], "big")
        if val < 0x80:
            raise ValueError("non-canonical DER length (long form for < 128)")
        nxt = i + 1 + n
    if val > len(data) - nxt:
        raise ValueError("DER length exceeds remaining buffer")
    return val, nxt


def _encode_der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def to_signed_data(data: bytes) -> bytes:
    """Unwrap CMS ContentInfo to an exact-length DER SignedData SEQUENCE."""
    if not data or data[0] != 0x30:
        raise ValueError("not a DER SEQUENCE")
    outer_len, i = _read_der_len(data, 1)
    outer_end = i + outer_len

    if i >= outer_end:
        raise ValueError("empty DER SEQUENCE")

    # ContentInfo begins with contentType OBJECT IDENTIFIER (0x06).
    if data[i] == 0x06:
        oid_len, oid_val_start = _read_der_len(data, i + 1)
        oid_val_end = oid_val_start + oid_len
        if oid_val_end > outer_end:
            raise ValueError("OID exceeds ContentInfo bounds")
        if data[oid_val_start:oid_val_end] != OID_SIGNED_DATA:
            raise ValueError("CMS ContentInfo OID is not id-signedData (1.2.840.113549.1.7.2)")

        if oid_val_end >= outer_end or data[oid_val_end] != 0xA0:
            raise ValueError("CMS ContentInfo missing explicit [0] SignedData tag")
        ctx_len, sd_start = _read_der_len(data, oid_val_end + 1)
        ctx_end = sd_start + ctx_len
        if ctx_end > outer_end:
            raise ValueError("explicit [0] SignedData exceeds ContentInfo bounds")
        if sd_start >= ctx_end or data[sd_start] != 0x30:
            raise ValueError("inner SignedData is not a DER SEQUENCE")
        sd_body_len, sd_body_start = _read_der_len(data, sd_start + 1)
        sd_end = sd_body_start + sd_body_len
        if sd_end > ctx_end:
            raise ValueError("inner SignedData length exceeds container")
        return data[sd_start:sd_end]

    # Bare SignedData begins with version INTEGER (0x02).
    if data[i] == 0x02:
        return data[:outer_end]

    raise ValueError(f"unexpected first element tag 0x{data[i]:02x} in CMS/PKCS#7 SEQUENCE")


def wrap_content_info(data: bytes) -> bytes:
    """Ensure a DER SignedData blob is wrapped in CMS ContentInfo for OpenSSL."""
    if not data or data[0] != 0x30:
        raise ValueError("not a DER SEQUENCE")
    outer_len, i = _read_der_len(data, 1)
    outer_end = i + outer_len
    if i < outer_end and data[i] == 0x06:
        return data[:outer_end]
    sd = to_signed_data(data)
    oid_tlv = bytes([0x06, len(OID_SIGNED_DATA)]) + OID_SIGNED_DATA
    explicit0 = bytes([0xA0]) + _encode_der_len(len(sd)) + sd
    body = oid_tlv + explicit0
    return bytes([0x30]) + _encode_der_len(len(body)) + body


def main() -> int:
    if len(sys.argv) == 2 and sys.argv[1] not in {"-h", "--help"}:
        path = Path(sys.argv[1])
        path.write_bytes(to_signed_data(path.read_bytes()))
        return 0
    if len(sys.argv) == 4 and sys.argv[1] == "--wrap":
        src = Path(sys.argv[2])
        dst = Path(sys.argv[3])
        dst.write_bytes(wrap_content_info(src.read_bytes()))
        return 0
    print(
        "Usage:\n"
        "  cms_to_signed_data.py FILE\n"
        "  cms_to_signed_data.py --wrap IN OUT",
        file=sys.stderr,
    )
    return 0 if len(sys.argv) == 2 and sys.argv[1] in {"-h", "--help"} else 2


if __name__ == "__main__":
    raise SystemExit(main())
