#!/usr/bin/env python3
"""UEFI FMP Signed Capsule Builder, Inspector, Verifier & Anti-Rollback Simulator.

Implements UEFI Spec Section 8.5 & 23.3 binary headers:
  - EFI_CAPSULE_HEADER (EFI_FIRMWARE_MANAGEMENT_CAPSULE_ID_GUID)
  - EFI_FIRMWARE_MANAGEMENT_CAPSULE_HEADER (Version=1)
  - EFI_FIRMWARE_MANAGEMENT_CAPSULE_IMAGE_HEADER (Version=3)
  - EFI_FIRMWARE_IMAGE_AUTHENTICATION (UINT64 MonotonicCount + WIN_CERTIFICATE_UEFI_GUID
    carrying EFI_CERT_TYPE_PKCS7_GUID bare SignedData over payload || MonotonicCount)

Allows building signed lab capsules, verifying CMS signature + anti-rollback
version floor, and testing tampered/rolled-back capsules cleanly.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import struct
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent

EFI_FIRMWARE_MANAGEMENT_CAPSULE_ID_GUID = uuid.UUID("6dcbd5ed-e82d-4c44-bda1-7194199ad92a")
EFI_CERT_TYPE_PKCS7_GUID = uuid.UUID("4aafd29d-68df-49ee-8aa9-347d375665a7")
BTT_LAB_FMP_TYPE_GUID = uuid.UUID("9c7d5e41-2a3b-4c5d-8e6f-102030405060")

CAPSULE_FLAGS_PERSIST_ACROSS_RESET = 0x00010000
WIN_CERT_REVISION_2 = 0x0200
WIN_CERT_TYPE_EFI_GUID = 0x0EF1


def _load_cms():
    spec = importlib.util.spec_from_file_location("cms_to_signed_data", SCRIPT_DIR / "cms_to_signed_data.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def build_signed_capsule(
    payload: bytes,
    signer_crt: Path,
    signer_key: Path,
    monotonic_count: int = 1,
    image_type_guid: uuid.UUID = BTT_LAB_FMP_TYPE_GUID,
) -> bytes:
    """Build an authenticated UEFI FMP capsule signed via OpenSSL CMS."""
    if monotonic_count < 0 or monotonic_count > 0xFFFFFFFFFFFFFFFF:
        raise ValueError("monotonic_count must be an unsigned 64-bit integer (>= 0)")
    cms = _load_cms()
    tbs = payload + struct.pack("<Q", monotonic_count)
    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        tbs_p = tdir / "tbs.bin"
        cms_p = tdir / "sig.p7s"
        tbs_p.write_bytes(tbs)
        subprocess.run(
            [
                "openssl",
                "cms",
                "-sign",
                "-binary",
                "-signer",
                str(signer_crt),
                "-inkey",
                str(signer_key),
                "-md",
                "sha256",
                "-outform",
                "DER",
                "-noattr",
                "-in",
                str(tbs_p),
                "-out",
                str(cms_p),
            ],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        bare_sd = cms.to_signed_data(cms_p.read_bytes())

    # WIN_CERTIFICATE_UEFI_GUID: dwLength(4), wRevision(2), wCertificateType(2), CertType(16), CertData[]
    win_cert_len = 24 + len(bare_sd)
    auth_hdr = (
        struct.pack("<Q", monotonic_count)
        + struct.pack("<IHH", win_cert_len, WIN_CERT_REVISION_2, WIN_CERT_TYPE_EFI_GUID)
        + EFI_CERT_TYPE_PKCS7_GUID.bytes_le
        + bare_sd
    )
    auth_payload = auth_hdr + payload

    # EFI_FIRMWARE_MANAGEMENT_CAPSULE_IMAGE_HEADER (Version 3 = 48 bytes):
    # Version(4), UpdateImageTypeId(16), UpdateImageIndex(1), Reserved(3),
    # UpdateImageSize(4), UpdateVendorCodeSize(4), UpdateHardwareInstance(8), ImageCapsuleSupport(8)
    img_hdr = struct.pack(
        "<I16sB3sIIQQ",
        3,
        image_type_guid.bytes_le,
        1,
        b"\x00\x00\x00",
        len(auth_payload),
        0,
        0,
        0,
    )

    # EFI_FIRMWARE_MANAGEMENT_CAPSULE_HEADER: Version(4), EmbeddedDriverCount(2), PayloadItemCount(2), Offset[1](8)
    fmp_hdr_size = 16
    fmp_hdr = struct.pack("<IHHQ", 1, 0, 1, fmp_hdr_size)
    body = fmp_hdr + img_hdr + auth_payload

    # EFI_CAPSULE_HEADER (28 bytes)
    cap_hdr_size = 28
    cap_hdr = struct.pack(
        "<16sIII",
        EFI_FIRMWARE_MANAGEMENT_CAPSULE_ID_GUID.bytes_le,
        cap_hdr_size,
        CAPSULE_FLAGS_PERSIST_ACROSS_RESET,
        cap_hdr_size + len(body),
    )
    return cap_hdr + body


def parse_capsule(data: bytes) -> dict[str, Any]:
    if len(data) < 28:
        raise ValueError("capsule shorter than 28-byte EFI_CAPSULE_HEADER")
    cap_guid = uuid.UUID(bytes_le=data[:16])
    cap_hdr_sz, cap_flags, cap_img_sz = struct.unpack_from("<III", data, 16)
    if cap_guid != EFI_FIRMWARE_MANAGEMENT_CAPSULE_ID_GUID:
        raise ValueError(f"unexpected CapsuleGuid {cap_guid}")
    if cap_img_sz != len(data) or cap_hdr_sz < 28 or cap_hdr_sz + 16 > len(data):
        raise ValueError("invalid EFI_CAPSULE_HEADER sizes")

    fmp_off = cap_hdr_sz
    fmp_ver, emb_cnt, pay_cnt = struct.unpack_from("<IHH", data, fmp_off)
    if fmp_ver != 1 or pay_cnt < 1:
        raise ValueError(f"unsupported FMP capsule header (version={fmp_ver}, payloads={pay_cnt})")
    if fmp_off + 8 + (emb_cnt + pay_cnt) * 8 > len(data):
        raise ValueError("truncated FMP ItemOffsetList")
    item_rel = struct.unpack_from("<Q", data, fmp_off + 8 + emb_cnt * 8)[0]
    img_off = fmp_off + item_rel
    if img_off + 48 > len(data):
        raise ValueError("truncated EFI_FIRMWARE_MANAGEMENT_CAPSULE_IMAGE_HEADER")
    img_ver, type_raw, img_idx, _, upd_sz, vendor_sz, hw_inst, cap_sup = struct.unpack_from("<I16sB3sIIQQ", data, img_off)
    auth_off = img_off + 48
    if auth_off + upd_sz > len(data) or upd_sz < 32:
        raise ValueError("truncated EFI_FIRMWARE_IMAGE_AUTHENTICATION")

    mono = struct.unpack_from("<Q", data, auth_off)[0]
    wc_len, wc_rev, wc_type = struct.unpack_from("<IHH", data, auth_off + 8)
    cert_guid = uuid.UUID(bytes_le=data[auth_off + 16 : auth_off + 32])
    if wc_rev != WIN_CERT_REVISION_2 or wc_type != WIN_CERT_TYPE_EFI_GUID or cert_guid != EFI_CERT_TYPE_PKCS7_GUID:
        raise ValueError("invalid WIN_CERTIFICATE_UEFI_GUID inside capsule auth header")
    if wc_len < 24 or 8 + wc_len > upd_sz:
        raise ValueError("invalid WIN_CERTIFICATE length inside capsule")

    sig_bytes = data[auth_off + 32 : auth_off + 8 + wc_len]
    payload = data[auth_off + 8 + wc_len : auth_off + upd_sz]
    return {
        "capsule_guid": str(cap_guid),
        "flags": f"0x{cap_flags:08x}",
        "capsule_size": cap_img_sz,
        "fmp_version": fmp_ver,
        "image_header_version": img_ver,
        "image_type_guid": str(uuid.UUID(bytes_le=type_raw)),
        "image_index": img_idx,
        "monotonic_count": mono,
        "signature_bytes_len": len(sig_bytes),
        "payload_bytes_len": len(payload),
        "payload_sha256": hashlib.sha256(payload).hexdigest(),
        "_sig_bytes": sig_bytes,
        "_payload": payload,
    }


def verify_capsule(data: bytes, signer_crt: Path, min_monotonic: int = 1) -> dict[str, Any]:
    if min_monotonic < 0:
        raise ValueError("min_monotonic must be >= 0")
    cms = _load_cms()
    parsed = parse_capsule(data)
    rollback_ok = parsed["monotonic_count"] >= min_monotonic
    tbs = parsed["_payload"] + struct.pack("<Q", parsed["monotonic_count"])
    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        tbs_p = tdir / "tbs.bin"
        sig_p = tdir / "sig.p7s"
        out_p = tdir / "verified.bin"
        tbs_p.write_bytes(tbs)
        sig_p.write_bytes(cms.wrap_content_info(parsed["_sig_bytes"]))
        proc = subprocess.run(
            [
                "openssl",
                "cms",
                "-verify",
                "-binary",
                "-inform",
                "DER",
                "-in",
                str(sig_p),
                "-content",
                str(tbs_p),
                "-certfile",
                str(signer_crt),
                "-nointern",
                "-noverify",
                "-out",
                str(out_p),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        sig_ok = proc.returncode == 0
        err = proc.stderr.decode("utf-8", errors="replace").strip()

    clean = {k: v for k, v in parsed.items() if not k.startswith("_")}
    clean.update(
        {
            "signature_valid": sig_ok,
            "min_monotonic_required": min_monotonic,
            "anti_rollback_ok": rollback_ok,
            "accepted": sig_ok and rollback_ok,
            "openssl_error": "" if sig_ok else err,
        }
    )
    return clean


def main(argv: list[str]) -> int:
    if len(argv) < 2 or argv[1] in {"-h", "--help"}:
        print(
            "Usage:\n"
            "  capsule_builder.py build --payload FILE --cert CRT --key KEY --out CAP.bin [--version N]\n"
            "  capsule_builder.py inspect <CAP.bin> [--json]\n"
            "  capsule_builder.py verify <CAP.bin> --cert CRT [--min-version N] [--json]\n"
        )
        return 0 if (len(argv) >= 2 and argv[1] in {"-h", "--help"}) else 1

    cmd = argv[1]
    args = argv[2:]
    as_json = "--json" in args
    try:
        if cmd == "build":
            payload_p = cert_p = key_p = out_p = None
            version = 1
            i = 0
            while i < len(args):
                opt = args[i]
                if opt in {"--payload", "--cert", "--key", "--out", "--version"}:
                    if i + 1 >= len(args):
                        raise ValueError(f"{opt} requires a value")
                    val = args[i + 1]
                    if opt == "--payload":
                        payload_p = Path(val)
                    elif opt == "--cert":
                        cert_p = Path(val)
                    elif opt == "--key":
                        key_p = Path(val)
                    elif opt == "--out":
                        out_p = Path(val)
                    elif opt == "--version":
                        version = int(val)
                    i += 2
                else:
                    raise ValueError(f"Unknown option: {opt}")
            if not (payload_p and cert_p and key_p and out_p):
                raise ValueError("build requires --payload, --cert, --key, and --out")
            cap = build_signed_capsule(payload_p.read_bytes(), cert_p, key_p, monotonic_count=version)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_bytes(cap)
            print(f"[+] Built signed UEFI FMP capsule: {out_p} ({len(cap)} bytes, version={version})")
            return 0

        if cmd == "inspect":
            pos: list[str] = []
            for a in args:
                if a == "--json":
                    continue
                if a.startswith("-"):
                    raise ValueError(f"Unknown option: {a}")
                pos.append(a)
            if len(pos) != 1:
                raise ValueError("inspect requires <CAP.bin>")
            parsed = {k: v for k, v in parse_capsule(Path(pos[0]).read_bytes()).items() if not k.startswith("_")}
            if as_json:
                print(json.dumps(parsed, indent=2))
            else:
                print(f"[*] UEFI FMP Capsule: {pos[0]} ({parsed['capsule_size']} bytes)")
                print(f"    Type GUID      : {parsed['image_type_guid']}")
                print(f"    MonotonicCount : {parsed['monotonic_count']}")
                print(f"    Payload SHA256 : {parsed['payload_sha256']} ({parsed['payload_bytes_len']} bytes)")
            return 0

        if cmd == "verify":
            cap_p = cert_p = None
            min_ver = 1
            i = 0
            while i < len(args):
                if args[i] == "--cert":
                    if i + 1 >= len(args):
                        raise ValueError("--cert requires a file path")
                    cert_p = Path(args[i + 1]); i += 2
                elif args[i] == "--min-version":
                    if i + 1 >= len(args):
                        raise ValueError("--min-version requires an integer")
                    min_ver = int(args[i + 1]); i += 2
                elif args[i] == "--json":
                    i += 1
                elif not args[i].startswith("-") and cap_p is None:
                    cap_p = Path(args[i]); i += 1
                else:
                    raise ValueError(f"Unknown option: {args[i]}")
            if not (cap_p and cert_p):
                raise ValueError("verify requires <CAP.bin> --cert <CRT>")
            res = verify_capsule(cap_p.read_bytes(), cert_p, min_monotonic=min_ver)
            if as_json:
                print(json.dumps(res, indent=2))
            else:
                verdict = "ACCEPTED" if res["accepted"] else "REJECTED"
                print(
                    f"[*] Capsule Verify: {verdict} "
                    f"(sig_valid={res['signature_valid']}, version={res['monotonic_count']} >= min={res['min_monotonic_required']})"
                )
            return 0 if res["accepted"] else 1

        raise ValueError(f"Unknown command: {cmd}")
    except Exception as exc:
        print(f"[-] capsule_builder.py: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
