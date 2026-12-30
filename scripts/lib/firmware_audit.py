#!/usr/bin/env python3
"""Offline UEFI Firmware / SPI Flash Image Static Auditor (standard library only).

Parses UEFI Firmware Volumes (_FVH) and FFS file entries inside OVMF_CODE*.fd,
AAVMF_CODE*.fd, or authorized SPI flash dumps to:
  - Enumerate firmware volumes, FFS GUIDs, and module types (SEC/PEI/DXE/APP)
  - Hash every FFS module (SHA-256) and detect embedded PE32/PE32+ sections
  - Check for embedded EDK2 variable stores and factory default key variables
    (PKDefault, KEKDefault, dbDefault, dbxDefault)
  - Diff two firmware images to highlight added, removed, or modified DXE drivers
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import struct
import sys
import uuid
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent

FFS_FILE_TYPES = {
    0x01: "RAW",
    0x02: "FREEFORM",
    0x03: "SECURITY_CORE",
    0x04: "PEI_CORE",
    0x05: "DXE_CORE",
    0x06: "PEIM",
    0x07: "DRIVER",
    0x08: "COMBINED_PEIM_DRIVER",
    0x09: "APPLICATION",
    0x0A: "MM",
    0x0B: "FIRMWARE_VOLUME_IMAGE",
    0x0C: "COMBINED_MM_DXE",
    0x0D: "MM_CORE",
    0xF0: "FFS_PAD",
}

EFI_AUTHENTICATED_VARIABLE_GUID = uuid.UUID("aaf32c78-947b-439a-a180-2e144ec37792")


def _load_ovmf_vars():
    spec = importlib.util.spec_from_file_location("ovmf_vars", SCRIPT_DIR / "ovmf_vars.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _parse_ffs_files(fv_data: bytes, hdr_len: int) -> list[dict[str, Any]]:
    files: list[dict[str, Any]] = []
    pos = hdr_len
    n = len(fv_data)
    while pos + 24 <= n:
        # Full 24-byte erased header (0xFF or 0x00) ends the volume walk.
        # Note: valid FFS_PAD files have Name=FFFF...FFFF with Type=0xF0, so check all 24 bytes.
        if fv_data[pos : pos + 24] == b"\xFF" * 24 or fv_data[pos : pos + 24] == b"\x00" * 24:
            break
        file_guid = uuid.UUID(bytes_le=fv_data[pos : pos + 16])
        ftype = fv_data[pos + 18]
        attrs = fv_data[pos + 19]
        size24 = fv_data[pos + 20] | (fv_data[pos + 21] << 8) | (fv_data[pos + 22] << 16)
        hdr_sz = 24
        if (attrs & 0x01) and pos + 32 <= n:  # FFS_ATTRIB_LARGE_FILE
            size24 = struct.unpack_from("<Q", fv_data, pos + 24)[0]
            hdr_sz = 32
        if size24 < hdr_sz or pos + size24 > n:
            break
        body = fv_data[pos + hdr_sz : pos + size24]
        type_name = FFS_FILE_TYPES.get(ftype, f"TYPE_0x{ftype:02X}")
        if ftype != 0xF0:  # skip PAD noise
            has_pe = (b"MZ" in body[:4096]) and (b"PE\x00\x00" in body[:8192])
            files.append(
                {
                    "guid": str(file_guid),
                    "type": type_name,
                    "offset": pos,
                    "size": size24,
                    "has_pe_section": has_pe,
                    "sha256": hashlib.sha256(body).hexdigest(),
                }
            )
        pos = (pos + size24 + 7) & ~7
    return files


def audit_firmware_image(path: Path) -> dict[str, Any]:
    data = path.read_bytes()
    volumes: list[dict[str, Any]] = []
    search_off = 0
    while True:
        idx = data.find(b"_FVH", search_off)
        if idx < 0:
            break
        fv_start = idx - 40
        search_off = idx + 4
        if fv_start < 0 or fv_start + 56 > len(data):
            continue
        fs_guid = uuid.UUID(bytes_le=data[fv_start + 16 : fv_start + 32])
        fv_len = struct.unpack_from("<Q", data, fv_start + 32)[0]
        hdr_len = struct.unpack_from("<H", data, fv_start + 48)[0]
        rev = data[fv_start + 55]
        if (
            rev != 2
            or fv_len < hdr_len
            or hdr_len < 56
            or (hdr_len % 2) != 0
            or fv_start + fv_len > len(data)
        ):
            continue
        # UEFI PI Spec Vol. 3 §3.2.1: 16-bit header checksum must sum to 0 mod 65536.
        hdr_csum = sum(struct.unpack_from(f"<{hdr_len // 2}H", data, fv_start)) & 0xFFFF
        if hdr_csum != 0:
            continue
        fv_slice = data[fv_start : fv_start + fv_len]
        ffs = _parse_ffs_files(fv_slice, hdr_len)
        volumes.append(
            {
                "offset": fv_start,
                "length": fv_len,
                "header_length": hdr_len,
                "filesystem_guid": str(fs_guid),
                "ffs_count": len(ffs),
                "driver_count": sum(1 for f in ffs if f["type"] in ("DRIVER", "DXE_CORE", "COMBINED_MM_DXE", "MM")),
                "app_count": sum(1 for f in ffs if f["type"] == "APPLICATION"),
                "ffs_files": ffs,
            }
        )
        search_off = fv_start + fv_len

    # Check for embedded variable store & default key variables.
    default_vars: list[dict[str, Any]] = []
    has_var_store = EFI_AUTHENTICATED_VARIABLE_GUID.bytes_le in data
    if has_var_store:
        try:
            ovmf_mod = _load_ovmf_vars()
            for ent in ovmf_mod.parse_ovmf_vars(data):
                if ent["name"] in {"PK", "KEK", "db", "dbx", "dbt", "PKDefault", "KEKDefault", "dbDefault", "dbxDefault"}:
                    default_vars.append(ent)
        except Exception:
            pass

    return {
        "schema_version": "1.0",
        "path": str(path),
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "volume_count": len(volumes),
        "total_ffs_files": sum(v["ffs_count"] for v in volumes),
        "total_drivers": sum(v["driver_count"] for v in volumes),
        "has_embedded_var_store": has_var_store,
        "embedded_secure_boot_vars": default_vars,
        "volumes": volumes,
    }


def diff_firmware_images(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    def index_ffs(doc: dict[str, Any]) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for v in doc.get("volumes", []):
            for f in v.get("ffs_files", []):
                out.setdefault(f["guid"], []).append(f["sha256"])
        return out

    b_map = index_ffs(before)
    a_map = index_ffs(after)
    added = sorted(set(a_map) - set(b_map))
    removed = sorted(set(b_map) - set(a_map))
    modified = sorted(
        g for g in (set(a_map) & set(b_map)) if sorted(a_map[g]) != sorted(b_map[g])
    )
    return {
        "before_sha256": before["sha256"],
        "after_sha256": after["sha256"],
        "identical": before["sha256"] == after["sha256"],
        "added_guids": added,
        "removed_guids": removed,
        "modified_guids": modified,
    }


def main(argv: list[str]) -> int:
    if len(argv) < 2 or argv[1] in {"-h", "--help"}:
        print(
            "Usage:\n"
            "  firmware_audit.py inspect <firmware.fd|spi.bin> [--json]\n"
            "  firmware_audit.py diff <before.fd> <after.fd> [--json]\n"
        )
        return 0 if (len(argv) >= 2 and argv[1] in {"-h", "--help"}) else 1

    cmd = argv[1]
    as_json = False
    pos: list[str] = []
    for a in argv[2:]:
        if a == "--json":
            as_json = True
        elif a.startswith("-"):
            print(f"[-] firmware_audit.py: Unknown option: {a}", file=sys.stderr)
            return 1
        else:
            pos.append(a)
    try:
        if cmd == "inspect" and len(pos) == 1:
            res = audit_firmware_image(Path(pos[0]))
            if as_json:
                print(json.dumps(res, indent=2))
                return 0
            print("=========================================================================")
            print("[+] BootTrust Toolkit: Offline Firmware Volume (_FVH/FFS) Audit")
            print("    BootTrust Toolkit version 1.0 — Damian Andres Ulanowicz (2026)")
            print("=========================================================================")
            print(f"[*] Image   : {res['path']} ({res['size']} bytes)")
            print(f"[*] SHA-256 : {res['sha256']}")
            print(f"[*] Volumes : {res['volume_count']} (_FVH), {res['total_ffs_files']} FFS files ({res['total_drivers']} DXE/MM drivers)")
            print(f"[*] VarStore: {'present' if res['has_embedded_var_store'] else 'absent'} ({len(res['embedded_secure_boot_vars'])} SB vars)")
            for idx, v in enumerate(res["volumes"], start=1):
                print(f"  [FV {idx}] off=0x{v['offset']:06x} len=0x{v['length']:06x} ffs={v['ffs_count']} drivers={v['driver_count']} apps={v['app_count']}")
            return 0

        if cmd == "diff" and len(pos) == 2:
            b = audit_firmware_image(Path(pos[0]))
            a = audit_firmware_image(Path(pos[1]))
            d = diff_firmware_images(b, a)
            if as_json:
                print(json.dumps(d, indent=2))
                return 0
            print(f"[*] Firmware Diff: identical={d['identical']}")
            print(f"    Added FFS GUIDs    : {len(d['added_guids'])}")
            print(f"    Removed FFS GUIDs  : {len(d['removed_guids'])}")
            print(f"    Modified FFS GUIDs : {len(d['modified_guids'])}")
            return 0

        print("[-] Invalid arguments.", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"[-] firmware_audit.py: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
