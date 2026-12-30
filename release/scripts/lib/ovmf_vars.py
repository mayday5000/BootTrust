#!/usr/bin/env python3
"""Inspect and offline-enroll EDK2 / OVMF NVRAM variable stores (OVMF_VARS.fd).

Capabilities:
  1. Inspect (default): parses EDK2 AUTHENTICATED_VARIABLE_HEADER entries directly
     from OVMF_VARS.fd to reveal the real internal anti-replay EFI_TIME timestamps
     for PK, KEK, db, dbx, and dbt (which gRT->GetVariable() does not expose).
  2. Offline Enrollment (`enroll`): writes raw EFI Signature Lists (.esl) — including
     an OEM PK.esl extracted from a physical Windows host WITHOUT requiring the
     OEM's private PK.key — directly into an OVMF_VARS.fd flash store, alongside
     KEK.esl, db.esl, dbx.esl, dbt.esl, SecureBootEnable, and CustomMode.

Why offline enrollment exists for OEM PK.esl:
  EDK2 AuthVariableLib (ProcessVarWithPk2) requires PK to be wrapped in a
  self-signed EFI_VARIABLE_AUTHENTICATION_2 (.auth) packet even in Setup Mode.
  Because an operator does not possess an OEM's private PK.key, raw OEM PK.esl
  cannot be enrolled via runtime gRT->SetVariable(). Writing the authenticated
  variable records offline into OVMF_VARS.fd reproduces the exact pre-enrolled
  flash state used by OVMF_VARS.ms.fd.

EDK2 layout (MdeModulePkg/Include/Guid/VariableFormat.h):
  VARIABLE_STORE_HEADER (28 bytes):
    Signature[16]  EFI_AUTHENTICATED_VARIABLE_GUID (aaf32c78-947b-439a-a180-2e144ec37792)
    Size           UINT32 LE (total store bytes including 28-byte header)
    Format         UINT8  (0x5A = VARIABLE_STORE_FORMATTED)
    State          UINT8  (0xFE = VARIABLE_STORE_HEALTHY)
    Reserved       UINT16
    Reserved1      UINT32
  AUTHENTICATED_VARIABLE_HEADER (60 bytes, 4-byte aligned):
    StartId        UINT16 LE (0x55AA = valid entry, 0xFFFF = free space end)
    State          UINT8  (0x3F = VAR_ADDED active entry)
    Reserved       UINT8
    Attributes     UINT32 LE
    MonotonicCount UINT64 LE
    TimeStamp      EFI_TIME (16 bytes)
    PubKeyIndex    UINT32 LE
    NameSize       UINT32 LE (UTF-16LE including trailing NUL)
    DataSize       UINT32 LE
    VendorGuid     EFI_GUID (16 bytes)
"""
from __future__ import annotations

import datetime
import json
import os
import struct
import sys
import tempfile
import uuid
from pathlib import Path

EFI_AUTHENTICATED_VARIABLE_GUID = uuid.UUID("aaf32c78-947b-439a-a180-2e144ec37792")
EFI_NON_AUTH_VARIABLE_GUID = uuid.UUID("ddcf3616-3275-4164-98b6-fe85707ffe7d")
EFI_GLOBAL_VARIABLE_GUID = uuid.UUID("8be4df61-93ca-11d2-aa0d-00e098032b8c")
EFI_IMAGE_SECURITY_DATABASE_GUID = uuid.UUID("d719b2cb-3d3a-4596-a3bc-dad00e67656f")
EFI_SECURE_BOOT_ENABLE_DISABLE_GUID = uuid.UUID("f0a30bc7-af08-4556-99c4-001009c93a44")
EFI_CUSTOM_MODE_ENABLE_GUID = uuid.UUID("c076ec0c-7028-4399-a072-71ee5c448b9f")
EFI_VENDOR_KEYS_NV_GUID = uuid.UUID("9073e4e0-60ec-4b6e-9903-4c223c260f3c")
EFI_CERT_DB_GUID = uuid.UUID("d9bee56e-75dc-49d9-b4d7-b534210f637a")
SHIM_LOCK_GUID = uuid.UUID("605dab50-e046-4300-abb6-3dd810dd8b23")

VAR_STORE_FORMATTED = 0x5A
VAR_STORE_HEALTHY = 0xFE
VAR_HEADER_START_ID = 0x55AA
VAR_ADDED = 0x3F

ATTR_NV_BS = 0x00000003
ATTR_NV_BS_RT = 0x00000007
ATTR_NV_BS_TIME_AUTH = 0x00000023
ATTR_AUTH2_SECURE_BOOT = 0x00000027

STATIC_EFI_TIME = bytes.fromhex("EA070A04171E00000000000000000000")  # 2026-10-04 23:30:00 UTC

SECURE_BOOT_VARS = {
    ("PK", EFI_GLOBAL_VARIABLE_GUID),
    ("KEK", EFI_GLOBAL_VARIABLE_GUID),
    ("db", EFI_IMAGE_SECURITY_DATABASE_GUID),
    ("dbx", EFI_IMAGE_SECURITY_DATABASE_GUID),
    ("dbt", EFI_IMAGE_SECURITY_DATABASE_GUID),
    ("SecureBoot", EFI_GLOBAL_VARIABLE_GUID),
    ("SetupMode", EFI_GLOBAL_VARIABLE_GUID),
    ("AuditMode", EFI_GLOBAL_VARIABLE_GUID),
    ("DeployedMode", EFI_GLOBAL_VARIABLE_GUID),
    ("SecureBootEnable", EFI_SECURE_BOOT_ENABLE_DISABLE_GUID),
    ("CustomMode", EFI_CUSTOM_MODE_ENABLE_GUID),
    ("BootNext", EFI_GLOBAL_VARIABLE_GUID),
    ("DriverOrder", EFI_GLOBAL_VARIABLE_GUID),
    ("MokList", SHIM_LOCK_GUID),
    ("SbatLevel", SHIM_LOCK_GUID),
}

ENROLL_GUID_MAP = {
    "PK": EFI_GLOBAL_VARIABLE_GUID,
    "KEK": EFI_GLOBAL_VARIABLE_GUID,
    "db": EFI_IMAGE_SECURITY_DATABASE_GUID,
    "dbx": EFI_IMAGE_SECURITY_DATABASE_GUID,
    "dbt": EFI_IMAGE_SECURITY_DATABASE_GUID,
}


def _format_efi_time(raw16: bytes) -> str:
    year, month, day, hour, minute, second = struct.unpack_from("<HBBBBB", raw16, 0)
    return f"{year:04d}-{month:02d}-{day:02d} {hour:02d}:{minute:02d}:{second:02d} UTC"


def _utc_now_efi_time() -> bytes:
    dt = datetime.datetime.now(tz=datetime.timezone.utc)
    return struct.pack(
        "<HBBBBBBIhBB",
        dt.year,
        dt.month,
        dt.day,
        dt.hour,
        dt.minute,
        dt.second,
        0,
        0,
        0,
        0,
        0,
    )


def _validate_esl_blob(blob: bytes, label: str) -> None:
    """Verify blob is a structurally valid non-empty EFI_SIGNATURE_LIST chain."""
    if len(blob) < 28:
        raise ValueError(f"{label}: ESL payload smaller than 28-byte header ({len(blob)} bytes)")
    off = 0
    blocks = 0
    while off < len(blob):
        if len(blob) - off < 28:
            raise ValueError(f"{label}: truncated ESL header at offset {off}")
        list_size, hdr_size, sig_size = struct.unpack_from("<III", blob, off + 16)
        if list_size < 28 or off + list_size > len(blob):
            raise ValueError(f"{label}: invalid SignatureListSize {list_size} at offset {off}")
        if hdr_size > list_size - 28:
            raise ValueError(f"{label}: invalid SignatureHeaderSize {hdr_size} at offset {off}")
        payload_len = list_size - 28 - hdr_size
        if sig_size < 16 or sig_size > payload_len:
            raise ValueError(f"{label}: invalid SignatureSize {sig_size} at offset {off}")
        blocks += 1
        off += list_size
    if blocks == 0:
        raise ValueError(f"{label}: ESL contains zero blocks")


def _locate_variable_store(data: bytes) -> tuple[int, int]:
    """Return (store_offset, store_size) for the authenticated EDK2 variable store."""
    sig = EFI_AUTHENTICATED_VARIABLE_GUID.bytes_le
    store_off = data.find(sig)
    if store_off < 0:
        if EFI_NON_AUTH_VARIABLE_GUID.bytes_le in data:
            raise ValueError(
                "found non-authenticated EDK2 variable store (non-secboot OVMF/AAVMF VARS.fd); "
                "Secure Boot requires an authenticated secboot VARS template"
            )
        raise ValueError("EFI_AUTHENTICATED_VARIABLE_GUID variable store header not found")
    if store_off + 28 > len(data):
        raise ValueError("truncated VARIABLE_STORE_HEADER")

    store_size, fmt, state = struct.unpack_from("<IBB", data, store_off + 16)
    if fmt != VAR_STORE_FORMATTED:
        raise ValueError(f"unexpected VariableStore Format 0x{fmt:02x} (expected 0x5A)")
    if state != VAR_STORE_HEALTHY:
        raise ValueError(f"variable store not healthy (State=0x{state:02x})")
    if store_size < 28 or store_off + store_size > len(data):
        raise ValueError(f"invalid VariableStore Size 0x{store_size:x}")
    return store_off, store_size


def _parse_raw_records(data: bytes) -> tuple[int, int, list[dict]]:
    """Parse all variable records including raw bytes for exact preservation."""
    store_off, store_size = _locate_variable_store(data)
    store_end = store_off + store_size
    pos = store_off + 28
    records: list[dict] = []

    while pos + 60 <= store_end:
        start_id, vstate, reserved, attrs, mono, ts_raw, pub_idx, name_sz, data_sz = struct.unpack_from(
            "<HBB I Q 16s I I I", data, pos
        )
        if start_id == 0xFFFF:
            break
        if start_id != VAR_HEADER_START_ID:
            break
        guid = uuid.UUID(bytes_le=data[pos + 44 : pos + 60])
        name_start = pos + 60
        name_end = name_start + name_sz
        data_end = name_end + data_sz
        if name_sz == 0 or data_end > store_end:
            break

        name_raw = data[name_start:name_end]
        val_raw = data[name_end:data_end]
        try:
            name = name_raw.decode("utf-16le", errors="replace").rstrip("\x00")
        except Exception:
            name = "<invalid-utf16>"

        records.append(
            {
                "name": name,
                "name_raw": name_raw,
                "guid": guid,
                "state": vstate,
                "reserved": reserved,
                "active": vstate == VAR_ADDED,
                "attributes": attrs,
                "monotonic_count": mono,
                "timestamp_raw": ts_raw,
                "pubkey_index": pub_idx,
                "data": val_raw,
            }
        )
        pos = (data_end + 3) & ~3

    return store_off, store_size, records


def _serialize_record(rec: dict) -> bytes:
    """Serialize a single 4-byte-aligned EDK2 AUTHENTICATED_VARIABLE_HEADER record."""
    name_raw = rec.get("name_raw")
    if name_raw is None:
        name_raw = (rec["name"] + "\x00").encode("utf-16le")
    val_raw = rec["data"]
    ts_raw = rec.get("timestamp_raw", b"\x00" * 16)
    if len(ts_raw) != 16:
        raise ValueError("timestamp_raw must be 16 bytes")
    hdr = struct.pack(
        "<HBB I Q 16s I I I 16s",
        VAR_HEADER_START_ID,
        rec.get("state", VAR_ADDED),
        rec.get("reserved", 0),
        rec["attributes"],
        rec.get("monotonic_count", 0),
        ts_raw,
        rec.get("pubkey_index", 0),
        len(name_raw),
        len(val_raw),
        rec["guid"].bytes_le,
    )
    entry = hdr + name_raw + val_raw
    pad = (-len(entry)) & 3
    if pad:
        entry += b"\xFF" * pad
    return entry


def parse_ovmf_vars(data: bytes, *, include_deleted: bool = False) -> list[dict]:
    """Locate the EDK2 authenticated variable store in data and return summary dicts."""
    _, _, raw_records = _parse_raw_records(data)
    results: list[dict] = []
    for rec in raw_records:
        if rec["active"] or include_deleted:
            results.append(
                {
                    "name": rec["name"],
                    "guid": str(rec["guid"]),
                    "state": f"0x{rec['state']:02x}",
                    "active": rec["active"],
                    "attributes": rec["attributes"],
                    "attributes_hex": f"0x{rec['attributes']:08x}",
                    "monotonic_count": rec["monotonic_count"],
                    "timestamp": _format_efi_time(rec["timestamp_raw"]),
                    "timestamp_hex": rec["timestamp_raw"].hex(),
                    "pubkey_index": rec["pubkey_index"],
                    "data_size": len(rec["data"]),
                }
            )
    return results


def build_efi_load_option(description: str, file_path: str, attributes: int = 0x00000001) -> bytes:
    """Build a minimal UEFI EFI_LOAD_OPTION with a Media FilePath device-path node."""
    desc_utf16 = (description + "\x00").encode("utf-16le")
    fp_utf16 = (file_path + "\x00").encode("utf-16le")
    fp_node = struct.pack("<BBH", 0x04, 0x04, 4 + len(fp_utf16)) + fp_utf16
    end_node = struct.pack("<BBH", 0x7F, 0xFF, 4)
    dp = fp_node + end_node
    return struct.pack("<IH", attributes, len(dp)) + desc_utf16 + dp


def enroll_ovmf_vars(
    vars_bytes: bytes,
    esl_map: dict[str, bytes],
    *,
    enable_secure_boot: bool = True,
    timestamp_raw: bytes | None = None,
    extra_vars: list[dict] | None = None,
) -> bytes:
    """Offline-enroll raw Secure Boot ESLs and optional lab UEFI variables into OVMF_VARS.fd."""
    if not esl_map and not extra_vars:
        raise ValueError("at least one ESL or extra variable must be provided")

    for var_name, blob in esl_map.items():
        if var_name not in ENROLL_GUID_MAP:
            raise ValueError(f"unsupported Secure Boot variable: {var_name}")
        _validate_esl_blob(blob, var_name)

    ts = timestamp_raw if timestamp_raw is not None else STATIC_EFI_TIME
    if len(ts) != 16:
        raise ValueError("EFI_TIME timestamp must be 16 bytes")

    store_off, store_size, existing = _parse_raw_records(vars_bytes)

    # Build the set of (name, guid) keys being replaced.
    replace_keys: set[tuple[str, uuid.UUID]] = {
        (vname, ENROLL_GUID_MAP[vname]) for vname in esl_map
    }
    if "PK" in esl_map:
        replace_keys.add(("SecureBootEnable", EFI_SECURE_BOOT_ENABLE_DISABLE_GUID))
        replace_keys.add(("CustomMode", EFI_CUSTOM_MODE_ENABLE_GUID))
        replace_keys.add(("VendorKeysNv", EFI_VENDOR_KEYS_NV_GUID))
    for ev in extra_vars or []:
        replace_keys.add((ev["name"], ev["guid"]))

    # Keep all active unrelated variables (and ensure certdb exists for AuthVariableLib).
    kept: list[dict] = []
    has_certdb = False
    for rec in existing:
        if not rec["active"]:
            continue
        if (rec["name"], rec["guid"]) in replace_keys:
            continue
        if rec["name"] == "certdb" and rec["guid"] == EFI_CERT_DB_GUID:
            has_certdb = True
        kept.append(rec)

    if not has_certdb:
        kept.insert(
            0,
            {
                "name": "certdb",
                "guid": EFI_CERT_DB_GUID,
                "state": VAR_ADDED,
                "attributes": ATTR_AUTH2_SECURE_BOOT,
                "monotonic_count": 0,
                "timestamp_raw": b"\x00" * 16,
                "pubkey_index": 0,
                "data": struct.pack("<I", 4),
            },
        )

    # Append Secure Boot databases in canonical order (db, dbx, dbt, KEK, PK).
    for vname in ("db", "dbx", "dbt", "KEK", "PK"):
        if vname in esl_map:
            kept.append(
                {
                    "name": vname,
                    "guid": ENROLL_GUID_MAP[vname],
                    "state": VAR_ADDED,
                    "attributes": ATTR_AUTH2_SECURE_BOOT,
                    "monotonic_count": 0,
                    "timestamp_raw": ts,
                    "pubkey_index": 0,
                    "data": esl_map[vname],
                }
            )

    if "PK" in esl_map:
        kept.append(
            {
                "name": "VendorKeysNv",
                "guid": EFI_VENDOR_KEYS_NV_GUID,
                "state": VAR_ADDED,
                "attributes": ATTR_NV_BS_TIME_AUTH,
                "monotonic_count": 0,
                "timestamp_raw": b"\x00" * 16,
                "pubkey_index": 0,
                "data": b"\x00",
            }
        )
        kept.append(
            {
                "name": "SecureBootEnable",
                "guid": EFI_SECURE_BOOT_ENABLE_DISABLE_GUID,
                "state": VAR_ADDED,
                "attributes": ATTR_NV_BS,
                "monotonic_count": 0,
                "timestamp_raw": b"\x00" * 16,
                "pubkey_index": 0,
                "data": b"\x01" if enable_secure_boot else b"\x00",
            }
        )
        kept.append(
            {
                "name": "CustomMode",
                "guid": EFI_CUSTOM_MODE_ENABLE_GUID,
                "state": VAR_ADDED,
                "attributes": ATTR_NV_BS,
                "monotonic_count": 0,
                "timestamp_raw": b"\x00" * 16,
                "pubkey_index": 0,
                "data": b"\x00",
            }
        )

    for ev in extra_vars or []:
        kept.append(
            {
                "name": ev["name"],
                "guid": ev["guid"],
                "state": VAR_ADDED,
                "attributes": ev.get("attributes", ATTR_NV_BS_RT),
                "monotonic_count": 0,
                "timestamp_raw": b"\x00" * 16,
                "pubkey_index": 0,
                "data": ev["data"],
            }
        )

    payload = b"".join(_serialize_record(r) for r in kept)
    avail = store_size - 28
    if len(payload) > avail:
        raise ValueError(
            f"enrolled variables ({len(payload)} bytes) exceed OVMF variable store capacity ({avail} bytes); "
            f"use a 4M OVMF_VARS_4M.fd template for large OEM dbx lists"
        )

    out = bytearray(vars_bytes)
    body_start = store_off + 28
    body_end = store_off + store_size
    out[body_start : body_start + len(payload)] = payload
    out[body_start + len(payload) : body_end] = b"\xFF" * (avail - len(payload))
    return bytes(out)


def _atomic_write(dest: Path, content: bytes) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".ovmf_vars.", dir=str(dest.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(content)
        os.replace(tmp_name, dest)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _cmd_enroll(argv: list[str]) -> int:
    vars_in: Path | None = None
    vars_out: Path | None = None
    esl_paths: dict[str, Path] = {}
    extra_vars: list[dict] = []
    driver_entries: list[tuple[str, str]] = []
    enable_sb = True
    use_dynamic = False

    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg in {"-h", "--help"}:
            print(
                "Usage: ovmf_vars.py enroll --vars <OVMF_VARS.fd> [--output <OUT.fd>]\n"
                "         [--pk PK.esl] [--kek KEK.esl] [--db db.esl] [--dbx dbx.esl] [--dbt dbt.esl]\n"
                "         [--audit-mode 0|1] [--deployed-mode 0|1] [--boot-next HEX]\n"
                "         [--driver-entry DESC::EFI_PATH] [--mok-list MOK.esl] [--sbat-level STR]\n"
                "         [--disable-secure-boot] [--dynamic]\n"
            )
            return 0
        if arg in {"--vars", "--output", "--pk", "--kek", "--db", "--dbx", "--dbt"}:
            if i + 1 >= len(argv):
                print(f"[-] {arg} requires a file path.", file=sys.stderr)
                return 1
            val = Path(argv[i + 1])
            if arg == "--vars":
                vars_in = val
            elif arg == "--output":
                vars_out = val
            else:
                esl_paths[arg[2:].upper() if arg in {"--pk", "--kek"} else arg[2:]] = val
            i += 2
        elif arg in {"--audit-mode", "--deployed-mode"}:
            if i + 1 >= len(argv) or argv[i + 1] not in {"0", "1"}:
                print(f"[-] {arg} requires 0 or 1.", file=sys.stderr)
                return 1
            vname = "AuditMode" if arg == "--audit-mode" else "DeployedMode"
            extra_vars.append(
                {"name": vname, "guid": EFI_GLOBAL_VARIABLE_GUID, "attributes": ATTR_NV_BS_RT, "data": bytes([int(argv[i + 1])])}
            )
            i += 2
        elif arg == "--boot-next":
            if i + 1 >= len(argv):
                print("[-] --boot-next requires a uint16 hex value (e.g. 0x0001).", file=sys.stderr)
                return 1
            bn = int(argv[i + 1], 16)
            if not (0 <= bn <= 0xFFFF):
                print("[-] --boot-next must be 0x0000..0xFFFF.", file=sys.stderr)
                return 1
            extra_vars.append(
                {"name": "BootNext", "guid": EFI_GLOBAL_VARIABLE_GUID, "attributes": ATTR_NV_BS_RT, "data": struct.pack("<H", bn)}
            )
            i += 2
        elif arg == "--driver-entry":
            if i + 1 >= len(argv) or "::" not in argv[i + 1]:
                print("[-] --driver-entry requires 'Description::\\EFI\\path\\driver.efi'.", file=sys.stderr)
                return 1
            desc, fpath = argv[i + 1].split("::", 1)
            driver_entries.append((desc, fpath))
            i += 2
        elif arg == "--mok-list":
            if i + 1 >= len(argv):
                print("[-] --mok-list requires an ESL file path.", file=sys.stderr)
                return 1
            mp = Path(argv[i + 1])
            if not mp.is_file():
                print(f"[-] MokList ESL not found: {mp}", file=sys.stderr)
                return 1
            extra_vars.append(
                {"name": "MokList", "guid": SHIM_LOCK_GUID, "attributes": ATTR_NV_BS_RT, "data": mp.read_bytes()}
            )
            i += 2
        elif arg == "--sbat-level":
            if i + 1 >= len(argv):
                print("[-] --sbat-level requires a policy string or file path.", file=sys.stderr)
                return 1
            sv = argv[i + 1]
            is_sbat_file = False
            try:
                is_sbat_file = len(sv) < 256 and "\n" not in sv and Path(sv).is_file()
            except OSError:
                is_sbat_file = False
            sbat_bytes = Path(sv).read_bytes() if is_sbat_file else (sv.replace("\\n", "\n").encode("ascii") + b"\x00")
            extra_vars.append(
                {"name": "SbatLevel", "guid": SHIM_LOCK_GUID, "attributes": ATTR_NV_BS_RT, "data": sbat_bytes}
            )
            i += 2
        elif arg == "--disable-secure-boot":
            enable_sb = False
            i += 1
        elif arg == "--dynamic":
            use_dynamic = True
            i += 1
        elif arg == "--static":
            use_dynamic = False
            i += 1
        else:
            print(f"[-] Unknown enroll argument: {arg}", file=sys.stderr)
            return 1

    if driver_entries:
        order_ids: list[int] = []
        for idx, (desc, fpath) in enumerate(driver_entries, start=1):
            order_ids.append(idx)
            extra_vars.append(
                {
                    "name": f"Driver{idx:04X}",
                    "guid": EFI_GLOBAL_VARIABLE_GUID,
                    "attributes": ATTR_NV_BS_RT,
                    "data": build_efi_load_option(desc, fpath),
                }
            )
        extra_vars.append(
            {
                "name": "DriverOrder",
                "guid": EFI_GLOBAL_VARIABLE_GUID,
                "attributes": ATTR_NV_BS_RT,
                "data": b"".join(struct.pack("<H", x) for x in order_ids),
            }
        )

    if vars_in is None or not vars_in.is_file():
        print("[-] Valid --vars <OVMF_VARS.fd> file is required.", file=sys.stderr)
        return 1
    if not esl_paths and not extra_vars:
        print("[-] Provide at least one ESL or variable option.", file=sys.stderr)
        return 1

    esl_map: dict[str, bytes] = {}
    for vname, p in esl_paths.items():
        if not p.is_file():
            print(f"[-] ESL file not found for {vname}: {p}", file=sys.stderr)
            return 1
        esl_map[vname] = p.read_bytes()

    ts = _utc_now_efi_time() if use_dynamic else STATIC_EFI_TIME
    try:
        updated = enroll_ovmf_vars(
            vars_in.read_bytes(),
            esl_map,
            enable_secure_boot=enable_sb,
            timestamp_raw=ts,
            extra_vars=extra_vars,
        )
    except Exception as exc:
        print(f"[-] Offline OVMF VARS enrollment failed: {exc}", file=sys.stderr)
        return 1

    dest = vars_out if vars_out is not None else vars_in
    _atomic_write(dest, updated)
    written_names = list(esl_map.keys()) + [ev["name"] for ev in extra_vars]
    print(f"[+] Offline-enrolled {', '.join(written_names)} into {dest} (EFI_TIME={_format_efi_time(ts)})")
    if "PK" in esl_map:
        print(f"[+] SecureBootEnable={'1 (User Mode + Secure Boot ON)' if enable_sb else '0 (disabled)'}")
    return 0


def main(argv: list[str]) -> int:
    if len(argv) < 2 or argv[1] in {"-h", "--help"}:
        print(
            "Usage:\n"
            "  ovmf_vars.py <OVMF_VARS.fd> [--all] [--include-deleted] [--json]\n"
            "  ovmf_vars.py enroll --vars <OVMF_VARS.fd> [--output <OUT.fd>]\n"
            "                      [--pk PK.esl] [--kek KEK.esl] [--db db.esl]\n"
            "                      [--dbx dbx.esl] [--dbt dbt.esl] [--dynamic]\n"
            "\n"
            "Inspects EDK2 AUTHENTICATED_VARIABLE_HEADER entries (including internal\n"
            "anti-replay EFI_TIME) or offline-enrolls raw .esl files (including OEM\n"
            "PK.esl without PK.key) directly into an OVMF_VARS.fd variable store.\n"
        )
        return 0 if (len(argv) >= 2 and argv[1] in {"-h", "--help"}) else 1

    if argv[1] == "enroll":
        return _cmd_enroll(argv[2:])

    vars_path: Path | None = None
    show_all = False
    include_deleted = False
    as_json = False
    for a in argv[1:]:
        if a == "--all":
            show_all = True
        elif a == "--include-deleted":
            include_deleted = True
        elif a == "--json":
            as_json = True
        elif a.startswith("-"):
            print(f"[-] Unknown inspect option: {a}", file=sys.stderr)
            return 1
        elif vars_path is None:
            vars_path = Path(a)
        else:
            print(f"[-] Unexpected extra argument: {a}", file=sys.stderr)
            return 1

    if vars_path is None or not vars_path.is_file():
        print(f"[-] VARS file not found: {vars_path}", file=sys.stderr)
        return 1

    try:
        entries = parse_ovmf_vars(vars_path.read_bytes(), include_deleted=include_deleted)
    except Exception as exc:
        print(f"[-] Failed to parse {vars_path}: {exc}", file=sys.stderr)
        return 1

    filtered = (
        entries
        if show_all
        else [e for e in entries if (e["name"], uuid.UUID(e["guid"])) in SECURE_BOOT_VARS]
    )

    if as_json:
        print(json.dumps(filtered, indent=2))
        return 0

    print(f"[*] OVMF NVRAM store: {vars_path} ({len(entries)} active variable(s) total)")
    print(f"{'Variable':<16} {'State':<6} {'Attrs':<10} {'Bytes':>8}  {'Internal Anti-Replay EFI_TIME'}")
    print("-" * 78)
    if not filtered:
        print("  (no Secure Boot variables enrolled in this VARS store — Setup Mode / empty)")
    else:
        for e in filtered:
            print(
                f"{e['name']:<16} {e['state']:<6} {e['attributes_hex']:<10} "
                f"{e['data_size']:>8}  {e['timestamp']}"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
