#!/usr/bin/env python3
"""TPM 2.0 / TCG Event Log parser and multi-PCR (0, 2, 4, 7, 11) diff tool.

Parses both:
  1. Binary TCG Measured Boot event logs (TPM 2.0 crypto-agile "Spec ID Event03"
     + TCG_PCR_EVENT2 and legacy SHA-1 TCG_PCR_EVENT), replaying SHA-256/SHA-1
     PCR extensions directly from logged digests and decoding:
       - EFI_VARIABLE_DATA (PCR 7 DriverConfig/Authority, PCR 1/4 VariableBoot)
       - UEFI_IMAGE_LOAD_EVENT (PCR 2 Option ROMs, PCR 4 Boot Applications/Drivers)
  2. Text output captured from `tpm2_pcrread sha256:7` (or multi-PCR snapshots).

Preserves full backward compatibility for PCR 7 diffing while supporting
`--pcrs 0,2,4,7,11` for purple-team rollback, Driver####, and Option ROM labs.
"""
from __future__ import annotations

import hashlib
import json
import re
import struct
import sys
import uuid
from pathlib import Path
from typing import Any

EV_NO_ACTION = 0x00000003
EV_SEPARATOR = 0x00000004
EV_EFI_VARIABLE_DRIVER_CONFIG = 0x80000001
EV_EFI_VARIABLE_BOOT = 0x80000002
EV_EFI_BOOT_SERVICES_APPLICATION = 0x80000003
EV_EFI_BOOT_SERVICES_DRIVER = 0x80000004
EV_EFI_RUNTIME_SERVICES_DRIVER = 0x80000005
EV_EFI_VARIABLE_AUTHORITY = 0x800000E0

TPM_ALG_SHA1 = 0x0004
TPM_ALG_SHA256 = 0x000B
TPM_ALG_SHA384 = 0x000C
TPM_ALG_SHA512 = 0x000D
TPM_ALG_SM3 = 0x0012

DEFAULT_ALG_SIZES = {
    TPM_ALG_SHA1: 20,
    TPM_ALG_SHA256: 32,
    TPM_ALG_SHA384: 48,
    TPM_ALG_SHA512: 64,
    TPM_ALG_SM3: 32,
}

EVENT_NAMES = {
    0x00000000: "EV_PREBOOT_CERT",
    0x00000001: "EV_POST_CODE",
    0x00000003: "EV_NO_ACTION",
    0x00000004: "EV_SEPARATOR",
    0x00000005: "EV_ACTION",
    0x00000007: "EV_S_CRTM_CONTENTS",
    0x00000008: "EV_S_CRTM_VERSION",
    0x0000000A: "EV_PLATFORM_CONFIG_FLAGS",
    0x80000001: "EV_EFI_VARIABLE_DRIVER_CONFIG",
    0x80000002: "EV_EFI_VARIABLE_BOOT",
    0x80000003: "EV_EFI_BOOT_SERVICES_APPLICATION",
    0x80000004: "EV_EFI_BOOT_SERVICES_DRIVER",
    0x80000005: "EV_EFI_RUNTIME_SERVICES_DRIVER",
    0x80000006: "EV_EFI_GPT_EVENT",
    0x80000007: "EV_EFI_ACTION",
    0x80000008: "EV_EFI_PLATFORM_FIRMWARE_BLOB",
    0x80000009: "EV_EFI_HANDOFF_TABLES",
    0x800000E0: "EV_EFI_VARIABLE_AUTHORITY",
}


def decode_efi_variable_data(payload: bytes) -> dict[str, Any] | None:
    """Decode UEFI_VARIABLE_DATA (GUID + UnicodeNameLength + VariableDataLength + Name + Data)."""
    if len(payload) < 32:
        return None
    vguid = uuid.UUID(bytes_le=payload[:16])
    name_chars, data_len = struct.unpack_from("<QQ", payload, 16)
    name_bytes = name_chars * 2
    if name_chars > 256 or 32 + name_bytes > len(payload):
        return None
    name = payload[32 : 32 + name_bytes].decode("utf-16le", errors="replace").rstrip("\x00")
    vdata = payload[32 + name_bytes : 32 + name_bytes + min(data_len, len(payload) - 32 - name_bytes)]
    return {
        "guid": str(vguid),
        "name": name,
        "data_len": data_len,
        "data_sha256": hashlib.sha256(vdata).hexdigest(),
    }


def decode_efi_image_load_event(payload: bytes) -> dict[str, Any] | None:
    """Decode UEFI_IMAGE_LOAD_EVENT header and extract any UTF-16LE file path node."""
    if len(payload) < 32:
        return None
    img_loc, img_len, img_link, dp_len = struct.unpack_from("<QQQQ", payload, 0)
    dp_raw = payload[32 : 32 + min(dp_len, len(payload) - 32)]
    # Walk EFI_DEVICE_PATH_PROTOCOL nodes looking for Media FilePath (Type 4, SubType 4).
    paths: list[str] = []
    off = 0
    while off + 4 <= len(dp_raw):
        dp_type = dp_raw[off]
        dp_sub = dp_raw[off + 1]
        node_len = struct.unpack_from("<H", dp_raw, off + 2)[0]
        if node_len < 4 or off + node_len > len(dp_raw):
            break
        if dp_type == 0x7F and dp_sub == 0xFF:
            break
        if dp_type == 0x04 and dp_sub == 0x04 and node_len > 4:
            txt = dp_raw[off + 4 : off + node_len].decode("utf-16le", errors="replace").rstrip("\x00")
            if txt:
                paths.append(txt)
        off += node_len
    return {
        "image_location": f"0x{img_loc:x}",
        "image_length": img_len,
        "image_link_time_address": f"0x{img_link:x}",
        "device_path_len": dp_len,
        "file_paths": paths,
    }


def _enrich_event(rec: dict[str, Any], ev_type: int, ev_data: bytes) -> None:
    if ev_type in (EV_EFI_VARIABLE_DRIVER_CONFIG, EV_EFI_VARIABLE_AUTHORITY, EV_EFI_VARIABLE_BOOT):
        var_info = decode_efi_variable_data(ev_data)
        if var_info:
            rec["variable"] = var_info
    elif ev_type in (
        EV_EFI_BOOT_SERVICES_APPLICATION,
        EV_EFI_BOOT_SERVICES_DRIVER,
        EV_EFI_RUNTIME_SERVICES_DRIVER,
    ):
        img_info = decode_efi_image_load_event(ev_data)
        if img_info:
            rec["image"] = img_info


def parse_tcg_log(data: bytes) -> dict[str, Any]:
    """Parse a binary TCG event log and replay SHA-256 / SHA-1 PCR values."""
    if len(data) < 32:
        raise ValueError("TCG event log shorter than 32-byte legacy header")

    ev0_pcr, ev0_type = struct.unpack_from("<II", data, 0)
    ev0_size = struct.unpack_from("<I", data, 28)[0]
    if 32 + ev0_size > len(data):
        raise ValueError("truncated event 0")
    ev0_payload = data[32 : 32 + ev0_size]

    crypto_agile = False
    alg_sizes = dict(DEFAULT_ALG_SIZES)
    events: list[dict[str, Any]] = []
    pcr_sha256: dict[int, bytes] = {}
    pcr_sha1: dict[int, bytes] = {}

    if ev0_pcr == 0 and ev0_type == EV_NO_ACTION and ev0_size >= 28 and ev0_payload[:16] == b"Spec ID Event03\x00":
        crypto_agile = True
        num_algs = struct.unpack_from("<I", ev0_payload, 24)[0]
        if num_algs == 0 or num_algs > 16 or 28 + num_algs * 4 > ev0_size:
            raise ValueError("malformed Spec ID Event03 algorithm table")
        for i in range(num_algs):
            alg_id, dsz = struct.unpack_from("<HH", ev0_payload, 28 + i * 4)
            alg_sizes[alg_id] = dsz
        offset = 32 + ev0_size
        while offset < len(data):
            if len(data) - offset < 12:
                raise ValueError(f"truncated TCG_PCR_EVENT2 header at offset {offset}")
            pcr, ev_type, dcount = struct.unpack_from("<III", data, offset)
            cur = offset + 12
            if dcount > 16:
                raise ValueError(f"invalid digest count {dcount} at offset {offset}")
            digests: dict[int, bytes] = {}
            for _ in range(dcount):
                if len(data) - cur < 2:
                    raise ValueError("truncated digest algId")
                alg_id = struct.unpack_from("<H", data, cur)[0]
                cur += 2
                dsz = alg_sizes.get(alg_id, 0)
                if dsz == 0 or len(data) - cur < dsz:
                    raise ValueError(f"unknown/truncated digest for alg 0x{alg_id:04x}")
                digests[alg_id] = data[cur : cur + dsz]
                cur += dsz
            if len(data) - cur < 4:
                raise ValueError("truncated TCG_PCR_EVENT2 EventSize")
            ev_size = struct.unpack_from("<I", data, cur)[0]
            cur += 4
            if len(data) - cur < ev_size:
                raise ValueError("truncated TCG_PCR_EVENT2 EventData")
            ev_data = data[cur : cur + ev_size]
            cur += ev_size

            if ev_type != EV_NO_ACTION:
                if TPM_ALG_SHA256 in digests:
                    prev = pcr_sha256.get(pcr, b"\x00" * 32)
                    pcr_sha256[pcr] = hashlib.sha256(prev + digests[TPM_ALG_SHA256]).digest()
                if TPM_ALG_SHA1 in digests:
                    prev1 = pcr_sha1.get(pcr, b"\x00" * 20)
                    pcr_sha1[pcr] = hashlib.sha1(prev1 + digests[TPM_ALG_SHA1]).digest()

            rec: dict[str, Any] = {
                "pcr": pcr,
                "event_type": ev_type,
                "event_name": EVENT_NAMES.get(ev_type, f"EVENT_0x{ev_type:08X}"),
                "sha256": digests.get(TPM_ALG_SHA256, b"").hex(),
                "sha1": digests.get(TPM_ALG_SHA1, b"").hex(),
                "event_size": ev_size,
            }
            _enrich_event(rec, ev_type, ev_data)
            events.append(rec)
            offset = cur
    else:
        offset = 0
        while offset < len(data):
            if len(data) - offset < 32:
                raise ValueError(f"truncated legacy TCG_PCR_EVENT at offset {offset}")
            pcr, ev_type = struct.unpack_from("<II", data, offset)
            digest1 = data[offset + 8 : offset + 28]
            ev_size = struct.unpack_from("<I", data, offset + 28)[0]
            if len(data) - offset - 32 < ev_size:
                raise ValueError(f"truncated legacy EventData at offset {offset}")
            ev_data = data[offset + 32 : offset + 32 + ev_size]
            if ev_type != EV_NO_ACTION:
                prev1 = pcr_sha1.get(pcr, b"\x00" * 20)
                pcr_sha1[pcr] = hashlib.sha1(prev1 + digest1).digest()
            rec = {
                "pcr": pcr,
                "event_type": ev_type,
                "event_name": EVENT_NAMES.get(ev_type, f"EVENT_0x{ev_type:08X}"),
                "sha256": "",
                "sha1": digest1.hex(),
                "event_size": ev_size,
            }
            _enrich_event(rec, ev_type, ev_data)
            events.append(rec)
            offset += 32 + ev_size

    return {
        "format": "crypto-agile" if crypto_agile else "legacy-sha1",
        "event_count": len(events),
        "pcr_sha256": {str(k): v.hex() for k, v in sorted(pcr_sha256.items())},
        "pcr_sha1": {str(k): v.hex() for k, v in sorted(pcr_sha1.items())},
        "events": events,
    }


def parse_pcr_snapshot(path: Path) -> dict[str, Any]:
    """Accept either a binary TCG event log or a text tpm2_pcrread snapshot."""
    raw = path.read_bytes()
    try:
        txt = raw.decode("utf-8")
        sha256_map: dict[str, str] = {}
        in_sha256 = False
        for line in txt.splitlines():
            s = line.strip()
            if s.startswith("sha256:"):
                in_sha256 = True
                continue
            if s.endswith(":") and not s[0].isdigit():
                in_sha256 = False
                continue
            if in_sha256:
                m = re.match(r"^(\d+)\s*:\s*0x([0-9a-fA-F]{64})$", s)
                if m:
                    sha256_map[m.group(1)] = m.group(2).lower()
        if sha256_map:
            return {
                "source": "tpm2_pcrread",
                "pcr_sha256": sha256_map,
                "pcr_sha1": {},
                "pcr7_sha256": sha256_map.get("7", ""),
                "pcr7_sha1": "",
                "pcr7_events": [],
                "events": [],
            }
    except UnicodeDecodeError:
        pass

    parsed = parse_tcg_log(raw)
    pcr7_events = [e for e in parsed["events"] if e["pcr"] == 7]
    return {
        "source": f"tcg-log ({parsed['format']})",
        "pcr_sha256": parsed["pcr_sha256"],
        "pcr_sha1": parsed["pcr_sha1"],
        "pcr7_sha256": parsed["pcr_sha256"].get("7", ""),
        "pcr7_sha1": parsed["pcr_sha1"].get("7", ""),
        "pcr7_events": pcr7_events,
        "events": parsed["events"],
    }


# Backward-compatible alias for existing callers/tests.
parse_pcr7_snapshot = parse_pcr_snapshot


def diff_pcrs(before: dict[str, Any], after: dict[str, Any], pcrs: list[int] | None = None) -> dict[str, Any]:
    """Compare PCR 7 (top-level backward-compatible fields) plus multi-PCR deltas."""
    b_dig = before["pcr7_sha256"] or before["pcr7_sha1"]
    a_dig = after["pcr7_sha256"] or after["pcr7_sha1"]
    pcr7_changed = (b_dig != a_dig) or (before["pcr7_events"] != after["pcr7_events"])

    b_auth = [e for e in before["pcr7_events"] if e["event_type"] == EV_EFI_VARIABLE_AUTHORITY]
    a_auth = [e for e in after["pcr7_events"] if e["event_type"] == EV_EFI_VARIABLE_AUTHORITY]

    all_keys = sorted(
        {
            int(k)
            for k in (
                list(before.get("pcr_sha256", {}).keys())
                + list(after.get("pcr_sha256", {}).keys())
                + list(before.get("pcr_sha1", {}).keys())
                + list(after.get("pcr_sha1", {}).keys())
            )
        }
    )
    target_pcrs = pcrs if pcrs is not None else (all_keys or [7])
    pcr_deltas: dict[str, dict[str, Any]] = {}
    any_changed = False
    for p in target_pcrs:
        pk = str(p)
        bd = before.get("pcr_sha256", {}).get(pk) or before.get("pcr_sha1", {}).get(pk, "")
        ad = after.get("pcr_sha256", {}).get(pk) or after.get("pcr_sha1", {}).get(pk, "")
        bevs = [e for e in before.get("events", []) if e["pcr"] == p]
        aevs = [e for e in after.get("events", []) if e["pcr"] == p]
        chg = (bd != ad) or (bevs != aevs)
        if chg:
            any_changed = True
        pcr_deltas[pk] = {
            "changed": chg,
            "before_digest": bd,
            "after_digest": ad,
            "before_event_count": len(bevs),
            "after_event_count": len(aevs),
        }

    return {
        "changed": pcr7_changed if pcrs is None else any_changed,
        "pcr7_changed": pcr7_changed,
        "any_pcr_changed": any_changed,
        "before_digest": b_dig,
        "after_digest": a_dig,
        "before_event_count": len(before["pcr7_events"]),
        "after_event_count": len(after["pcr7_events"]),
        "before_authority_events": len(b_auth),
        "after_authority_events": len(a_auth),
        "before_events": before["pcr7_events"],
        "after_events": after["pcr7_events"],
        "pcr_deltas": pcr_deltas,
    }


# Backward-compatible alias for existing callers/tests.
diff_pcr7 = diff_pcrs


def main(argv: list[str]) -> int:
    if len(argv) < 2 or argv[1] in {"-h", "--help"}:
        print(
            "Usage:\n"
            "  pcr7_diff.py inspect <tcg_log.bin> [--json]\n"
            "  pcr7_diff.py diff <before_log_or_pcrread> <after_log_or_pcrread> [--pcrs 0,2,4,7,11] [--json]\n"
        )
        return 0 if (len(argv) >= 2 and argv[1] in {"-h", "--help"}) else 1

    cmd = argv[1]
    args = argv[2:]
    as_json = "--json" in args
    pcrs_filter: list[int] | None = None
    pos: list[str] = []
    i = 0
    while i < len(args):
        if args[i] == "--json":
            i += 1
        elif args[i] == "--pcrs":
            if i + 1 >= len(args):
                print("[-] --pcrs requires a comma-separated list (e.g. 0,2,4,7,11).", file=sys.stderr)
                return 1
            raw_pcrs = [x.strip() for x in args[i + 1].split(",") if x.strip()]
            if not raw_pcrs:
                print("[-] --pcrs list cannot be empty.", file=sys.stderr)
                return 1
            pcrs_filter = []
            for x in raw_pcrs:
                pv = int(x)
                if not (0 <= pv <= 23):
                    print(f"[-] PCR index out of range (0..23): {pv}", file=sys.stderr)
                    return 1
                pcrs_filter.append(pv)
            i += 2
        elif args[i].startswith("-"):
            print(f"[-] Unknown flag: {args[i]}", file=sys.stderr)
            return 1
        else:
            pos.append(args[i])
            i += 1

    try:
        if cmd == "inspect" and len(pos) >= 1:
            parsed = parse_tcg_log(Path(pos[0]).read_bytes())
            if as_json:
                print(json.dumps(parsed, indent=2))
                return 0
            print(f"[*] TCG Event Log ({parsed['format']}): {parsed['event_count']} event(s)")
            for pcr, dig in parsed["pcr_sha256"].items():
                print(f"  Replayed PCR {pcr:<2} SHA-256: {dig}")
            focus = [e for e in parsed["events"] if e["pcr"] in (2, 4, 7)]
            print(f"[*] Focused PCR 2/4/7 events ({len(focus)}):")
            for idx, ev in enumerate(focus, start=1):
                extra = ""
                if "variable" in ev:
                    extra = f" var={ev['variable']['name']} ({ev['variable']['data_len']}B)"
                elif "image" in ev and ev["image"]["file_paths"]:
                    extra = f" path={','.join(ev['image']['file_paths'])}"
                print(f"  [{idx}] PCR {ev['pcr']} {ev['event_name']}{extra} sha256={ev['sha256'][:16]}...")
            return 0

        if cmd == "diff" and len(pos) >= 2:
            b = parse_pcr_snapshot(Path(pos[0]))
            a = parse_pcr_snapshot(Path(pos[1]))
            res = diff_pcrs(b, a, pcrs=pcrs_filter)
            if as_json:
                print(json.dumps(res, indent=2))
                return 0
            print("=========================================================================")
            print("[+] BootTrust Toolkit: TPM Measured Boot PCR Diff")
            print("    BootTrust Toolkit version 1.0 — Damian Andres Ulanowicz (2026)")
            print("=========================================================================")
            print(f"[*] Before ({b['source']}) : PCR7={res['before_digest'] or '(none)'} ({res['before_event_count']} PCR 7 events)")
            print(f"[*] After  ({a['source']}) : PCR7={res['after_digest'] or '(none)'} ({res['after_event_count']} PCR 7 events)")
            print(f"[*] EV_EFI_VARIABLE_AUTHORITY : before={res['before_authority_events']}, after={res['after_authority_events']}")
            for pk, d in res["pcr_deltas"].items():
                status = "CHANGED" if d["changed"] else "UNCHANGED"
                print(f"    PCR {pk:<2}: {status:<9} events {d['before_event_count']} -> {d['after_event_count']}")
            changed_pcrs = [pk for pk, d in res["pcr_deltas"].items() if d["changed"]]
            if res["pcr7_changed"]:
                print("[+] VERDICT: PCR 7 CHANGED (Secure Boot policy or authorizing signer changed).")
            elif changed_pcrs:
                print(f"[+] VERDICT: MONITORED PCR(s) CHANGED (PCR {', '.join(changed_pcrs)}); PCR 7 UNCHANGED.")
            else:
                print("[*] VERDICT: PCR 7 UNCHANGED (e.g., rejected/tampered .auth did not alter NVRAM or PCR 7).")
            return 0

        print("[-] Invalid arguments.", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"[-] pcr7_diff.py ({cmd}): {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
