#!/usr/bin/env python3
"""UEFI Secure Boot NVRAM Posture & Gap Auditor (Red/Purple-Team Edition).

Inspects either:
  1. An NVRAM key dump directory produced by LowLevelBootTools.exe
     (--extract-all-keys) or host scripts containing PK.esl, KEK.esl, db.esl,
     dbx.esl, dbt.esl (and optional SecureBoot/SetupMode/AuditMode/DeployedMode).
  2. An EDK2/OVMF flash store (OVMF_VARS.fd) directly via ovmf_vars.py.

Checks for:
  - Secure Boot disabled / Setup Mode / Audit Mode / Custom Mode posture
  - PKfail (untrusted/test OEM Platform Keys such as "DO NOT TRUST")
  - Weak cryptographic keys (RSA < 2048) or legacy SHA-1 certificate signatures
  - Expired PK / KEK / db X.509 certificates
  - Third-party UEFI CA exposure (Microsoft Corporation UEFI CA 2011 in db)
  - Microsoft CA 2011 -> CA 2023 migration readiness (db and KEK)
  - Empty, stale, or incomplete dbx revocation coverage against a reference
    dbxupdate (.esl / .auth / .bin) or CVE hash catalog (--catalog)

Supports human-readable report, --json, --sarif (SARIF v2.1.0), and baseline
diffing (diff <baseline.json> <current.json>).
"""
from __future__ import annotations

import datetime
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_CATALOG = SCRIPT_DIR.parent.parent / "profiles" / "dbx_cve_catalog.json"

SEVERITY_PENALTY = {
    "critical": 30,
    "high": 20,
    "medium": 10,
    "low": 5,
    "info": 0,
}

SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def _load_sibling(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPT_DIR / filename)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _inspect_der_cert(der: bytes) -> dict[str, Any]:
    """Decode subject, issuer, dates, public key bits, sig alg, and SHA-256 via openssl."""
    fp = hashlib.sha256(der).hexdigest()
    info: dict[str, Any] = {
        "sha256": fp,
        "subject": "",
        "issuer": "",
        "not_before": "",
        "not_after": "",
        "expired": False,
        "key_type": "unknown",
        "key_bits": 0,
        "sig_alg": "unknown",
    }
    try:
        proc = subprocess.run(
            ["openssl", "x509", "-inform", "DER", "-noout", "-subject", "-issuer", "-dates", "-text"],
            input=der,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        if proc.returncode != 0:
            info["parse_error"] = proc.stderr.decode("utf-8", errors="replace").strip()
            return info
        txt = proc.stdout.decode("utf-8", errors="replace")
    except OSError as exc:
        info["parse_error"] = str(exc)
        return info

    m = re.search(r"^subject=(.+)$", txt, re.MULTILINE)
    if m:
        info["subject"] = m.group(1).strip()
    m = re.search(r"^issuer=(.+)$", txt, re.MULTILINE)
    if m:
        info["issuer"] = m.group(1).strip()
    m = re.search(r"^notBefore=(.+)$", txt, re.MULTILINE)
    if m:
        info["not_before"] = m.group(1).strip()
    m = re.search(r"^notAfter=(.+)$", txt, re.MULTILINE)
    if m:
        info["not_after"] = m.group(1).strip()
        try:
            dt = datetime.datetime.strptime(info["not_after"], "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=datetime.timezone.utc
            )
            info["expired"] = dt < datetime.datetime.now(tz=datetime.timezone.utc)
        except ValueError:
            pass
    m = re.search(r"Public-Key:\s*\((\d+)\s*bit\)", txt)
    if m:
        info["key_bits"] = int(m.group(1))
    if "rsaEncryption" in txt or "RSA Public-Key" in txt:
        info["key_type"] = "RSA"
    elif "id-ecPublicKey" in txt:
        info["key_type"] = "ECDSA"
    m = re.search(r"Signature Algorithm:\s*([^\n]+)", txt)
    if m:
        info["sig_alg"] = m.group(1).strip()
    return info


def _parse_esl_or_auth(raw: bytes, crypto_mod) -> list[dict[str, Any]]:
    """Parse raw ESL bytes or extract ESL payload from an Auth2 (.auth) envelope."""
    if not raw:
        return []
    try:
        return crypto_mod.parse_esl_entries(raw)
    except Exception:
        # Try unwrapping Auth2 (.auth) header (e.g., official UEFI Forum dbxupdate_x64.bin).
        info = crypto_mod.parse_auth2_offsets(raw)
        return crypto_mod.parse_esl_entries(raw[info["esl_start"] : info["esl_end"]])


def _load_target_vars(target: Path, ovmf_mod) -> tuple[str, dict[str, bytes]]:
    """Load Secure Boot variable blobs from either an OVMF_VARS.fd file or a directory."""
    variables: dict[str, bytes] = {}
    if target.is_file():
        data = target.read_bytes()
        # Check if this is an EDK2/OVMF variable store.
        if ovmf_mod.EFI_AUTHENTICATED_VARIABLE_GUID.bytes_le in data:
            _, _, parsed = ovmf_mod._parse_raw_records(data)
            for entry in parsed:
                if not entry["active"]:
                    continue
                name = entry["name"]
                if name in {"PK", "KEK", "db", "dbx", "dbt", "SecureBoot", "SetupMode", "AuditMode", "DeployedMode", "SecureBootEnable", "CustomMode"}:
                    variables[name] = entry["data"]
            return ("ovmf-vars", variables)
        # Single ESL/Auth file treated as dbx or db based on filename.
        lname = target.name.lower()
        key = "dbx" if "dbx" in lname else ("pk" if lname.startswith("pk") else ("kek" if "kek" in lname else "db"))
        key = {"pk": "PK", "kek": "KEK", "db": "db", "dbx": "dbx"}[key]
        variables[key] = data
        return ("single-file", variables)

    if target.is_dir():
        candidates = {
            "PK": ["PK.esl", "pk.esl", "PK.auth", "pk.auth", "PK.bin", "PK"],
            "KEK": ["KEK.esl", "kek.esl", "KEK.auth", "kek.auth", "KEK.bin", "KEK"],
            "db": ["db.esl", "DB.esl", "db.auth", "DB.auth", "db.bin", "db"],
            "dbx": ["dbx.esl", "DBX.esl", "dbx.auth", "DBX.auth", "dbxupdate.bin", "dbxupdate_x64.bin", "dbx.bin", "dbx"],
            "dbt": ["dbt.esl", "DBT.esl", "dbt.auth", "DBT.auth", "dbt.bin", "dbt"],
            "SecureBoot": ["SecureBoot.bin", "SecureBoot"],
            "SetupMode": ["SetupMode.bin", "SetupMode"],
            "AuditMode": ["AuditMode.bin", "AuditMode"],
            "DeployedMode": ["DeployedMode.bin", "DeployedMode"],
            "SecureBootEnable": ["SecureBootEnable.bin", "SecureBootEnable"],
            "CustomMode": ["CustomMode.bin", "CustomMode"],
        }
        for var_name, names in candidates.items():
            for fname in names:
                p = target / fname
                if p.is_file():
                    variables[var_name] = p.read_bytes()
                    break
        return ("directory", variables)

    raise FileNotFoundError(f"Audit target not found: {target}")


def audit_nvram(
    target: Path,
    ref_dbx_path: Path | None = None,
    catalog_path: Path | None = None,
) -> dict[str, Any]:
    crypto_mod = _load_sibling("uefi_crypto", "uefi_crypto.py")
    ovmf_mod = _load_sibling("ovmf_vars", "ovmf_vars.py")

    cat_file = catalog_path or DEFAULT_CATALOG
    catalog = json.loads(cat_file.read_text(encoding="utf-8")) if cat_file.is_file() else {}

    source_kind, raw_vars = _load_target_vars(target, ovmf_mod)

    def _byte_flag(name: str) -> int | None:
        b = raw_vars.get(name)
        if b and len(b) >= 1:
            return int(b[0])
        return None

    state = {
        "SecureBoot": _byte_flag("SecureBoot"),
        "SetupMode": _byte_flag("SetupMode"),
        "AuditMode": _byte_flag("AuditMode"),
        "DeployedMode": _byte_flag("DeployedMode"),
        "SecureBootEnable": _byte_flag("SecureBootEnable"),
        "CustomMode": _byte_flag("CustomMode"),
    }

    databases: dict[str, dict[str, Any]] = {}
    for db_name in ("PK", "KEK", "db", "dbx", "dbt"):
        blob = raw_vars.get(db_name, b"")
        certs: list[dict[str, Any]] = []
        hashes: list[str] = []
        x509_hashes: list[str] = []
        parse_errors: list[str] = []
        if blob:
            try:
                entries = _parse_esl_or_auth(blob, crypto_mod)
            except Exception as exc:
                entries = []
                parse_errors.append(str(exc))
            for ent in entries:
                t = ent["type"]
                if t == crypto_mod.EFI_CERT_X509_GUID:
                    cinfo = _inspect_der_cert(ent["data"])
                    cinfo["owner"] = str(ent["owner"])
                    certs.append(cinfo)
                elif t == crypto_mod.EFI_CERT_SHA256_GUID:
                    hashes.append(ent["data"][:32].hex().lower())
                elif t == crypto_mod.EFI_CERT_X509_SHA256_GUID:
                    x509_hashes.append(ent["data"][:32].hex().lower())
        databases[db_name] = {
            "present": bool(blob),
            "bytes": len(blob),
            "cert_count": len(certs),
            "sha256_count": len(hashes),
            "x509_sha256_count": len(x509_hashes),
            "certs": certs,
            "sha256_hashes": sorted(set(hashes)),
            "x509_sha256_hashes": sorted(set(x509_hashes)),
            "parse_errors": parse_errors,
        }

    findings: list[dict[str, Any]] = []

    def add_finding(
        fid: str,
        severity: str,
        category: str,
        title: str,
        detail: str,
        mitre: str,
        remediation: str,
    ) -> None:
        findings.append(
            {
                "id": fid,
                "severity": severity,
                "category": category,
                "title": title,
                "detail": detail,
                "mitre": mitre,
                "remediation": remediation,
            }
        )

    # 1. Secure Boot & Setup Mode checks (skip absent-PK noise in single-file mode for non-PK files).
    if source_kind != "single-file" or "PK" in raw_vars:
        if not databases["PK"]["present"] or databases["PK"]["cert_count"] == 0:
            add_finding(
                "BTT-SB-001",
                "critical",
                "enforcement",
                "Platform Key (PK) absent — firmware in Setup Mode",
                "No X.509 Platform Key is enrolled in PK. Secure Boot cannot enforce User Mode trust boundaries.",
                "T1542.003",
                "Enroll an organization-controlled or OEM Platform Key (PK) and enable Secure Boot.",
            )
        elif state["SecureBoot"] == 0 or state["SecureBootEnable"] == 0:
            add_finding(
                "BTT-SB-001",
                "critical",
                "enforcement",
                "UEFI Secure Boot disabled",
                f"PK is enrolled, but SecureBoot={state['SecureBoot']} / SecureBootEnable={state['SecureBootEnable']}.",
                "T1562.001",
                "Enable Secure Boot in firmware setup and verify PCR 7 reflects SecureBoot=1.",
            )

    if state["SetupMode"] == 1:
        add_finding(
            "BTT-SB-001B",
            "critical",
            "enforcement",
            "SetupMode=1 reported in NVRAM",
            "Firmware reports SetupMode=1, permitting unauthenticated Secure Boot variable modifications.",
            "T1553.006",
            "Enroll a signed Platform Key (PK) to transition firmware into User Mode (SetupMode=0).",
        )

    if state["AuditMode"] == 1 or state["CustomMode"] == 1:
        add_finding(
            "BTT-SB-008",
            "medium",
            "mode",
            "Relaxed UEFI Secure Boot mode active (AuditMode or CustomMode)",
            f"AuditMode={state['AuditMode']}, CustomMode={state['CustomMode']}. Firmware may allow non-enforcing or custom operations.",
            "T1553.006",
            "Transition firmware into standard User/Deployed Mode (AuditMode=0, CustomMode=0) for production hosts.",
        )

    # 2. PKfail / test PK & weak cryptography checks.
    pkfail_pats = [p.lower() for p in catalog.get("pkfail_subject_patterns", [])]
    lab_pats = [p.lower() for p in catalog.get("lab_subject_patterns", [])]
    for c in databases["PK"]["certs"]:
        subj_iss = f"{c['subject']} {c['issuer']}".lower()
        matched_pkfail = [p for p in pkfail_pats if p in subj_iss]
        if matched_pkfail:
            add_finding(
                "BTT-SB-002",
                "critical",
                "pkfail",
                "PKfail / untrusted test Platform Key detected",
                f"PK subject '{c['subject']}' matches known test/compromised PK indicator ({', '.join(matched_pkfail)}).",
                "T1542.001",
                "Replace firmware/PK immediately via vendor BIOS update or enroll a trusted custom PK.",
            )
        elif any(p in subj_iss for p in lab_pats):
            add_finding(
                "BTT-SB-009",
                "info",
                "custom-pki",
                "Custom laboratory Platform Key enrolled",
                f"PK subject '{c['subject']}' indicates a laboratory or custom sovereign PKI deployment.",
                "T1553.006",
                "Expected in lab/sovereign environments; verify private PK.key remains strictly offline.",
            )

    for db_name in ("PK", "KEK", "db"):
        for c in databases[db_name]["certs"]:
            if c["key_type"] == "RSA" and 0 < c["key_bits"] < 2048:
                add_finding(
                    "BTT-SB-003",
                    "high",
                    "crypto",
                    f"Weak RSA key ({c['key_bits']}-bit) in {db_name}",
                    f"Certificate '{c['subject']}' in {db_name} uses RSA-{c['key_bits']} (< 2048 bits).",
                    "T1553.006",
                    f"Rotate certificate in {db_name} to RSA >= 2048-bit (or ECDSA P-256/P-384) with SHA-256.",
                )
            if "sha1" in c["sig_alg"].lower():
                add_finding(
                    "BTT-SB-003B",
                    "high",
                    "crypto",
                    f"Legacy SHA-1 certificate signature in {db_name}",
                    f"Certificate '{c['subject']}' in {db_name} is signed with {c['sig_alg']}.",
                    "T1553.006",
                    f"Replace SHA-1 signed certificate in {db_name} with a SHA-256 signed certificate.",
                )
            if c["expired"]:
                add_finding(
                    "BTT-SB-004",
                    "medium",
                    "lifecycle",
                    f"Expired X.509 certificate in {db_name}",
                    f"Certificate '{c['subject']}' in {db_name} expired on {c['not_after']}.",
                    "T1553.006",
                    f"Audit whether {db_name} certificate rotation (e.g., Microsoft CA 2023) is required.",
                )

    # 3. Microsoft CA 2011 vs CA 2023 & 3rd-party UEFI CA exposure checks.
    known_cas = catalog.get("known_cas", {})
    db_subjects = " | ".join(c["subject"] for c in databases["db"]["certs"])
    kek_subjects = " | ".join(c["subject"] for c in databases["KEK"]["certs"])

    tp_2011 = known_cas.get("ms_third_party_2011", "Microsoft Corporation UEFI CA 2011")
    win_2011 = known_cas.get("ms_win_pca_2011", "Microsoft Windows Production PCA 2011")
    win_2023 = known_cas.get("ms_win_ca_2023", "Windows UEFI CA 2023")
    kek_2011 = known_cas.get("ms_kek_2011", "Microsoft Corporation KEK CA 2011")
    kek_2023 = known_cas.get("ms_kek_2023", "Microsoft Corporation KEK 2K CA 2023")

    if tp_2011 in db_subjects:
        add_finding(
            "BTT-SB-005",
            "medium",
            "attack-surface",
            "Third-party Microsoft UEFI CA 2011 enabled in db",
            f"'{tp_2011}' is trusted in db. Any 3rd-party UEFI shim, driver, or option ROM signed by this CA will execute unless revoked in dbx/SBAT.",
            "T1542.003",
            "Disable 3rd-party UEFI CA on Windows-only endpoints where feasible, or keep dbx + SBAT continuously patched.",
        )

    if win_2011 in db_subjects and win_2023 not in db_subjects:
        add_finding(
            "BTT-SB-006",
            "medium",
            "lifecycle",
            "Windows UEFI CA 2023 migration not yet applied in db",
            f"'{win_2011}' is present without '{win_2023}'. Legacy 2011 CAs expire in 2026.",
            "T1542.003",
            "Deploy Microsoft Secure Boot CA 2023 db/bootmgr updates (KB5036210 / Windows Update).",
        )

    if kek_2011 in kek_subjects and kek_2023 not in kek_subjects:
        add_finding(
            "BTT-SB-006B",
            "medium",
            "lifecycle",
            "Microsoft KEK 2K CA 2023 not yet enrolled in KEK",
            f"'{kek_2011}' is present without '{kek_2023}', which is required to accept future Microsoft db/dbx updates.",
            "T1542.003",
            "Apply vendor firmware update or Microsoft KEK 2K CA 2023 authenticated update.",
        )

    # 4. dbx revocation coverage checks.
    enrolled_dbx_hashes = set(databases["dbx"]["sha256_hashes"]) | set(databases["dbx"]["x509_sha256_hashes"])
    ref_missing: list[str] = []
    ref_total = 0

    if ref_dbx_path is not None:
        ref_entries = _parse_esl_or_auth(ref_dbx_path.read_bytes(), crypto_mod)
        ref_hashes = {
            e["data"][:32].hex().lower()
            for e in ref_entries
            if e["type"] in (crypto_mod.EFI_CERT_SHA256_GUID, crypto_mod.EFI_CERT_X509_SHA256_GUID)
        }
        ref_total = len(ref_hashes)
        ref_missing = sorted(ref_hashes - enrolled_dbx_hashes)
        if ref_missing:
            add_finding(
                "BTT-SB-007",
                "high" if len(ref_missing) < 20 else "critical",
                "revocation",
                f"dbx missing {len(ref_missing)} of {ref_total} reference revocation hashes",
                f"Enrolled dbx lacks {len(ref_missing)} revocation entries present in '{ref_dbx_path.name}'. Vulnerable signed bootloaders may still execute.",
                "T1542.003",
                "Append the latest UEFI Forum / vendor dbxupdate Auth2 packet (0x67) and verify PCR 7 update.",
            )

    cat_required = catalog.get("required_dbx_hashes", [])
    cat_missing = [
        item for item in cat_required
        if item.get("sha256", "").lower() not in enrolled_dbx_hashes
    ]
    if cat_missing:
        cves = ", ".join(sorted({item.get("cve", "CUSTOM") for item in cat_missing}))
        add_finding(
            "BTT-SB-007C",
            "critical",
            "revocation",
            f"dbx missing {len(cat_missing)} cataloged vulnerable bootloader hash(es) ({cves})",
            "One or more hashes listed in the CVE reference catalog are absent from enrolled dbx.",
            "T1542.003",
            "Revoke the vulnerable bootloader hash(es) via signed KEK dbx Append (.auth) immediately.",
        )

    if (source_kind != "single-file" or "dbx" in raw_vars) and (not databases["dbx"]["present"] or len(enrolled_dbx_hashes) == 0):
        add_finding(
            "BTT-SB-007E",
            "high",
            "revocation",
            "Forbidden signature database (dbx) is empty",
            "No revoked image or certificate hashes are enrolled in dbx. Older vulnerable signed binaries can be rolled back even with SecureBoot=1.",
            "T1542.003",
            "Enroll the latest UEFI Forum dbxupdate_x64.bin or organization-specific dbx revocations.",
        )
    elif len(enrolled_dbx_hashes) > 0:
        min_prod_dbx = int(catalog.get("minimum_recommended_dbx_entries_production", 200))
        has_ms_db = any(k in db_subjects for k in (win_2011, win_2023, tp_2011))
        if has_ms_db and ref_dbx_path is None and len(enrolled_dbx_hashes) < min_prod_dbx:
            add_finding(
                "BTT-SB-007S",
                "medium",
                "revocation",
                f"Production dbx appears severely stale ({len(enrolled_dbx_hashes)} entry/ies)",
                f"Microsoft Secure Boot CAs are enrolled in db, but dbx contains only {len(enrolled_dbx_hashes)} hash(es) (< {min_prod_dbx} baseline). Re-run with --ref-dbx dbxupdate_x64.bin for exact CVE diffing.",
                "T1542.003",
                "Apply the latest UEFI Forum / Windows Update dbxupdate_x64.bin revocation list.",
            )

    # Calculate posture score (0..100) and grade.
    penalty = sum(SEVERITY_PENALTY.get(f["severity"], 0) for f in findings)
    score = max(0, 100 - penalty)
    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 65:
        grade = "C"
    elif score >= 45:
        grade = "D"
    else:
        grade = "F"

    return {
        "schema_version": "1.0",
        "target": str(target),
        "source_kind": source_kind,
        "state": state,
        "score": score,
        "grade": grade,
        "databases": databases,
        "ref_dbx_check": {
            "reference": str(ref_dbx_path) if ref_dbx_path else None,
            "reference_hash_count": ref_total,
            "missing_count": len(ref_missing),
            "missing_sample": ref_missing[:10],
        },
        "findings": findings,
    }


def to_sarif(report: dict[str, Any]) -> dict[str, Any]:
    """Convert an audit_nvram() JSON report into SARIF v2.1.0."""
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for f in report["findings"]:
        rid = f["id"]
        if rid not in rules_map:
            rules_map[rid] = {
                "id": rid,
                "name": f["title"],
                "shortDescription": {"text": f["title"]},
                "help": {"text": f["remediation"]},
                "properties": {"mitre": f["mitre"], "category": f["category"], "severity": f["severity"]},
            }
        results.append(
            {
                "ruleId": rid,
                "level": SARIF_LEVEL.get(f["severity"], "warning"),
                "message": {"text": f"{f['title']}: {f['detail']}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": report["target"]},
                        }
                    }
                ],
                "properties": {"mitre": f["mitre"], "remediation": f["remediation"]},
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "BootTrust Toolkit NVRAM Auditor",
                        "version": "1.0.0",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def diff_audits(baseline: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """Compare two audit_nvram() JSON outputs and detect posture regressions or key changes."""
    b_ids = {(f["id"], f["title"]) for f in baseline.get("findings", [])}
    c_ids = {(f["id"], f["title"]) for f in current.get("findings", [])}
    new_findings = [f for f in current.get("findings", []) if (f["id"], f["title"]) not in b_ids]
    resolved_findings = [f for f in baseline.get("findings", []) if (f["id"], f["title"]) not in c_ids]

    db_changes: dict[str, dict[str, Any]] = {}
    for db_name in ("PK", "KEK", "db", "dbx", "dbt"):
        b_db = baseline.get("databases", {}).get(db_name, {})
        c_db = current.get("databases", {}).get(db_name, {})
        b_certs = {c["sha256"] for c in b_db.get("certs", [])}
        c_certs = {c["sha256"] for c in c_db.get("certs", [])}
        b_hashes = set(b_db.get("sha256_hashes", [])) | set(b_db.get("x509_sha256_hashes", []))
        c_hashes = set(c_db.get("sha256_hashes", [])) | set(c_db.get("x509_sha256_hashes", []))
        if b_certs != c_certs or b_hashes != c_hashes:
            db_changes[db_name] = {
                "certs_added": sorted(c_certs - b_certs),
                "certs_removed": sorted(b_certs - c_certs),
                "hashes_added": sorted(c_hashes - b_hashes),
                "hashes_removed": sorted(b_hashes - c_hashes),
            }

    score_delta = int(current.get("score", 0)) - int(baseline.get("score", 0))
    regressed = score_delta < 0 or any(f["severity"] in ("critical", "high") for f in new_findings)
    return {
        "baseline_score": baseline.get("score", 0),
        "current_score": current.get("score", 0),
        "score_delta": score_delta,
        "regressed": regressed,
        "new_findings": new_findings,
        "resolved_findings": resolved_findings,
        "database_changes": db_changes,
    }


def _print_human(report: dict[str, Any]) -> None:
    print("=========================================================================")
    print("[+] BootTrust Toolkit: Secure Boot NVRAM Posture Audit")
    print("    BootTrust Toolkit version 1.0 — Damian Andres Ulanowicz (2026)")
    print("=========================================================================")
    print(f"[*] Target  : {report['target']} ({report['source_kind']})")
    st = report["state"]
    print(
        f"[*] State   : SecureBoot={st['SecureBoot']} SetupMode={st['SetupMode']} "
        f"AuditMode={st['AuditMode']} DeployedMode={st['DeployedMode']} CustomMode={st['CustomMode']}"
    )
    print(f"[*] Posture : Score {report['score']}/100 (Grade {report['grade']})")
    print("-------------------------------------------------------------------------")
    for db_name in ("PK", "KEK", "db", "dbx", "dbt"):
        d = report["databases"][db_name]
        print(
            f"  {db_name:<4}: {d['bytes']:>6}B  certs={d['cert_count']:<3} "
            f"sha256={d['sha256_count']:<4} x509_sha256={d['x509_sha256_count']}"
        )
    print("-------------------------------------------------------------------------")
    if not report["findings"]:
        print("[+] No posture gaps detected.")
        return
    print(f"[*] Findings ({len(report['findings'])}):")
    for idx, f in enumerate(report["findings"], start=1):
        print(f"  [{idx}] [{f['severity'].upper():<8}] {f['id']} ({f['mitre']}): {f['title']}")
        print(f"      Detail      : {f['detail']}")
        print(f"      Remediation : {f['remediation']}")


def main(argv: list[str]) -> int:
    if len(argv) < 2 or argv[1] in {"-h", "--help"}:
        print(
            "Usage:\n"
            "  nvram_audit.py audit <nvram_dir|OVMF_VARS.fd> [--ref-dbx FILE] [--catalog FILE] [--json|--sarif]\n"
            "  nvram_audit.py diff <baseline.json> <current.json> [--json] [--fail-on-regression]\n"
        )
        return 0 if (len(argv) >= 2 and argv[1] in {"-h", "--help"}) else 1

    cmd = argv[1]
    args = argv[2:]
    try:
        if cmd == "audit":
            target: Path | None = None
            ref_dbx: Path | None = None
            catalog: Path | None = None
            out_fmt = "text"
            i = 0
            while i < len(args):
                a = args[i]
                if a == "--ref-dbx":
                    if i + 1 >= len(args):
                        raise ValueError("--ref-dbx requires a file path")
                    i += 1
                    ref_dbx = Path(args[i])
                elif a == "--catalog":
                    if i + 1 >= len(args):
                        raise ValueError("--catalog requires a file path")
                    i += 1
                    catalog = Path(args[i])
                elif a == "--json":
                    out_fmt = "json"
                elif a == "--sarif":
                    out_fmt = "sarif"
                elif a.startswith("-"):
                    raise ValueError(f"Unknown option: {a}")
                elif target is None:
                    target = Path(a)
                else:
                    raise ValueError(f"Unexpected positional argument: {a}")
                i += 1
            if target is None:
                raise ValueError("audit requires <nvram_dir|OVMF_VARS.fd>")
            report = audit_nvram(target, ref_dbx_path=ref_dbx, catalog_path=catalog)
            if out_fmt == "json":
                print(json.dumps(report, indent=2))
            elif out_fmt == "sarif":
                print(json.dumps(to_sarif(report), indent=2))
            else:
                _print_human(report)
            return 0

        if cmd == "diff":
            as_json = False
            fail_reg = False
            pos: list[str] = []
            for a in args:
                if a == "--json":
                    as_json = True
                elif a == "--fail-on-regression":
                    fail_reg = True
                elif a.startswith("-"):
                    raise ValueError(f"Unknown option: {a}")
                else:
                    pos.append(a)
            if len(pos) != 2:
                raise ValueError("diff requires <baseline.json> <current.json>")
            b_doc = json.loads(Path(pos[0]).read_text(encoding="utf-8"))
            c_doc = json.loads(Path(pos[1]).read_text(encoding="utf-8"))
            res = diff_audits(b_doc, c_doc)
            if as_json:
                print(json.dumps(res, indent=2))
            else:
                print(
                    f"[*] Audit Diff: score {res['baseline_score']} -> {res['current_score']} "
                    f"(delta={res['score_delta']:+d}, regressed={res['regressed']})"
                )
                print(f"    New findings      : {len(res['new_findings'])}")
                print(f"    Resolved findings : {len(res['resolved_findings'])}")
                print(f"    Changed databases : {', '.join(res['database_changes'].keys()) or 'none'}")
            return 1 if (fail_reg and res["regressed"]) else 0

        raise ValueError(f"Unknown subcommand: {cmd}")
    except Exception as exc:
        print(f"[-] nvram_audit.py ({cmd}): {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
