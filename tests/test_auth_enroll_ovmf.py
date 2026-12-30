"""Live OVMF enrollment of PK/KEK/db .auth packets (Setup Mode -> User Mode), fully isolated."""
from __future__ import annotations

import importlib.util
import os
import re
import shutil
import signal
import subprocess
from pathlib import Path

import pytest

from helpers import (
    REPO,
    find_efi_inc,
    find_shell_efi,
    have_cmd,
    isolated_env,
    make_fat_image,
    parse_auth2,
    run,
    run_ok,
    wait_for_serial_marker,
)

EFITOOLS_LIB = Path("/usr/lib/efitools/x86_64-linux-gnu")
SHELL_EFI = find_shell_efi() or Path("/usr/share/efi-shell-x64/shellx64.efi")
OVMF_SECBOOT = Path("/usr/share/OVMF/OVMF_CODE_4M.secboot.fd")
OVMF_VARS_EMPTY = Path("/usr/share/OVMF/OVMF_VARS_4M.fd")
BUILD_HELPER = REPO / "tests" / "efi" / "build_btt_authset.sh"
HELPER_SRC = REPO / "tests" / "efi" / "BttAuthSet.c"
STATIC_TIME = bytes.fromhex("EA070A04171E00000000000000000000")
PKCS7_GUID = bytes.fromhex("9dd2af4adf68ee498aa9347d375665a7")
GLOBAL_VARIABLE_GUID = bytes.fromhex("61dfe48bca93d211aa0d00e098032b8c")
IMAGE_SECURITY_GUID = bytes.fromhex("cbb219d73a3d9645a3bcdad00e67656f")
ATTR_REPLACE = bytes.fromhex("27000000")
WIN_CERT_REVISION = 0x0200
WIN_CERT_TYPE_EFI_GUID = 0x0EF1
SIGN_TS = "2026-10-04 23:30:00"
EFI_SECURITY_VIOLATION = 0x8000001A
EFI_ACCESS_DENIED = 0x8000000F

PHASE1_NSH = """@echo -off
echo BTT_SCRIPT_START
echo BTT_FIRST_BOOT
BttAuthSet.efi
echo BTT_SIGNED_HELLO
HelloSigned.efi
echo BTT_SIGNED_RC %lasterror%
echo BTT_PHASE1_DONE
reset -s
"""

PHASE2_NSH = """@echo -off
echo BTT_SCRIPT_START
echo BTT_SECOND_BOOT
BttAuthSet.efi
echo BTT_SIGNED_HELLO
HelloSigned.efi
echo BTT_SIGNED_RC %lasterror%
echo BTT_PHASE2_DONE
reset -s
"""

PHASE1_CMDS = """# Enroll db, KEK, then PK (PK last leaves Setup Mode).
SET db db.auth
SET KEK kek.auth
SET PK pk.auth
DUMP SetupMode
DUMP SecureBoot
DUMP PK
DUMP KEK
DUMP db
SET db db_tampered.auth
SET db db_wrong.auth
LOAD HelloSigned.efi
LOAD HelloUnsigned.efi
LOAD EFI/BOOT/BOOTX64.EFI
"""

PHASE2_CMDS = """DUMP SetupMode
DUMP SecureBoot
DUMP PK
DUMP KEK
DUMP db
LOAD HelloSigned.efi
LOAD HelloUnsigned.efi
LOAD EFI/BOOT/BOOTX64.EFI
"""


def _load_cms_mod():
    spec = importlib.util.spec_from_file_location(
        "cms_to_signed_data", str(REPO / "scripts" / "lib" / "cms_to_signed_data.py")
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def build_btt_helpers(dest_dir: Path) -> tuple[Path, Path]:
    dest_dir.mkdir(parents=True, exist_ok=True)
    authset = dest_dir / "BttAuthSet.efi"
    hello = dest_dir / "BttHello.efi"
    result = run(["bash", str(BUILD_HELPER), str(authset), str(hello)], capture_output=True)
    if result.returncode != 0:
        pytest.skip(
            "BttAuthSet.efi/BttHello.efi could not be built (gnu-efi/gcc missing): "
            + (result.stderr or "")
            + (result.stdout or "")
        )
    assert authset.is_file() and hello.is_file()
    return authset, hello


def _stack_ready() -> list[str]:
    missing = []
    for cmd in ("qemu-system-x86_64", "sign-efi-sig-list", "sbsign", "openssl", "gcc", "ld", "objcopy"):
        if not have_cmd(cmd):
            missing.append(cmd)
    if not (find_efi_inc() / "x86_64" / "efibind.h").is_file():
        missing.append("gnu-efi")
    if not OVMF_SECBOOT.is_file() or not OVMF_VARS_EMPTY.is_file():
        missing.append("OVMF 4M secboot + empty VARS")
    if find_shell_efi() is None:
        missing.append("shellx64.efi")
    return missing


def setup_lab_certs(env: dict[str, str], paths: dict[str, Path]) -> None:
    if not have_cmd("openssl"):
        pytest.skip("openssl not installed")
    run_ok([str(REPO / "setup_certs.sh")], env=env, capture_output=True)
    for name in ("PK.esl", "KEK.esl", "db.esl"):
        assert (paths["esp"] / name).is_file()


def cms_verify(auth_path: Path, var_name: str, cert: Path, tmp: Path) -> None:
    """Cryptographically verify an .auth packet's PKCS#7 signature against cert and TBS bytes."""
    parsed = parse_auth2(auth_path)
    cms_mod = _load_cms_mod()
    p7 = tmp / f"{auth_path.name}.{var_name}.p7s"
    tbs_path = tmp / f"{auth_path.name}.{var_name}.tbs"
    p7.write_bytes(cms_mod.wrap_content_info(parsed["pkcs7"]))
    guid = GLOBAL_VARIABLE_GUID if var_name in {"PK", "KEK"} else IMAGE_SECURITY_GUID
    tbs = var_name.encode("utf-16le") + guid + ATTR_REPLACE + parsed["efi_time"] + parsed["esl"]
    tbs_path.write_bytes(tbs)
    run_ok(
        [
            "openssl",
            "cms",
            "-verify",
            "-binary",
            "-inform",
            "DER",
            "-in",
            str(p7),
            "-content",
            str(tbs_path),
            "-certfile",
            str(cert),
            "-noverify",
            "-out",
            str(tmp / f"{auth_path.name}.{var_name}.verified"),
        ],
        capture_output=True,
    )


def produce_lab_auth(env: dict[str, str], paths: dict[str, Path]) -> dict[str, Path]:
    run_ok(
        [str(REPO / "generate_auth_update.sh"), str(paths["esp"] / "PK.esl"), "PK", "--static"],
        env=env,
        capture_output=True,
    )
    run_ok(
        [str(REPO / "generate_auth_update.sh"), str(paths["esp"] / "KEK.esl"), "KEK", "--static"],
        env=env,
        capture_output=True,
    )
    run_ok(
        [str(REPO / "sign_db_with_kek.sh"), str(paths["esp"] / "db.esl"), "db"],
        env=env,
        capture_output=True,
    )
    return {
        "PK": paths["esp"] / "update_target_PK.auth",
        "KEK": paths["esp"] / "update_target_KEK.auth",
        "db": paths["esp"] / "update_db_secured.auth",
    }


def produce_efitools_auth(paths: dict[str, Path]) -> dict[str, Path]:
    certs = paths["certs"]
    out = paths["ws"] / "efitools_auth"
    out.mkdir(exist_ok=True)
    mapping = {
        "PK": (certs / "PK.key", certs / "PK.crt", paths["esp"] / "PK.esl"),
        "KEK": (certs / "PK.key", certs / "PK.crt", paths["esp"] / "KEK.esl"),
        "db": (certs / "KEK.key", certs / "KEK.crt", paths["esp"] / "db.esl"),
    }
    res = {}
    for var, (key, crt, esl) in mapping.items():
        dest = out / f"{var}.auth"
        run_ok(
            ["sign-efi-sig-list", "-t", SIGN_TS, "-k", str(key), "-c", str(crt), var, str(esl), str(dest)],
            capture_output=True,
        )
        res[var] = dest
    return res


def sbsign_copy(src: Path, dest: Path, cert: Path, key: Path) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    run_ok(["sbsign", "--key", str(key), "--cert", str(cert), "--output", str(dest), str(src)], capture_output=True)
    return dest


def _tamper(auth: Path, dest: Path) -> Path:
    data = bytearray(auth.read_bytes())
    idx = min(80, len(data) - 1)
    data[idx] ^= 0xFF
    dest.write_bytes(bytes(data))
    return dest


def _wrong_key_db_auth(paths: dict[str, Path], dest: Path) -> Path:
    certs = paths["certs"]
    run_ok(
        [
            "sign-efi-sig-list",
            "-t",
            SIGN_TS,
            "-k",
            str(certs / "db.key"),
            "-c",
            str(certs / "db.crt"),
            "db",
            str(paths["esp"] / "db.esl"),
            str(dest),
        ],
        capture_output=True,
    )
    return dest


def build_enroll_fat(paths: dict[str, Path], dest: Path, auths: dict, helper: Path, hello: Path) -> Path:
    certs = paths["certs"]
    staged = dest.parent / "enroll_payloads"
    if staged.exists():
        shutil.rmtree(staged)
    staged.mkdir(parents=True)
    shell_signed = sbsign_copy(SHELL_EFI, staged / "BOOTX64.EFI", certs / "db.crt", certs / "db.key")
    helper_signed = sbsign_copy(helper, staged / "BttAuthSet.efi", certs / "db.crt", certs / "db.key")
    hello_signed = sbsign_copy(hello, staged / "HelloSigned.efi", certs / "db.crt", certs / "db.key")
    hello_unsigned = staged / "HelloUnsigned.efi"
    shutil.copy(hello, hello_unsigned)
    nsh = staged / "startup.nsh"
    nsh.write_text(PHASE1_NSH)
    cmds = staged / "cmds.txt"
    cmds.write_text(PHASE1_CMDS)
    tampered = _tamper(auths["db"], staged / "db_tampered.auth")
    wrong = _wrong_key_db_auth(paths, staged / "db_wrong.auth")
    files = {
        "EFI/BOOT/BOOTX64.EFI": shell_signed,
        "startup.nsh": nsh,
        "cmds.txt": cmds,
        "BttAuthSet.efi": helper_signed,
        "HelloSigned.efi": hello_signed,
        "HelloUnsigned.efi": hello_unsigned,
        "db.auth": auths["db"],
        "kek.auth": auths["KEK"],
        "pk.auth": auths["PK"],
        "db_tampered.auth": tampered,
        "db_wrong.auth": wrong,
    }
    if (EFITOOLS_LIB / "UpdateVars.efi").is_file():
        files["UpdateVars.efi"] = EFITOOLS_LIB / "UpdateVars.efi"
    return make_fat_image(dest, files, size_mb=16)


def _launch_02(env: dict[str, str], tmp_path: Path, fat: Path, *, reset_vars: bool, tag: str):
    serial = tmp_path / f"serial_{tag}.log"
    debugcon = tmp_path / f"debugcon_{tag}.log"
    qmp = tmp_path / f"qmp_{tag}.sock"
    stdout_log = tmp_path / f"qemu_{tag}.out"
    stderr_log = tmp_path / f"qemu_{tag}.err"
    cmd = [
        str(REPO / "run_qemu.sh"),
        "--empty-keys",
        "--smm",
        "--nographic",
        "--no-tpm",
        "--memory",
        "1024",
        "--smp",
        "1",
        "--serial-log",
        str(serial),
        "--debugcon",
        str(debugcon),
        "--qmp",
        str(qmp),
        "--extra-drive",
        str(fat),
        "--boot",
        "order=c",
    ]
    if reset_vars:
        cmd.append("--reset-vars")
    with stdout_log.open("w") as out, stderr_log.open("w") as err:
        proc = subprocess.Popen(cmd, cwd=str(REPO), env=env, stdout=out, stderr=err, start_new_session=True)
    return proc, serial, debugcon, qmp, stdout_log, stderr_log


def _stop(proc):
    if proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
            proc.wait(timeout=10)
        except Exception:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=5)
            except Exception:
                pass


def _assert_auth_header(path: Path, esl: Path):
    parsed = parse_auth2(path)
    assert parsed["efi_time"] == STATIC_TIME
    assert parsed["revision"] == WIN_CERT_REVISION
    assert parsed["cert_type"] == WIN_CERT_TYPE_EFI_GUID
    assert parsed["cert_guid"] == PKCS7_GUID
    assert parsed["dw_length"] == 24 + len(parsed["pkcs7"])
    assert parsed["esl"] == esl.read_bytes()


def test_lab_auth_matches_efitools_structure(tmp_path):
    if not have_cmd("sign-efi-sig-list", "openssl"):
        pytest.skip("sign-efi-sig-list/openssl not installed")
    env, paths = isolated_env(tmp_path)
    setup_lab_certs(env, paths)
    lab = produce_lab_auth(env, paths)
    efi = produce_efitools_auth(paths)
    for var in ("PK", "KEK", "db"):
        esl = paths["esp"] / f"{var}.esl"
        signer = paths["certs"] / ("PK.crt" if var in {"PK", "KEK"} else "KEK.crt")
        _assert_auth_header(lab[var], esl)
        _assert_auth_header(efi[var], esl)
        cms_verify(lab[var], var, signer, tmp_path)
        cms_verify(efi[var], var, signer, tmp_path)


def _status_code(st: int | None) -> int | None:
    return None if st is None else (st & 0x7FFFFFFFFFFFFFFF)


def _parse_start(text: str, filename: str) -> int | None:
    m = re.findall(rf"BTT_STATUS START {re.escape(filename)} 0x([0-9a-fA-F]+)", text)
    return int(m[-1], 16) if m else None


def _parse_status(text: str, var: str, filename: str) -> int | None:
    m = re.findall(rf"BTT_STATUS SET {re.escape(var)} {re.escape(filename)} 0x([0-9a-fA-F]+)", text)
    return int(m[-1], 16) if m else None


def _parse_load(text: str, filename: str) -> int | None:
    m = re.findall(rf"BTT_STATUS LOAD {re.escape(filename)} 0x([0-9a-fA-F]+)", text)
    return int(m[-1], 16) if m else None


def _parse_dump(text: str, var: str) -> tuple[int | None, str]:
    m = re.findall(rf"BTT_DUMP {re.escape(var)} size=([0-9a-fA-F]+) 0x([0-9a-fA-F]+) data=([0-9a-fA-F]*)", text)
    if not m:
        return None, ""
    _, st, data = m[-1]
    return int(st, 16), data


def _ascii(text: str) -> str:
    return "".join(ch if 32 <= ord(ch) < 127 or ch in "\n\r\t" else "." for ch in text)


def _assert_signed_unsigned_load(text: str, readable: str, label: str) -> None:
    signed_st = _parse_load(text, "HelloSigned.efi")
    unsigned_st = _parse_load(text, "HelloUnsigned.efi")
    signed_start = _parse_start(text, "HelloSigned.efi")
    unsigned_start = _parse_start(text, "HelloUnsigned.efi")
    rejected = {EFI_SECURITY_VIOLATION & 0x7FFFFFFF, EFI_ACCESS_DENIED & 0x7FFFFFFF}
    assert signed_st == 0, f"{label} signed Hello failed LoadImage: {signed_st}\n{readable[-4000:]}"
    assert _status_code(unsigned_st) in rejected, f"{label} unsigned Hello unexpected status: {unsigned_st}\n{readable[-4000:]}"
    assert signed_start == 0, f"{label} signed Hello failed StartImage: {signed_start}\n{readable[-4000:]}"
    assert unsigned_start is None
    assert "BTT_HELLO_OK" in text


def _run_enroll_pair(env: dict[str, str], paths: dict[str, Path], tmp_path: Path, auths: dict, label: str, helper: Path, hello: Path):
    fat = build_enroll_fat(paths, tmp_path / f"enroll_{label}.img", auths, helper, hello)
    proc, serial, _, _, out, err = _launch_02(env, tmp_path, fat, reset_vars=True, tag=f"{label}_p1")
    try:
        phase1 = wait_for_serial_marker(serial, "BTT_PHASE1_DONE", timeout=180, proc=proc)
        try:
            proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            pass
    finally:
        _stop(proc)
    readable = _ascii(phase1)
    assert "BTT_AUTHSET_DONE" in phase1, readable[-4000:] + "\nHOST:\n" + out.read_text(errors="replace") + err.read_text(errors="replace")
    assert _parse_status(phase1, "db", "db.auth") == 0
    assert _parse_status(phase1, "KEK", "kek.auth") == 0
    assert _parse_status(phase1, "PK", "pk.auth") == 0
    sm_st, sm_data = _parse_dump(phase1, "SetupMode")
    assert sm_st == 0 and sm_data.endswith("00")
    assert _parse_status(phase1, "db", "db_tampered.auth") not in (None, 0)
    assert _parse_status(phase1, "db", "db_wrong.auth") not in (None, 0)
    _assert_signed_unsigned_load(phase1, readable, "phase1")

    nsh2 = tmp_path / f"startup_{label}_p2.nsh"
    cmds2 = tmp_path / f"cmds_{label}_p2.txt"
    nsh2.write_text(PHASE2_NSH)
    cmds2.write_text(PHASE2_CMDS)
    run_ok(["mcopy", "-i", str(fat), "-D", "o", str(nsh2), "::startup.nsh"], capture_output=True)
    run_ok(["mcopy", "-i", str(fat), "-D", "o", str(cmds2), "::cmds.txt"], capture_output=True)

    proc2, serial2, _, _, _, _ = _launch_02(env, tmp_path, fat, reset_vars=False, tag=f"{label}_p2")
    try:
        phase2 = wait_for_serial_marker(serial2, "BTT_PHASE2_DONE", timeout=180, proc=proc2)
        try:
            proc2.wait(timeout=20)
        except subprocess.TimeoutExpired:
            pass
    finally:
        _stop(proc2)
    readable2 = _ascii(phase2)
    assert "BTT_SECOND_BOOT" in phase2
    sm_st2, sm_data2 = _parse_dump(phase2, "SetupMode")
    assert sm_st2 == 0 and sm_data2.endswith("00")
    _assert_signed_unsigned_load(phase2, readable2, "phase2")


@pytest.mark.skipif(bool(_stack_ready()), reason="missing: " + ", ".join(_stack_ready()) if _stack_ready() else "ok")
def test_enroll_lab_auth_in_ovmf(tmp_path):
    env, paths = isolated_env(tmp_path)
    setup_lab_certs(env, paths)
    helper, hello = build_btt_helpers(tmp_path / "efi_helpers")
    auths = produce_lab_auth(env, paths)
    _run_enroll_pair(env, paths, tmp_path, auths, "lab", helper, hello)


@pytest.mark.skipif(bool(_stack_ready()), reason="missing: " + ", ".join(_stack_ready()) if _stack_ready() else "ok")
def test_enroll_efitools_auth_in_ovmf(tmp_path):
    env, paths = isolated_env(tmp_path)
    setup_lab_certs(env, paths)
    helper, hello = build_btt_helpers(tmp_path / "efi_helpers")
    auths = produce_efitools_auth(paths)
    # efitools < 1.9.2 (e.g. Ubuntu 20.04's 1.8.1) writes ContentInfo-wrapped PKCS#7
    # instead of UEFI Spec bare SignedData, which EDK2/OVMF rejects on PK enrollment.
    cms_mod = _load_cms_mod()
    pk_p7 = parse_auth2(auths["PK"])["pkcs7"]
    if cms_mod.to_signed_data(pk_p7) != pk_p7:
        pytest.skip(
            "host sign-efi-sig-list (efitools < 1.9.2) emits ContentInfo-wrapped PKCS#7 "
            "instead of UEFI bare SignedData; lab OpenSSL path tested by test_enroll_lab_auth_in_ovmf"
        )
    _run_enroll_pair(env, paths, tmp_path, auths, "efitools", helper, hello)
