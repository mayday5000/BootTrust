"""Live OVMF tests for offline VARS enrollment (17), dbx Authenticode hash revocation
via Append (0x67), anti-replay rollback rejection, and interactive execution of the
EDK2-compiled SecureManagerApp.efi and SignatureParserApp.efi applications."""
from __future__ import annotations

import json
import os
import re
import select
import shutil
import signal
import subprocess
import time
from pathlib import Path

import pytest

from helpers import (
    REPO,
    find_efi_inc,
    find_shell_efi,
    have_cmd,
    isolated_env,
    make_fat_image,
    run_ok,
    wait_for_serial_marker,
)

OVMF_SECBOOT = Path("/usr/share/OVMF/OVMF_CODE_4M.secboot.fd")
OVMF_VARS_EMPTY = Path("/usr/share/OVMF/OVMF_VARS_4M.fd")
BUILD_HELPER = REPO / "tests" / "efi" / "build_btt_authset.sh"
EFI_SECURITY_VIOLATION = 0x8000001A
EFI_ACCESS_DENIED = 0x8000000F


def _ovmf_stack_missing(*, need_gnu_efi: bool = True, extra_cmds: tuple[str, ...] = ()) -> list[str]:
    missing = []
    for cmd in ("qemu-system-x86_64", "sbsign", "openssl", "mkfs.vfat", "mcopy", "mmd", *extra_cmds):
        if not have_cmd(cmd):
            missing.append(cmd)
    if need_gnu_efi:
        for cmd in ("gcc", "ld", "objcopy"):
            if not have_cmd(cmd):
                missing.append(cmd)
        if not (find_efi_inc() / "x86_64" / "efibind.h").is_file():
            missing.append("gnu-efi")
    if not OVMF_SECBOOT.is_file() or not OVMF_VARS_EMPTY.is_file():
        missing.append("OVMF 4M secboot + empty VARS")
    if find_shell_efi() is None:
        missing.append("shellx64.efi")
    return missing


def _find_edk2_apps() -> tuple[Path, Path] | None:
    for base in (REPO / "uefi" / "build", REPO / "release" / "uefi"):
        sm = base / "SecureManagerApp.efi"
        sp = base / "SignatureParserApp.efi"
        if sm.is_file() and sp.is_file():
            return sm, sp
    return None


def _build_helpers(dest_dir: Path) -> tuple[Path, Path]:
    dest_dir.mkdir(parents=True, exist_ok=True)
    authset = dest_dir / "BttAuthSet.efi"
    hello = dest_dir / "BttHello.efi"
    run_ok(["bash", str(BUILD_HELPER), str(authset), str(hello)], capture_output=True)
    return authset, hello


def _sbsign(src: Path, dst: Path, cert: Path, key: Path) -> Path:
    dst.parent.mkdir(parents=True, exist_ok=True)
    run_ok(["sbsign", "--key", str(key), "--cert", str(cert), "--output", str(dst), str(src)], capture_output=True)
    return dst


def _stop(proc: subprocess.Popen) -> None:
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


def _status_code(st: int | None) -> int | None:
    return None if st is None else (st & 0x7FFFFFFFFFFFFFFF)


def _parse_op(text: str, op: str, var: str, filename: str) -> list[int]:
    matches = re.findall(
        rf"BTT_STATUS {re.escape(op)} {re.escape(var)} {re.escape(filename)} 0x([0-9a-fA-F]+)",
        text,
    )
    return [int(m, 16) for m in matches]


def _parse_loads(text: str, filename: str) -> list[int]:
    matches = re.findall(rf"BTT_STATUS LOAD {re.escape(filename)} 0x([0-9a-fA-F]+)", text)
    return [int(m, 16) for m in matches]


def _parse_dump(text: str, var: str) -> tuple[int | None, str]:
    m = re.findall(rf"BTT_DUMP {re.escape(var)} size=([0-9a-fA-F]+) 0x([0-9a-fA-F]+) data=([0-9a-fA-F]*)", text)
    if not m:
        return None, ""
    _, st, data = m[-1]
    return int(st, 16), data


def _strip_ansi(text: str) -> str:
    return re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", text)


def _launch_02_serial_log(env: dict[str, str], tmp_path: Path, fat: Path, *, reset_vars: bool, tag: str):
    serial = tmp_path / f"serial_{tag}.log"
    debugcon = tmp_path / f"debugcon_{tag}.log"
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
        "--extra-drive",
        str(fat),
        "--boot",
        "order=c",
    ]
    if reset_vars:
        cmd.append("--reset-vars")
    with stdout_log.open("w") as out, stderr_log.open("w") as err:
        proc = subprocess.Popen(cmd, cwd=str(REPO), env=env, stdout=out, stderr=err, start_new_session=True)
    return proc, serial, stdout_log, stderr_log


def _read_until(fd: int, buf: bytearray, needle: str, timeout: float, proc: subprocess.Popen) -> str:
    deadline = time.time() + timeout
    while time.time() < deadline:
        cleaned = _strip_ansi(buf.decode("utf-8", errors="replace"))
        if needle in cleaned:
            return cleaned
        if proc.poll() is not None:
            # Drain any remaining bytes.
            while True:
                r, _, _ = select.select([fd], [], [], 0.05)
                if not r:
                    break
                chunk = os.read(fd, 4096)
                if not chunk:
                    break
                buf.extend(chunk)
            cleaned = _strip_ansi(buf.decode("utf-8", errors="replace"))
            if needle in cleaned:
                return cleaned
            break
        r, _, _ = select.select([fd], [], [], 0.2)
        if r:
            chunk = os.read(fd, 4096)
            if chunk:
                buf.extend(chunk)
    cleaned = _strip_ansi(buf.decode("utf-8", errors="replace"))
    raise AssertionError(f"timed out waiting for {needle!r}; last 3000 chars:\n{cleaned[-3000:]}")


@pytest.mark.skipif(
    bool(_ovmf_stack_missing(need_gnu_efi=True)),
    reason="missing: " + ", ".join(_ovmf_stack_missing(need_gnu_efi=True)),
)
def test_offline_enroll_17_enforces_secure_boot_in_ovmf(tmp_path):
    """enroll_ovmf_vars.sh enrolls PK/KEK/db without PK.key; OVMF boots directly into User Mode."""
    env, paths = isolated_env(tmp_path)
    run_ok([str(REPO / "setup_certs.sh")], env=env, capture_output=True)

    # Delete PK.key to prove offline OEM-style enrollment needs zero private PK key.
    (paths["certs"] / "PK.key").unlink()

    run_ok(
        [str(REPO / "enroll_ovmf_vars.sh"), "--from-dir", str(paths["esp"]), "--reset-vars"],
        env=env,
        capture_output=True,
    )
    vars_json = run_ok(
        [str(REPO / "verify_signatures.sh"), "vars-timestamps", str(paths["ovmf"] / "VARS.fd"), "--json"],
        env=env,
        capture_output=True,
    )
    enrolled = {e["name"]: e for e in json.loads(vars_json.stdout)}
    assert {"PK", "KEK", "db", "SecureBootEnable", "CustomMode"} <= set(enrolled.keys())
    assert enrolled["PK"]["timestamp"] == "2026-10-04 23:30:00 UTC"

    helper, hello = _build_helpers(tmp_path / "helpers")
    shell_efi = find_shell_efi()
    assert shell_efi is not None
    certs = paths["certs"]
    staged = tmp_path / "staged"
    staged.mkdir()
    shell_signed = _sbsign(shell_efi, staged / "BOOTX64.EFI", certs / "db.crt", certs / "db.key")
    helper_signed = _sbsign(helper, staged / "BttAuthSet.efi", certs / "db.crt", certs / "db.key")
    hello_signed = _sbsign(hello, staged / "HelloSigned.efi", certs / "db.crt", certs / "db.key")
    hello_unsigned = staged / "HelloUnsigned.efi"
    shutil.copy(hello, hello_unsigned)

    nsh = staged / "startup.nsh"
    nsh.write_text("@echo -off\nBttAuthSet.efi\necho BTT_OFFLINE_DONE\nreset -s\n")
    cmds = staged / "cmds.txt"
    cmds.write_text(
        "DUMP SetupMode\n"
        "DUMP SecureBoot\n"
        "DUMP PK\n"
        "DUMP KEK\n"
        "DUMP db\n"
        "LOAD HelloSigned.efi\n"
        "LOAD HelloUnsigned.efi\n"
    )
    fat = make_fat_image(
        tmp_path / "offline.img",
        {
            "EFI/BOOT/BOOTX64.EFI": shell_signed,
            "startup.nsh": nsh,
            "cmds.txt": cmds,
            "BttAuthSet.efi": helper_signed,
            "HelloSigned.efi": hello_signed,
            "HelloUnsigned.efi": hello_unsigned,
        },
        size_mb=16,
    )

    proc, serial, _, _ = _launch_02_serial_log(env, tmp_path, fat, reset_vars=False, tag="offline17")
    try:
        text = wait_for_serial_marker(serial, "BTT_OFFLINE_DONE", timeout=120, proc=proc)
    finally:
        _stop(proc)

    sm_st, sm_data = _parse_dump(text, "SetupMode")
    sb_st, sb_data = _parse_dump(text, "SecureBoot")
    assert sm_st == 0 and sm_data.endswith("00"), f"expected User Mode (SetupMode=00):\n{text[-2000:]}"
    assert sb_st == 0 and sb_data.endswith("01"), f"expected SecureBoot=01:\n{text[-2000:]}"
    assert _parse_loads(text, "HelloSigned.efi") == [0]
    assert "BTT_HELLO_OK" in text
    rejected = {EFI_SECURITY_VIOLATION & 0x7FFFFFFF, EFI_ACCESS_DENIED & 0x7FFFFFFF}
    unsigned_loads = _parse_loads(text, "HelloUnsigned.efi")
    assert unsigned_loads and _status_code(unsigned_loads[0]) in rejected


@pytest.mark.skipif(
    bool(_ovmf_stack_missing(need_gnu_efi=True)),
    reason="missing: " + ", ".join(_ovmf_stack_missing(need_gnu_efi=True)),
)
def test_dbx_append_revocation_and_timestamp_rollback_in_ovmf(tmp_path):
    """Live OVMF test: Append (0x67) PE Authenticode hash to dbx blocks a db-signed binary,
    and an older-timestamp db .auth is rejected by firmware anti-replay."""
    env, paths = isolated_env(tmp_path)
    run_ok([str(REPO / "setup_certs.sh")], env=env, capture_output=True)
    run_ok(
        [str(REPO / "enroll_ovmf_vars.sh"), "--from-dir", str(paths["esp"]), "--reset-vars"],
        env=env,
        capture_output=True,
    )

    helper, hello = _build_helpers(tmp_path / "helpers")
    shell_efi = find_shell_efi()
    assert shell_efi is not None
    certs = paths["certs"]
    staged = tmp_path / "staged"
    staged.mkdir()
    shell_signed = _sbsign(shell_efi, staged / "BOOTX64.EFI", certs / "db.crt", certs / "db.key")
    helper_signed = _sbsign(helper, staged / "BttAuthSet.efi", certs / "db.crt", certs / "db.key")
    hello_signed = _sbsign(hello, staged / "HelloSigned.efi", certs / "db.crt", certs / "db.key")

    # 1. Build KEK-signed Append (0x67) dbx update containing PE Authenticode SHA-256 of HelloSigned.efi.
    dbx_revoke = staged / "dbx_revoke.auth"
    run_ok(
        [
            str(REPO / "generate_auth_update.sh"),
            str(hello_signed),
            "dbx",
            "--append",
            "--dynamic",
            "--out",
            str(dbx_revoke),
        ],
        env=env,
        capture_output=True,
    )
    # 2. Build a strictly newer db Replace update (dynamic) and an older rollback update (static 2026-10-04).
    db_newer = staged / "db_newer.auth"
    db_rollback = staged / "db_rollback.auth"
    run_ok(
        [
            str(REPO / "generate_auth_update.sh"),
            str(paths["esp"] / "db.esl"),
            "db",
            "--dynamic",
            "+120",
            "--out",
            str(db_newer),
        ],
        env=env,
        capture_output=True,
    )
    run_ok(
        [
            str(REPO / "generate_auth_update.sh"),
            str(paths["esp"] / "db.esl"),
            "db",
            "--static",
            "--out",
            str(db_rollback),
        ],
        env=env,
        capture_output=True,
    )

    nsh = staged / "startup.nsh"
    nsh.write_text("@echo -off\nBttAuthSet.efi\necho BTT_DBX_DONE\nreset -s\n")
    cmds = staged / "cmds.txt"
    cmds.write_text(
        "DUMP SecureBoot\n"
        "LOAD HelloSigned.efi\n"
        "APPEND dbx dbx_revoke.auth\n"
        "DUMP dbx\n"
        "LOAD HelloSigned.efi\n"
        "SET db db_newer.auth\n"
        "SET db db_rollback.auth\n"
    )
    fat = make_fat_image(
        tmp_path / "dbx_test.img",
        {
            "EFI/BOOT/BOOTX64.EFI": shell_signed,
            "startup.nsh": nsh,
            "cmds.txt": cmds,
            "BttAuthSet.efi": helper_signed,
            "HelloSigned.efi": hello_signed,
            "dbx_revoke.auth": dbx_revoke,
            "db_newer.auth": db_newer,
            "db_rollback.auth": db_rollback,
        },
        size_mb=16,
    )

    proc, serial, _, _ = _launch_02_serial_log(env, tmp_path, fat, reset_vars=False, tag="dbx_rev")
    try:
        text = wait_for_serial_marker(serial, "BTT_DBX_DONE", timeout=120, proc=proc)
    finally:
        _stop(proc)

    rejected = {EFI_SECURITY_VIOLATION & 0x7FFFFFFF, EFI_ACCESS_DENIED & 0x7FFFFFFF}
    # HelloSigned.efi was allowed BEFORE dbx append and BLOCKED AFTER dbx append.
    loads = _parse_loads(text, "HelloSigned.efi")
    assert len(loads) == 2, f"expected 2 LoadImage attempts:\n{text[-2500:]}"
    assert loads[0] == 0, f"pre-revocation LoadImage should succeed, got {hex(loads[0])}"
    assert _status_code(loads[1]) in rejected, f"post-revocation LoadImage must be blocked, got {hex(loads[1])}"

    # dbx append succeeded, newer db replace succeeded, older db rollback was rejected!
    assert _parse_op(text, "APPEND", "dbx", "dbx_revoke.auth") == [0]
    assert _parse_op(text, "SET", "db", "db_newer.auth") == [0]
    rollback_rc = _parse_op(text, "SET", "db", "db_rollback.auth")
    assert rollback_rc and _status_code(rollback_rc[0]) in rejected, (
        f"timestamp rollback must be rejected, got {rollback_rc}:\n{text[-2500:]}"
    )


@pytest.mark.skipif(
    bool(_ovmf_stack_missing(need_gnu_efi=False)) or _find_edk2_apps() is None,
    reason="OVMF/Shell.efi or built EDK2 UEFI apps (SecureManagerApp.efi / SignatureParserApp.efi) missing",
)
def test_edk2_uefi_apps_live_interactive_in_ovmf(tmp_path):
    """Boot real EDK2-compiled SignatureParserApp.efi and SecureManagerApp.efi inside OVMF,
    drive their interactive menus over serial (Setup Mode .esl enrollment + PK .auth lock ->
    User Mode), then reboot in User Mode with db-signed copies of both apps."""
    apps = _find_edk2_apps()
    assert apps is not None
    secure_mgr_src, sig_parser_src = apps
    shell_efi = find_shell_efi()
    assert shell_efi is not None

    env, paths = isolated_env(tmp_path)
    run_ok([str(REPO / "setup_certs.sh")], env=env, capture_output=True)
    run_ok(
        [str(REPO / "generate_auth_update.sh"), str(paths["esp"] / "PK.esl"), "PK", "--static"],
        env=env,
        capture_output=True,
    )

    certs = paths["certs"]
    staged = tmp_path / "staged"
    staged.mkdir()
    shell_signed = _sbsign(shell_efi, staged / "BOOTX64.EFI", certs / "db.crt", certs / "db.key")
    sm_signed = _sbsign(secure_mgr_src, staged / "SecureManagerApp.efi", certs / "db.crt", certs / "db.key")
    sp_signed = _sbsign(sig_parser_src, staged / "SignatureParserApp.efi", certs / "db.crt", certs / "db.key")

    # Phase 1: Setup Mode — run SignatureParserApp.efi then SecureManagerApp.efi interactively.
    nsh1 = staged / "startup.nsh"
    nsh1.write_text(
        "@echo -off\n"
        "echo BTT_APPS_P1_START\n"
        "SignatureParserApp.efi\n"
        "echo BTT_SP_DONE\n"
        "SecureManagerApp.efi\n"
        "echo BTT_SM_DONE\n"
        "reset -s\n"
    )
    fat = make_fat_image(
        tmp_path / "uefi_apps.img",
        {
            "EFI/BOOT/BOOTX64.EFI": shell_signed,
            "startup.nsh": nsh1,
            "SecureManagerApp.efi": sm_signed,
            "SignatureParserApp.efi": sp_signed,
            "db.esl": paths["esp"] / "db.esl",
            "update_target_PK.auth": paths["esp"] / "update_target_PK.auth",
        },
        size_mb=16,
    )

    cmd1 = [
        str(REPO / "run_qemu.sh"),
        "--empty-keys",
        "--reset-vars",
        "--smm",
        "--nographic",
        "--no-tpm",
        "--memory",
        "1024",
        "--smp",
        "1",
        "--extra-drive",
        str(fat),
        "--boot",
        "order=c",
    ]
    proc = subprocess.Popen(
        cmd1,
        cwd=str(REPO),
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    assert proc.stdin is not None and proc.stdout is not None
    buf = bytearray()
    fd = proc.stdout.fileno()
    try:
        # 1. SignatureParserApp: diagram -> file picker -> inspect first file (.esl or .auth) -> exit.
        out = _read_until(fd, buf, "Press any key to open file picker", 90, proc)
        assert "UEFI SECURE BOOT IMAGE LOADER ENFORCEMENT GATES" in out
        proc.stdin.write(b"\r")
        proc.stdin.flush()

        _read_until(fd, buf, "SignatureParserApp File Selection", 30, proc)
        proc.stdin.write(b"\r")
        proc.stdin.flush()

        out = _read_until(fd, buf, "Press any key to return to the UEFI Shell", 30, proc)
        assert "EFI_CERT_X509" in out and "Owner GUID:" in out, out[-2000:]
        proc.stdin.write(b"\r")
        proc.stdin.flush()

        # 2. SecureManagerApp: verify Setup Mode, enroll db.esl via [1] (empty Auth2),
        #    then enroll update_target_PK.auth via [2] to lock User Mode, then quit.
        out = _read_until(fd, buf, "Select operation:", 30, proc)
        assert "BootTrust Toolkit SecureManagerApp" in out
        assert "SetupMode = 1 (SETUP MODE)" in out

        # Option [1]: Enroll db.esl into db in Setup Mode.
        proc.stdin.write(b"1")
        proc.stdin.flush()
        _read_until(fd, buf, "Select .esl File for Setup Mode Enrollment", 30, proc)
        proc.stdin.write(b"\r")
        proc.stdin.flush()
        _read_until(fd, buf, "Select destination variable:", 30, proc)
        proc.stdin.write(b"d")
        proc.stdin.flush()
        out = _read_until(fd, buf, "Press any key to return to main menu", 30, proc)
        assert "[+] Enrolled db (" in out, out[-2000:]
        proc.stdin.write(b"\r")
        proc.stdin.flush()

        # Verify db now shows 1 entry on refresh, then Option [2] to enroll PK.auth.
        out = _read_until(fd, buf, "1 list(s), 1 entry(ies)  (Authorized Signature DB)", 30, proc)
        _read_until(fd, buf, "Select operation:", 15, proc)
        proc.stdin.write(b"2")
        proc.stdin.flush()
        _read_until(fd, buf, "Select Signed .auth Packet", 30, proc)
        proc.stdin.write(b"\r")
        proc.stdin.flush()
        _read_until(fd, buf, "Select destination variable:", 30, proc)
        proc.stdin.write(b"p")
        proc.stdin.flush()
        out = _read_until(fd, buf, "Authenticated update applied to PK", 30, proc)
        assert "[+] Authenticated update applied to PK" in out
        _read_until(fd, buf, "Press any key to return to main menu", 15, proc)
        proc.stdin.write(b"\r")
        proc.stdin.flush()

        # Confirm SetupMode transitioned to 0 (USER MODE), then quit with 'q'.
        _read_until(fd, buf, "SetupMode = 0 (USER MODE)", 30, proc)
        _read_until(fd, buf, "Select operation:", 15, proc)
        proc.stdin.write(b"q")
        proc.stdin.flush()
        _read_until(fd, buf, "BTT_SM_DONE", 30, proc)
    finally:
        _stop(proc)

    # Phase 2: Reboot with persisted User Mode NVRAM (SecureBoot=1) and launch db-signed SecureManagerApp.efi.
    nsh2 = tmp_path / "startup_p2.nsh"
    nsh2.write_text(
        "@echo -off\n"
        "echo BTT_APPS_P2_START\n"
        "SecureManagerApp.efi\n"
        "echo BTT_APPS_P2_DONE\n"
        "reset -s\n"
    )
    run_ok(["mcopy", "-i", str(fat), "-D", "o", str(nsh2), "::startup.nsh"], capture_output=True)

    cmd2 = [a for a in cmd1 if a != "--reset-vars"]
    proc2 = subprocess.Popen(
        cmd2,
        cwd=str(REPO),
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    assert proc2.stdin is not None and proc2.stdout is not None
    buf2 = bytearray()
    fd2 = proc2.stdout.fileno()
    try:
        out2 = _read_until(fd2, buf2, "Select operation:", 90, proc2)
        assert "SecureBoot = 1 (ENABLED) | SetupMode = 0 (USER MODE)" in out2, out2[-2000:]
        proc2.stdin.write(b"q")
        proc2.stdin.flush()
        _read_until(fd2, buf2, "BTT_APPS_P2_DONE", 30, proc2)
    finally:
        _stop(proc2)


_CUSTOM_ISO_EXTRA_CMDS = ("xorriso", "pesign", "certutil", "pk12util", "sbattach", "sbverify")


@pytest.mark.skipif(
    bool(_ovmf_stack_missing(need_gnu_efi=True, extra_cmds=_CUSTOM_ISO_EXTRA_CMDS)),
    reason="missing: " + ", ".join(_ovmf_stack_missing(need_gnu_efi=True, extra_cmds=_CUSTOM_ISO_EXTRA_CMDS)),
)
def test_custom_key_iso_secure_boot_enforcement_in_ovmf(tmp_path):
    """End-to-end custom-key ISO lab in live OVMF User Mode (SecureBoot=1):
    1. Build a 'vanilla' El Torito UEFI ISO signed by an untrusted external CA.
    2. Strip the foreign signature & re-sign with the lab db key (05), rebuild ISO (11).
    3. Enroll ONLY custom lab PK/KEK/db into OVMF NVRAM (17).
    4. Negative: booting the foreign-signed vanilla ISO via 12 is blocked (Security Violation).
    5. Positive: booting the custom-signed patched ISO via 12 succeeds under SecureBoot=1."""
    env, paths = isolated_env(tmp_path)
    run_ok([str(REPO / "setup_certs.sh")], env=env, capture_output=True)

    # Create an unrelated foreign vendor CA (simulating stock OEM/Microsoft-signed ISO).
    foreign_dir = tmp_path / "foreign"
    foreign_dir.mkdir()
    foreign_key = foreign_dir / "vendor.key"
    foreign_crt = foreign_dir / "vendor.crt"
    run_ok(
        [
            "openssl",
            "req",
            "-new",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-sha256",
            "-days",
            "365",
            "-keyout",
            str(foreign_key),
            "-out",
            str(foreign_crt),
            "-subj",
            "/CN=Untrusted External Vendor CA/",
        ],
        capture_output=True,
    )

    shell_efi = find_shell_efi()
    assert shell_efi is not None
    helper, _ = _build_helpers(tmp_path / "helpers")
    certs = paths["certs"]
    helper_signed = _sbsign(helper, tmp_path / "BttAuthSet.efi", certs / "db.crt", certs / "db.key")

    iso_tree = tmp_path / "iso_tree"
    (iso_tree / "efi" / "boot").mkdir(parents=True)
    (iso_tree / "efi" / "microsoft" / "boot").mkdir(parents=True)
    (iso_tree / "boot").mkdir(parents=True)
    (iso_tree / "sources").mkdir(parents=True)

    foreign_boot = _sbsign(shell_efi, iso_tree / "efi" / "boot" / "bootx64.efi", foreign_crt, foreign_key)
    shutil.copy(foreign_boot, iso_tree / "efi" / "microsoft" / "boot" / "cdboot.efi")
    (iso_tree / "sources" / "boot.wim").write_bytes(b"WIM\x00placeholder")
    (iso_tree / "boot" / "etfsboot.com").write_bytes(b"\x00" * 4096)

    nsh = tmp_path / "startup.nsh"
    nsh.write_text(
        "@echo -off\n"
        "echo BTT_CUSTOM_ISO_BOOTED_UNDER_SECURE_BOOT\n"
        "BttAuthSet.efi\n"
        "echo BTT_CUSTOM_ISO_DONE\n"
        "reset -s\n"
    )
    cmds = tmp_path / "cmds.txt"
    cmds.write_text("DUMP SetupMode\nDUMP SecureBoot\nDUMP PK\nDUMP KEK\nDUMP db\n")

    make_fat_image(
        iso_tree / "efi" / "microsoft" / "boot" / "efisys_noprompt.bin",
        {
            "EFI/BOOT/BOOTX64.EFI": foreign_boot,
            "startup.nsh": nsh,
            "cmds.txt": cmds,
            "BttAuthSet.efi": helper_signed,
        },
        size_mb=4,
    )

    vanilla_iso = tmp_path / "vanilla_foreign.iso"
    run_ok(
        [
            "xorriso",
            "-as",
            "mkisofs",
            "-iso-level",
            "3",
            "-J",
            "-R",
            "-V",
            "VANILLA_ISO",
            "-e",
            "efi/microsoft/boot/efisys_noprompt.bin",
            "-no-emul-boot",
            "-isohybrid-gpt-basdat",
            "-o",
            str(vanilla_iso),
            str(iso_tree),
        ],
        capture_output=True,
    )

    # Strip foreign signature and re-sign with lab db key (05), then rebuild ISO (11).
    res05 = run_ok([str(REPO / "sign_custom_winboot.sh"), str(foreign_boot)], env=env, capture_output=True)
    assert "Signatures stripped: 1" in res05.stdout
    signed_boot = paths["esp"] / "winboot_signed.efi"
    run_ok(["sbverify", "--cert", str(certs / "db.crt"), str(signed_boot)], capture_output=True)

    patched_iso = tmp_path / "patched_custom.iso"
    run_ok(
        [
            str(REPO / "extract_and_patch_iso.sh"),
            "--iso",
            str(vanilla_iso),
            "--signed-efi",
            str(signed_boot),
            "--output",
            str(patched_iso),
            "--efi-eltorito",
            "noprompt",
            "--all",
            "--force",
        ],
        env=env,
        capture_output=True,
    )

    # Enroll ONLY custom lab PK/KEK/db into OVMF NVRAM (17) -> User Mode + SecureBoot=1.
    run_ok(
        [str(REPO / "enroll_ovmf_vars.sh"), "--from-dir", str(paths["esp"]), "--reset-vars"],
        env=env,
        capture_output=True,
    )

    disk = tmp_path / "lab_disk.qcow2"
    tpm_flag = "--tpm" if have_cmd("swtpm", "swtpm_setup") else "--no-tpm"

    def _boot_iso(iso_path: Path, tag: str, marker: str, timeout_s: float) -> str:
        serial = tmp_path / f"serial_{tag}.log"
        debugcon = tmp_path / f"debugcon_{tag}.log"
        cmd = [
            str(REPO / "run_patched_iso_qemu.sh"),
            str(iso_path),
            "--disk",
            str(disk),
            "--memory",
            "512",
            "--smp",
            "1",
            tpm_flag,
            "--no-nested",
            "--nographic",
            "--serial-log",
            str(serial),
            "--debugcon",
            str(debugcon),
            "--boot",
            "order=d",
        ]
        with (tmp_path / f"qemu_{tag}.out").open("w") as out, (tmp_path / f"qemu_{tag}.err").open("w") as err:
            proc = subprocess.Popen(cmd, cwd=str(REPO), env=env, stdout=out, stderr=err, start_new_session=True)
        try:
            return wait_for_serial_marker(serial, marker, timeout=timeout_s, proc=proc)
        finally:
            _stop(proc)

    # Negative: foreign-signed vanilla ISO MUST be rejected by OVMF with Security Violation.
    neg_text = _strip_ansi(_boot_iso(vanilla_iso, "vanilla_neg", "Security Violation", 60))
    assert "Security Violation" in neg_text, neg_text[-2000:]
    assert "BTT_CUSTOM_ISO_BOOTED_UNDER_SECURE_BOOT" not in neg_text

    # Positive: custom lab db-signed patched ISO MUST boot directly under SecureBoot=1.
    pos_text = _strip_ansi(_boot_iso(patched_iso, "patched_pos", "BTT_CUSTOM_ISO_DONE", 120))
    assert "BTT_CUSTOM_ISO_BOOTED_UNDER_SECURE_BOOT" in pos_text, pos_text[-2000:]
    sm_st, sm_data = _parse_dump(pos_text, "SetupMode")
    sb_st, sb_data = _parse_dump(pos_text, "SecureBoot")
    pk_st, _ = _parse_dump(pos_text, "PK")
    kek_st, _ = _parse_dump(pos_text, "KEK")
    db_st, _ = _parse_dump(pos_text, "db")
    assert sm_st == 0 and sm_data.endswith("00"), pos_text[-2000:]
    assert sb_st == 0 and sb_data.endswith("01"), pos_text[-2000:]
    assert pk_st == 0 and kek_st == 0 and db_st == 0, pos_text[-2000:]
