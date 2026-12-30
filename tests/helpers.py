"""Shared paths, isolated workspace helpers, and subprocess utilities for pytest."""
from __future__ import annotations

import os
import subprocess
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PROFILES = REPO / "profiles"
SCRIPTS = REPO / "scripts"

# mkfs.vfat lives in /usr/sbin on Debian/Ubuntu.
os.environ["PATH"] = "/usr/local/bin:/usr/sbin:/sbin:" + os.environ.get("PATH", "")


def isolated_env(tmp_path: Path, extra: dict[str, str] | None = None) -> tuple[dict[str, str], dict[str, Path]]:
    """Build an isolated environment inside tmp_path so tests never mutate REPO/workspace."""
    ws = tmp_path / "workspace"
    iso_dir = tmp_path / "tmp_iso_extract"
    state_dir = tmp_path / "tmp_iso_state"
    wim_mount = tmp_path / "tmp_wim_mount"
    env = os.environ.copy()
    env.update(
        {
            "BTT_WORKSPACE": str(ws),
            "BTT_ISO_DIR": str(iso_dir),
            "BTT_STATE_DIR": str(state_dir),
            "BTT_WIM_MOUNT": str(wim_mount),
        }
    )
    if extra:
        env.update(extra)
    paths = {
        "ws": ws,
        "certs": ws / "certs",
        "esp": ws / "esp",
        "images": ws / "images",
        "win32": ws / "win32",
        "ovmf": ws / "ovmf",
        "tpm": ws / "tpm",
        "logs": ws / "logs",
        "iso_dir": iso_dir,
        "state_dir": state_dir,
        "wim_mount": wim_mount,
    }
    return env, paths


def run(cmd, **kwargs):
    kwargs.setdefault("cwd", REPO)
    kwargs.setdefault("text", True)
    if isinstance(cmd, (list, tuple)) and cmd:
        first = str(cmd[0])
        if first.endswith(".sh") and Path(first).is_file():
            cmd = ["bash", *cmd]
    return subprocess.run(cmd, **kwargs)


def run_ok(cmd, **kwargs):
    result = run(cmd, **kwargs)
    if result.returncode != 0:
        raise AssertionError(
            f"command failed ({result.returncode}): {cmd}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return result


def have_cmd(*names: str) -> bool:
    from shutil import which

    return all(which(n) for n in names)


def find_shell_efi() -> Path | None:
    """Locate an x64 UEFI Shell binary across env override and distro paths."""
    override = os.environ.get("BTT_SHELL_EFI")
    candidates = [Path(override)] if override else []
    candidates.extend(
        [
            Path("/usr/share/efi-shell-x64/shellx64.efi"),
            Path("/usr/share/edk2/ovmf/Shell.efi"),
            Path("/usr/share/edk2-shell/x64/Shell.efi"),
            Path("/usr/share/ovmf/Shell.efi"),
        ]
    )
    for path in candidates:
        if path.is_file():
            return path
    return None


def find_efi_inc() -> Path:
    """Return the gnu-efi include root (honoring EFI_INC)."""
    return Path(os.environ.get("EFI_INC", "/usr/include/efi"))


def find_ovmf() -> tuple[Path | None, Path | None]:
    """Locate a host OVMF CODE and VARS firmware pair."""
    code = next(
        (
            Path(p)
            for p in (
                "/usr/share/OVMF/OVMF_CODE_4M.secboot.fd",
                "/usr/share/OVMF/OVMF_CODE_4M.fd",
                "/usr/share/OVMF/OVMF_CODE.secboot.fd",
                "/usr/share/OVMF/OVMF_CODE.fd",
                "/usr/share/edk2/ovmf/OVMF_CODE.fd",
            )
            if Path(p).is_file()
        ),
        None,
    )
    vars_p = next(
        (
            Path(p)
            for p in (
                "/usr/share/OVMF/OVMF_VARS_4M.fd",
                "/usr/share/OVMF/OVMF_VARS.fd",
                "/usr/share/edk2/ovmf/OVMF_VARS.fd",
            )
            if Path(p).is_file()
        ),
        None,
    )
    return code, vars_p


def load_script_module(name: str, filename: str):
    """Load a helper Python module from scripts/lib/."""
    import importlib.util

    spec = importlib.util.spec_from_file_location(name, SCRIPTS / "lib" / filename)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def wait_for_path(path: Path, timeout: float = 30.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if path.exists():
            return
        time.sleep(0.1)
    raise TimeoutError(f"path not created: {path}")


def connect_qmp(path: Path, timeout: float = 40.0):
    """Retry QMP connect+handshake until timeout."""
    from qmp_client import QMP

    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        if path.exists():
            try:
                return QMP(str(path), timeout=5.0)
            except Exception as exc:  # noqa: BLE001
                last = exc
        time.sleep(0.2)
    raise TimeoutError(f"QMP not ready at {path}: {last}")


def make_fat_image(path: Path, files: dict, size_mb: int = 8) -> Path:
    """Create a VFAT image and copy host files into it with mtools."""
    import subprocess as sp

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(bytes(size_mb * 1024 * 1024))
    sp.run(["mkfs.vfat", "-n", "USVFAT", str(path)], check=True, capture_output=True)
    created_dirs = {""}
    tmp_payloads = []
    try:
        for dos, src in files.items():
            dos = dos.replace("\\", "/").lstrip("/")
            parent = "/".join(dos.split("/")[:-1])
            accum = []
            if parent:
                for part in parent.split("/"):
                    accum.append(part)
                    rel = "/".join(accum)
                    if rel not in created_dirs:
                        sp.run(["mmd", "-i", str(path), "-D", "s", f"::{rel}"], check=True, capture_output=True)
                        created_dirs.add(rel)
            if isinstance(src, (bytes, bytearray)):
                tmp = path.parent / f".fatpayload_{len(tmp_payloads)}"
                tmp.write_bytes(src)
                tmp_payloads.append(tmp)
                host = tmp
            else:
                host = Path(src)
            sp.run(
                ["mcopy", "-i", str(path), "-D", "o", str(host), f"::{dos}"],
                check=True,
                capture_output=True,
            )
    finally:
        for tmp in tmp_payloads:
            tmp.unlink(missing_ok=True)
    return path


def parse_auth2(path: Path) -> dict:
    """Parse an EFI_VARIABLE_AUTHENTICATION_2 packet."""
    import struct

    data = Path(path).read_bytes()
    if len(data) <= 16 + 24:
        raise ValueError(f"auth file too small: {len(data)}")
    dw_length, revision, cert_type = struct.unpack_from("<IHH", data, 16)
    return {
        "raw": data,
        "efi_time": data[:16],
        "dw_length": dw_length,
        "revision": revision,
        "cert_type": cert_type,
        "cert_guid": data[24:40],
        "pkcs7": data[40 : 16 + dw_length],
        "esl": data[16 + dw_length :],
    }


def wait_for_serial_marker(log: Path, marker: str, timeout: float, proc=None) -> str:
    """Poll a serial log until marker appears or timeout."""
    deadline = time.time() + timeout
    text = ""
    while time.time() < deadline:
        if log.exists():
            text = log.read_text(errors="replace")
            if marker in text:
                return text
        if proc is not None and proc.poll() is not None:
            if log.exists():
                text = log.read_text(errors="replace")
            return text
        time.sleep(0.4)
    if log.exists():
        text = log.read_text(errors="replace")
    raise TimeoutError(f"serial marker {marker!r} not seen in {timeout}s; have:\n{text[-4000:]}")
