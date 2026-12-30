# Lab 09 — Auth2 Anti-Replay, Key Rotation & Tamper Forensics

## Objective

Demonstrate UEFI `EFI_VARIABLE_AUTHENTICATION_2` anti-replay timestamp enforcement, legitimate KEK-authorized `db` rotation (`Append` `0x67`), strict host-side signer verification (`-nointern`), and live firmware rejection of stale replay packets and tampered signatures.

**MITRE ATT&CK:** `T1542.001` (System Firmware), `T1562.001` (Impair Defenses), `T1553.006` (Code Signing Policy Modification)

## Why This Matters

- **Hidden Anti-Replay Timestamps:** Standard OS/UEFI runtime reads (`GetVariable()`) return only variable payload bytes—they hide the internal `AUTHENTICATED_VARIABLE_HEADER.TimeStamp` stored in NVRAM. Offline inspection via `boottrust vars-timestamps` exposes the true anti-replay clock floor.
- **Replace (`0x27`) vs. Append (`0x67`):** Replacing `db` requires `EFI_TIME > stored_timestamp`, whereas appending requires `EFI_TIME >= stored_timestamp`. Replaying an older validly signed `.auth` packet (`T0 < T1`) must fail with `EFI_SECURITY_VIOLATION`.
- **Tampering & Signer Confusion:** Flipping bytes in either the PKCS#7 signature or ESL payload, or supplying a mismatched signer certificate (`PK.crt` for a KEK-signed `db.auth`), must be rejected by both firmware and host verifiers (`-nointern`).

## Step-by-Step Walkthrough

```bash
# Run offline PKI, timestamp rotation, tamper & -nointern verification:
boottrust lab 09

# Add live QEMU + OVMF User Mode enforcement (Append succeeds; replay & tamper return EFI_SECURITY_VIOLATION):
boottrust lab 09 --live
```

## Success Criteria

1. `verify_signatures.sh auth` accepts the KEK-signed `db` updates against `KEK.crt` and rejects the exact same packet against `PK.crt` (`-nointern`), as well as PKCS#7-tampered and payload-tampered clones.
2. `verify_signatures.sh vars-timestamps --json` reveals the exact enrolled `EFI_TIME` timestamp stored inside `OVMF_VARS.fd`.
3. Under `--live`, QEMU/OVMF enforces User Mode (`SecureBoot=1`): a newer `T2` Append succeeds (`0x0`), while a validly signed stale `T0 < T1` replay packet and a PKCS#7-tampered packet are both rejected with `EFI_SECURITY_VIOLATION` (`0x800000000000001a`).
