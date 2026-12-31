---
name: openvpn-ca-ops
description: >-
  Audit OpenVPN servers, diagnose certificate and TLS handshake failures from
  server logs, inspect EasyRSA certificate index/expiry status, and safely
  revoke or clean up stale VPN clients. Use whenever troubleshooting OpenVPN
  client connectivity, certificate errors, or CA lifecycle operations.
---

# OpenVPN & EasyRSA Operations Skill

This skill provides safe, non-disruptive procedures for diagnosing and
maintaining **OpenVPN** servers backed by **EasyRSA**.

## 1. Security & Hygiene

- Never print, log, or commit private keys (`.key`), `.ovpn` client bundles,
  CA passphrases, SSH passwords, or production client IP lists.
- Never remove or overwrite `pki/ca.crt`, `pki/private/ca.key`, or
  `pki/index.txt` without a verified timestamped backup first.

## 2. Read-Only Diagnostics First

Before making any server change:
1. Inspect active sessions in `openvpn-status.log` (or management interface).
2. Run `scripts/openvpn_audit.py --log <openvpn.log> --status <status.log> --index <pki/index.txt>` to classify:
   - **Expired certificates** (`VERIFY ERROR: certificate has expired`)
   - **Revoked certificates** (`certificate revoked`)
   - **CRL/CA mismatch or clock skew** (`certificate is not yet valid`, `CRL has expired`)
   The script exits with an error if a given file does not exist. It does not
   detect never-connected clients or read `ccd/`; compare `pki/index.txt` with
   the logs and `ccd/` by hand before calling a client stale.
3. Always check CRL expiry (`openssl crl -in crl.pem -noout -nextupdate`): an
   expired CRL blocks **all** client logins simultaneously.

## 3. Safe Client Revocation & Removal Workflow

Always list the exact Common Names (CNs) and obtain user confirmation first:
1. Back up `pki/index.txt`, `crl.pem`, and any matching `ccd/<CN>` file.
2. Revoke the certificate via EasyRSA:
   ```bash
   ./easyrsa revoke <client-cn>
   ./easyrsa gen-crl
   ```
3. Copy the regenerated `crl.pem` to the path referenced by `crl-verify` in
   `server.conf` with readable permissions for the OpenVPN daemon user (e.g.,
   `nobody`/`openvpn`, mode `0644` — never `0600` owned by root if OpenVPN drops
   privileges!).
4. Remove stale `ccd/<client-cn>` or client config artifacts only after confirming
   the client is no longer active.
5. Verify with `openssl crl -in <crl.pem> -noout -text` and check OpenVPN logs
   for clean reload with zero `CRL` read errors.
