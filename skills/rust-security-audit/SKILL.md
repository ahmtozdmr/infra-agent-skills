---
name: rust-security-audit
description: >-
  Conduct an independent, evidence-backed security audit of a Rust repository
  combining automated scanners (gitleaks, cargo-audit, cargo-deny, clippy)
  with manual threat modeling, unsafe-block review, cryptography/auth checks,
  and secret-hygiene verification. Use before releases or security reviews.
---

# Independent Rust Security Audit Skill

This skill structures an **independent security audit** for Rust codebases,
keeping audit findings strictly separated from implementation assumptions.

## 1. Audit Principles

- **Evidence over speculation:** Every reported finding must cite exact file
  paths, line numbers, exploit/failure path, and concrete remediation.
- **No silent suppressions:** Flag any new `#[allow(...)]`, disabled TLS
  verification (`danger_accept_invalid_certs`), or ignored audit advisories
  without a documented expiry and justification.

## 2. Automated Baseline (`scripts/audit_rust_repo.py`)

Run `python3 scripts/audit_rust_repo.py <repo_path>` first to capture:
1. **Secrets & git history:** `gitleaks detect --no-banner` (if installed).
2. **Known dependency CVEs:** `cargo audit --json` (RustSec advisory DB).
3. **Supply-chain & license policy:** `cargo deny check` (advisories, bans, sources).
4. **Static lints:** `cargo clippy --all-targets -- -W clippy::unwrap_used -W clippy::expect_used`.
5. **Surface inventory:** Every `unsafe` block, `Command::new`, and TLS/crypto
   configuration in `src/`.

## 3. Manual Review Checklist

Inspect these high-impact areas directly in source code:
- **Authentication & Session Handling:** Constant-time comparisons, token
  entropy, replay/lockout controls, privilege separation.
- **Cryptography & TLS:** Certificate validation enabled by default, modern
  AEAD/KDF primitives, zero hardcoded IVs/keys, zeroized sensitive memory.
- **Command / Path / FFI Boundaries:** Argument injection via `Command::new`
  or shell invocation (`sh -c`), path traversal (`..`, symlinks), and memory
  safety invariants on every `unsafe` block.
- **Logging & Telemetry:** Verify secrets, passwords, private keys, and session
  tokens cannot reach `tracing`/`log`/`Debug` outputs.

## 4. Reporting Format

Group findings by severity (`Critical`, `High`, `Medium`, `Low`, `Info`) with:
- Title & severity
- Exact location (`file:line`)
- Attack scenario / impact
- Minimal, verifiable fix
- Verification test to prevent regression
