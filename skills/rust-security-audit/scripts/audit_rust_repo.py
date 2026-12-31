#!/usr/bin/env python3
"""Run baseline open-source security checks and static scans on a Rust repository (stdlib-only)."""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

UNSAFE_RE = re.compile(r"\bunsafe\b")
DANGER_TLS_RE = re.compile(r"danger_accept_invalid_(certs|hostnames)|verify_mode\s*\(\s*SslVerifyMode::NONE")
SHELL_EXEC_RE = re.compile(r'Command::new\(\s*"(sh|bash|cmd|powershell)"\s*\)')
UNWRAP_EXPECT_RE = re.compile(r"\.(unwrap|expect)\s*\(")
SECRET_LITERAL_RE = re.compile(
    r'(?:api[_-]?key|secret|password|passwd|token|private[_-]?key)\s*[:=]\s*"[^"\s]{8,}"',
    re.I,
)
CFG_TEST_RE = re.compile(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]")


def run_tool(name: str, cmd: list[str], cwd: Path) -> dict[str, Any]:
    if not shutil.which(cmd[0]):
        return {"tool": name, "available": False, "exit_code": None, "summary": f"{cmd[0]} not installed"}
    proc = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, check=False)
    out = (proc.stdout or proc.stderr or "").strip()
    return {
        "tool": name,
        "available": True,
        "exit_code": proc.returncode,
        "output_preview": out[:1500],
    }


def scan_source(repo: Path) -> dict[str, list[str]]:
    """Scan *.rs files for unsafe, TLS bypasses, shell exec, hardcoded secrets, and prod unwrap/expect."""
    findings: dict[str, list[str]] = {
        "unsafe_lines": [],
        "tls_bypasses": [],
        "shell_invocations": [],
        "hardcoded_secrets": [],
        "prod_unwrap_expect": [],
    }
    for rs in sorted(repo.rglob("*.rs")):
        if "target" in rs.parts or ".git" in rs.parts:
            continue
        rel = str(rs.relative_to(repo))
        is_test_file = "tests" in rs.parts or rs.name.endswith("_test.rs")
        in_cfg_test = False
        brace_depth = 0
        waiting_test_brace = False

        for lineno, line in enumerate(rs.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
            stripped = line.strip()
            if CFG_TEST_RE.search(stripped):
                waiting_test_brace = True
            if waiting_test_brace and "{" in stripped:
                in_cfg_test = True
                waiting_test_brace = False
                brace_depth = stripped.count("{") - stripped.count("}")
            elif in_cfg_test:
                brace_depth += stripped.count("{") - stripped.count("}")
                if brace_depth <= 0:
                    in_cfg_test = False

            if stripped.startswith("//"):
                continue

            loc = f"{rel}:{lineno}: {stripped[:100]}"
            if UNSAFE_RE.search(stripped):
                findings["unsafe_lines"].append(loc)
            if DANGER_TLS_RE.search(stripped):
                findings["tls_bypasses"].append(loc)
            if SHELL_EXEC_RE.search(stripped):
                findings["shell_invocations"].append(loc)
            if SECRET_LITERAL_RE.search(stripped):
                findings["hardcoded_secrets"].append(f"{rel}:{lineno}: [potential hardcoded secret]")
            if not is_test_file and not in_cfg_test and UNWRAP_EXPECT_RE.search(stripped):
                findings["prod_unwrap_expect"].append(loc)
    return findings


def render_markdown(report: dict[str, Any]) -> str:
    lines = [f"# Rust Security Audit Report — `{report['repo']}`", "", "## External Scanners"]
    for t in report["tools"]:
        status = f"exit={t['exit_code']}" if t["available"] else "not installed"
        lines.append(f"- **{t['tool']}**: `{status}`")
    lines.append("")
    lines.append("## Static Source Findings")
    for key, items in report["source_scan"].items():
        lines.append(f"- **{key}**: {len(items)}")
        for hit in items[:20]:
            lines.append(f"  - `{hit}`")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run baseline Rust security audit checks")
    parser.add_argument("repo", type=Path, help="Path to Rust repository")
    parser.add_argument("--format", choices=["json", "markdown"], default="json")
    parser.add_argument("--skip-tools", action="store_true", help="Only run built-in static source scan")
    args = parser.parse_args(argv)

    repo = args.repo.resolve()
    if not (repo / "Cargo.toml").is_file():
        raise SystemExit(f"Error: Cargo.toml not found in {repo}")

    tools = [] if args.skip_tools else [
        run_tool("gitleaks", ["gitleaks", "detect", "--no-banner", "--redact"], repo),
        run_tool("cargo-audit", ["cargo", "audit"], repo),
        run_tool("cargo-deny", ["cargo", "deny", "check"], repo),
        run_tool("cargo-clippy", ["cargo", "clippy", "--all-targets", "--", "-W", "clippy::unwrap_used", "-W", "clippy::expect_used"], repo),
    ]
    report = {"repo": repo.name, "tools": tools, "source_scan": scan_source(repo)}

    if args.format == "markdown":
        print(render_markdown(report))
    else:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
