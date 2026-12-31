import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "skills" / "rust-security-audit" / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import audit_rust_repo as arr


class TestRustSecurityAudit(unittest.TestCase):
    def test_detects_prod_issues_and_skips_cfg_test_unwrap(self) -> None:
        sample_rs = """
fn run() {
    let api_key = "super_secret_token_12345";
    let _x = Some(1).unwrap();
    unsafe { core::ptr::null::<u8>(); }
    let _c = std::process::Command::new("sh");
    let _tls = builder.danger_accept_invalid_certs(true);
}

#[cfg(test)]
mod tests {
    #[test]
    fn ok_in_test() {
        let _v = Some(42).unwrap();
    }
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Cargo.toml").write_text('[package]\nname = "demo"\n', encoding="utf-8")
            src = root / "src"
            src.mkdir()
            (src / "main.rs").write_text(sample_rs, encoding="utf-8")

            res = arr.scan_source(root)
            self.assertEqual(len(res["unsafe_lines"]), 1)
            self.assertEqual(len(res["tls_bypasses"]), 1)
            self.assertEqual(len(res["shell_invocations"]), 1)
            self.assertEqual(len(res["hardcoded_secrets"]), 1)
            # Only the production unwrap on line 4 should be flagged, not the one inside #[cfg(test)]
            self.assertEqual(len(res["prod_unwrap_expect"]), 1)

            md = arr.render_markdown({"repo": "demo", "tools": [], "source_scan": res})
            self.assertIn("# Rust Security Audit Report", md)


if __name__ == "__main__":
    unittest.main()
