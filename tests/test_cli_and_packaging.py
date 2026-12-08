"""Expanded CLI contract, security hardening, and edge-case tests for capsule."""

from __future__ import annotations

import json
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "capsule", *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
    )


class TestCapsuleCliAndPackaging(unittest.TestCase):
    def test_pyproject_zero_dependencies(self) -> None:
        text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertRegex(text, r"(?m)^dependencies\s*=\s*\[\s*\]")

    def test_version_flag_matches_pyproject(self) -> None:
        text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        m = re.search(r'(?m)^version\s*=\s*"([^"]+)"', text)
        self.assertIsNotNone(m)
        expected = m.group(1)
        proc = _run_cli("--version")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(expected, proc.stdout + proc.stderr)

    def test_help_and_subcommand_help(self) -> None:
        proc = _run_cli("--help")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        for subcmd in ("pack", "replay", "inspect", "diff", "proxy", "demo", "doctor"):
            self.assertIn(subcmd, proc.stdout)
            sub_help = _run_cli(subcmd, "--help")
            self.assertEqual(sub_help.returncode, 0, sub_help.stderr)

    def test_doctor_json_output(self) -> None:
        proc = _run_cli("doctor", "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertIsInstance(payload, dict)

    def test_unknown_command_and_missing_files_exit_nonzero(self) -> None:
        self.assertNotEqual(_run_cli("not-a-real-command").returncode, 0)
        with tempfile.TemporaryDirectory() as tmp:
            missing = pathlib.Path(tmp) / "does_not_exist.capsule"
            self.assertNotEqual(_run_cli("inspect", str(missing)).returncode, 0)
            self.assertNotEqual(_run_cli("replay", str(missing)).returncode, 0)
            self.assertNotEqual(_run_cli("diff", str(missing), str(missing)).returncode, 0)

    def test_inspect_corrupt_capsule_exits_nonzero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            corrupt = pathlib.Path(tmp) / "corrupt.capsule"
            corrupt.write_bytes(b"not-a-valid-capsule-archive")
            proc = _run_cli("inspect", str(corrupt))
            self.assertNotEqual(proc.returncode, 0)

    def test_pack_empty_state_dir_runs_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_file = pathlib.Path(tmp) / "out.capsule"
            proc = _run_cli("pack", "--state-dir", tmp, "--repo", tmp, "--out", str(out_file), "--json")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(out_file.is_file())

    def test_proxy_rejects_non_http_target_scheme(self) -> None:
        from capsule.recorder import CapsuleReverseProxy

        for bad_url in ("file:///etc/passwd", "ftp://example.com", "javascript:alert(1)", "not-a-url"):
            with self.assertRaises(ValueError):
                CapsuleReverseProxy(target_base_url=bad_url)

    def test_redactor_handles_malformed_json_and_form_gracefully(self) -> None:
        from capsule.redactor import SecretScrubber

        scrubber = SecretScrubber()
        bad_json = "{not valid json: password=supersecret123"
        out = scrubber.scrub_http_body(bad_json, content_type="application/json")
        self.assertIsInstance(out, str)
        bad_val = scrubber.scrub_value("{broken", key_hint="payload")
        self.assertIsInstance(bad_val, str)


if __name__ == "__main__":
    unittest.main()
