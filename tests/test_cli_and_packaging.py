"""CLI contract, packaging metadata, and edge-case tests for capsule."""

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

    def test_help_flag(self) -> None:
        proc = _run_cli("--help")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        for subcmd in ("pack", "replay", "inspect", "diff", "proxy", "demo", "doctor"):
            self.assertIn(subcmd, proc.stdout)

    def test_doctor_json_output(self) -> None:
        proc = _run_cli("doctor", "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertIsInstance(payload, dict)

    def test_unknown_command_exits_nonzero(self) -> None:
        proc = _run_cli("not-a-real-command")
        self.assertNotEqual(proc.returncode, 0)

    def test_inspect_missing_file_exits_nonzero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = pathlib.Path(tmp) / "does_not_exist.capsule"
            proc = _run_cli("inspect", str(missing))
            self.assertNotEqual(proc.returncode, 0)


if __name__ == "__main__":
    unittest.main()
