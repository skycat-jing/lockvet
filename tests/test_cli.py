import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

from lockvet.cli import main
from lockvet.report import exit_code, render_json
from lockvet.model import Finding, Report


class CliTests(unittest.TestCase):
    def run_cli(self, args):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = main(args)
        return code, buffer.getvalue()

    def test_clean_file_exits_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "requirements.txt")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("--require-hashes\npkg==1.0 --hash=sha256:aa\n")
            code, out = self.run_cli([path])
        self.assertEqual(code, 0)
        self.assertIn("no findings", out)

    def test_high_finding_exits_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "requirements.txt")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("--extra-index-url https://m/s\npkg==1.0\n")
            code, out = self.run_cli([path])
        self.assertEqual(code, 1)
        self.assertIn("HIGH", out)

    def test_medium_finding_passes_default_threshold(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "requirements.txt")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("pkg>=1.0\n")
            code, _ = self.run_cli([path])
        self.assertEqual(code, 0)

    def test_fail_on_medium(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "requirements.txt")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("pkg>=1.0\n")
            code, _ = self.run_cli([path, "--fail-on", "medium"])
        self.assertEqual(code, 1)

    def test_fail_on_never(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "requirements.txt")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("--extra-index-url https://m/s\npkg==1.0\n")
            code, _ = self.run_cli([path, "--fail-on", "never"])
        self.assertEqual(code, 0)

    def test_json_format_is_parseable(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "requirements.txt")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("pkg>=1.0\n")
            _, out = self.run_cli([path, "--format", "json"])
        payload = json.loads(out)
        self.assertEqual(payload["summary"]["medium"], 1)
        self.assertEqual(payload["findings"][0]["rule"], "unpinned-requirement")

    def test_directory_scan_finds_requirements(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "requirements.txt"), "w", encoding="utf-8") as handle:
                handle.write("pkg>=1.0\n")
            os.mkdir(os.path.join(tmp, "sub"))
            with open(os.path.join(tmp, "sub", "requirements-dev.txt"), "w", encoding="utf-8") as handle:
                handle.write("devpkg>=1.0\n")
            _, out = self.run_cli([tmp, "--format", "json"])
        payload = json.loads(out)
        self.assertEqual(payload["files_scanned"], 2)

    def test_missing_file_exits_two(self):
        code, _ = self.run_cli(["/nonexistent/requirements.txt"])
        self.assertEqual(code, 2)

    def test_list_rules(self):
        code, out = self.run_cli(["--list-rules"])
        self.assertEqual(code, 0)
        self.assertIn("unpinned-requirement", out)
        self.assertIn("extra-index-url", out)


class RenderTests(unittest.TestCase):
    def test_json_summary_counts(self):
        findings = [
            Finding("a", "high", "m", "f", 1),
            Finding("b", "low", "m", "f", 2),
        ]
        report = Report(findings=findings, files_scanned=1)
        payload = json.loads(render_json(report, findings))
        self.assertEqual(payload["summary"], {"high": 1, "medium": 0, "low": 1})

    def test_exit_code_threshold(self):
        report = Report(findings=[Finding("a", "low", "m", "f", 1)], files_scanned=1)
        self.assertEqual(exit_code(report, "high"), 0)
        self.assertEqual(exit_code(report, "low"), 1)


if __name__ == "__main__":
    unittest.main()
