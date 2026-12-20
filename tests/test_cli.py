"""End-to-end tests for the command line interface."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"
ALL_RULE_IDS = [f"DOCK-{i:03d}" for i in range(1, 17)]


def run_cli(*args):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-m", "dockguard", *args],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
    )


class VersionAndHelpTests(unittest.TestCase):
    def test_version_flag(self):
        proc = run_cli("--version")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), "dockguard 1.0.0")

    def test_no_arguments_is_usage_error(self):
        proc = run_cli()
        self.assertEqual(proc.returncode, 2)
        self.assertIn("usage:", proc.stderr)

    def test_rules_command_exit_zero(self):
        proc = run_cli("rules")
        self.assertEqual(proc.returncode, 0)
        for rule_id in ALL_RULE_IDS:
            self.assertIn(rule_id, proc.stdout)

    def test_rules_lists_sixteen_rules(self):
        proc = run_cli("rules")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(sum(proc.stdout.count(f"DOCK-{i:03d}  ") for i in range(1, 17)), 16)

    def test_unknown_command_is_usage_error(self):
        proc = run_cli("audit", "examples")
        self.assertEqual(proc.returncode, 2)


class ScanExampleTests(unittest.TestCase):
    def test_examples_directory_exit_one(self):
        proc = run_cli("scan", "examples")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("dockguard 1.0.0: scanned 4 files, 27 findings", proc.stdout)
        self.assertIn("(critical 2, high 8, medium 5, low 12)", proc.stdout)
        self.assertIn("[CRITICAL] DOCK-001 Secret literal in ENV or ARG", proc.stdout)

    def test_root_latest_exit_one(self):
        proc = run_cli("scan", "examples/root-latest.Dockerfile")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("scanned 1 file, 7 findings", proc.stdout)
        self.assertIn("examples/root-latest.Dockerfile:2", proc.stdout)
        self.assertIn("[HIGH] DOCK-002 Container runs as root", proc.stdout)

    def test_secrets_example_exit_one(self):
        proc = run_cli("scan", "examples/secrets.Dockerfile")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("scanned 1 file, 6 findings", proc.stdout)
        self.assertIn("(critical 2, high 3, medium 0, low 1)", proc.stdout)

    def test_bad_practices_example_exit_one(self):
        proc = run_cli("scan", "examples/bad-practices.Dockerfile")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("scanned 1 file, 14 findings", proc.stdout)
        self.assertIn("(critical 0, high 4, medium 3, low 7)", proc.stdout)

    def test_clean_dockerfile_exits_zero(self):
        proc = run_cli("scan", "examples/clean.Dockerfile")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("scanned 1 file, 0 findings", proc.stdout)
        self.assertIn("No findings.", proc.stdout)

    def test_clean_dockerfile_exits_zero_with_min_severity_low(self):
        proc = run_cli("scan", "examples/clean.Dockerfile", "--min-severity", "low")
        self.assertEqual(proc.returncode, 0)


class ThresholdTests(unittest.TestCase):
    def test_min_severity_default_high(self):
        proc = run_cli("scan", "examples/root-latest.Dockerfile")
        self.assertEqual(proc.returncode, 1)

    def test_min_severity_critical_ignores_high(self):
        proc = run_cli("scan", "examples/root-latest.Dockerfile", "--min-severity", "critical")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("7 findings", proc.stdout)

    def test_min_severity_critical_triggers_on_critical(self):
        proc = run_cli("scan", "examples/secrets.Dockerfile", "--min-severity", "critical")
        self.assertEqual(proc.returncode, 1)

    def test_min_severity_medium(self):
        proc = run_cli("scan", "examples/root-latest.Dockerfile", "--min-severity", "medium")
        self.assertEqual(proc.returncode, 1)

    def test_fail_on_alias_is_accepted(self):
        proc = run_cli("scan", "examples/root-latest.Dockerfile", "--fail-on", "critical")
        self.assertEqual(proc.returncode, 0)

    def test_invalid_min_severity_is_usage_error(self):
        proc = run_cli("scan", "examples/clean.Dockerfile", "--min-severity", "info")
        self.assertEqual(proc.returncode, 2)


class MediumOnlyDockerfileTests(unittest.TestCase):
    def write_dockerfile(self, directory):
        path = Path(directory) / "Dockerfile"
        path.write_text(
            "FROM python:3.12-slim@sha256:" + "a" * 64 + "\n"
            "USER app\n"
            "HEALTHCHECK CMD [\"true\"]\n"
            "COPY --chown=app:app app /app\n"
            "EXPOSE 2375\n",
            encoding="utf-8",
        )
        return path

    def test_default_fail_on_high_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_dockerfile(tmp)
            proc = run_cli("scan", str(path))
        self.assertEqual(proc.returncode, 0)
        self.assertIn("DOCK-015", proc.stdout)

    def test_min_severity_medium_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_dockerfile(tmp)
            proc = run_cli("scan", str(path), "--min-severity", "medium")
        self.assertEqual(proc.returncode, 1)


class OutputFormatTests(unittest.TestCase):
    def test_json_output_parses(self):
        proc = run_cli("scan", "examples/secrets.Dockerfile", "--format", "json")
        self.assertEqual(proc.returncode, 1)
        data = json.loads(proc.stdout)
        self.assertEqual(data["tool"], "dockguard")
        self.assertEqual(data["summary"]["total"], 6)
        self.assertEqual(len(data["findings"]), 6)
        self.assertEqual(data["findings"][0]["rule_id"], "DOCK-001")

    def test_sarif_output_parses(self):
        proc = run_cli("scan", "examples/secrets.Dockerfile", "--format", "sarif")
        self.assertEqual(proc.returncode, 1)
        data = json.loads(proc.stdout)
        self.assertEqual(data["version"], "2.1.0")
        self.assertEqual(len(data["runs"][0]["results"]), 6)
        self.assertEqual(len(data["runs"][0]["tool"]["driver"]["rules"]), 16)

    def test_output_file_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.json"
            proc = run_cli(
                "scan", "examples/clean.Dockerfile", "--format", "json", "-o", str(out)
            )
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(proc.stdout, "")
            data = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(data["summary"]["total"], 0)

    def test_output_file_sarif(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.sarif"
            proc = run_cli(
                "scan", "examples/secrets.Dockerfile", "--format", "sarif", "-o", str(out)
            )
            self.assertEqual(proc.returncode, 1)
            self.assertTrue(out.exists())
            data = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(data["version"], "2.1.0")

    def test_unwritable_output_path_is_error(self):
        proc = run_cli(
            "scan", "examples/clean.Dockerfile", "--format", "json",
            "-o", "/nonexistent-dir/report.json",
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("dockguard: error:", proc.stderr)

    def test_invalid_format_is_usage_error(self):
        proc = run_cli("scan", "examples/clean.Dockerfile", "--format", "xml")
        self.assertEqual(proc.returncode, 2)


class ErrorTests(unittest.TestCase):
    def test_missing_path_is_error(self):
        proc = run_cli("scan", "/nonexistent/Dockerfile")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("dockguard: error:", proc.stderr)
        self.assertIn("no such file or directory", proc.stderr)

    def test_invalid_dockerfile_is_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "Dockerfile"
            path.write_text("RUN echo hi\n", encoding="utf-8")
            proc = run_cli("scan", str(path))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("no FROM instruction found", proc.stderr)

    def test_directory_without_dockerfiles_is_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = run_cli("scan", tmp)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("no Dockerfiles found", proc.stderr)


if __name__ == "__main__":
    unittest.main()
