"""Tests for Dockerfile loading, directory scanning and sorting."""

import tempfile
import unittest
from pathlib import Path

from dockguard.engine import is_dockerfile_name, load_dockerfile, scan_path
from dockguard.models import DockError

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"
CLEAN = "FROM python:3.12-slim@sha256:" + "a" * 64 + "\nUSER app\nHEALTHCHECK CMD [\"true\"]\n"
BAD = "FROM ubuntu:latest\nRUN echo hi\n"


class DockerfileNameTests(unittest.TestCase):
    def test_true_names(self):
        for name in ("Dockerfile", "dockerfile", "Dockerfile.prod", "app.Dockerfile", "api.dockerfile"):
            self.assertTrue(is_dockerfile_name(name), name)

    def test_false_names(self):
        for name in ("README.md", "Dockerfilex", "my-dockerfile.txt", "compose.yml", "app.py"):
            self.assertFalse(is_dockerfile_name(name), name)


class LoadDockerfileTests(unittest.TestCase):
    def test_loads_file_with_label(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "Dockerfile"
            path.write_text(BAD, encoding="utf-8")
            dock = load_dockerfile(path, "Demo")
        self.assertEqual(dock.file, "Demo")
        self.assertEqual(dock.stages[0].base_image, "ubuntu:latest")

    def test_default_label_is_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "Dockerfile"
            path.write_text(BAD, encoding="utf-8")
            dock = load_dockerfile(path)
        self.assertEqual(dock.file, path.as_posix())

    def test_missing_file_raises(self):
        with self.assertRaises(DockError) as ctx:
            load_dockerfile(Path("/nonexistent/Dockerfile"))
        self.assertIn("no such file or directory", str(ctx.exception).lower())

    def test_invalid_utf8_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "Dockerfile"
            path.write_bytes(b"FROM alpine\n\xff\xfe\n")
            with self.assertRaises(DockError) as ctx:
                load_dockerfile(path)
        self.assertIn("not valid UTF-8", str(ctx.exception))


class ScanPathTests(unittest.TestCase):
    def test_missing_path_raises(self):
        with self.assertRaises(DockError) as ctx:
            scan_path("/nonexistent/path")
        self.assertIn("no such file or directory", str(ctx.exception))

    def test_invalid_dockerfile_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "Dockerfile"
            path.write_text("RUN echo hi\n", encoding="utf-8")
            with self.assertRaises(DockError) as ctx:
                scan_path(path)
        self.assertIn("no FROM instruction found", str(ctx.exception))

    def test_directory_without_dockerfiles_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "notes.txt").write_text("hi", encoding="utf-8")
            with self.assertRaises(DockError) as ctx:
                scan_path(tmp)
        self.assertIn("no Dockerfiles found", str(ctx.exception))

    def test_directory_finds_nested_dockerfiles(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Dockerfile").write_text(CLEAN, encoding="utf-8")
            sub = root / "services" / "api"
            sub.mkdir(parents=True)
            (sub / "Dockerfile.prod").write_text(CLEAN, encoding="utf-8")
            (sub / "notes.txt").write_text("FROM ubuntu:latest\n", encoding="utf-8")
            result = scan_path(root)
        self.assertEqual(result.files_scanned, 2)
        self.assertEqual(result.findings, ())

    def test_single_file_with_unusual_name_is_scanned(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "container.txt"
            path.write_text(BAD, encoding="utf-8")
            result = scan_path(path)
        self.assertEqual(result.files_scanned, 1)
        self.assertGreater(len(result.findings), 0)

    def test_findings_sorted_by_severity_then_file_then_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "b.Dockerfile").write_text("FROM ubuntu:latest\nRUN echo b\n", encoding="utf-8")
            (root / "a.Dockerfile").write_text(
                "FROM ubuntu:latest\nRUN echo a\nUSER root\n", encoding="utf-8"
            )
            result = scan_path(root)
        ranks = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        keys = [
            (-ranks[f.severity], Path(f.file).name, f.line, f.rule_id)
            for f in result.findings
        ]
        self.assertEqual(keys, sorted(keys))
        high = [f for f in result.findings if f.severity == "high"]
        self.assertEqual(
            [Path(f.file).name for f in high], ["a.Dockerfile", "b.Dockerfile"]
        )


class BundledExamplesTests(unittest.TestCase):
    def test_clean_example_has_no_findings(self):
        result = scan_path(EXAMPLES / "clean.Dockerfile")
        self.assertEqual(result.files_scanned, 1)
        self.assertEqual(result.findings, ())
        self.assertEqual(result.summary(), {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0})

    def test_root_latest_example(self):
        result = scan_path(EXAMPLES / "root-latest.Dockerfile")
        self.assertEqual(
            result.summary(),
            {"total": 7, "critical": 0, "high": 1, "medium": 2, "low": 4},
        )
        self.assertEqual(
            {f.rule_id for f in result.findings},
            {"DOCK-002", "DOCK-003", "DOCK-007", "DOCK-008", "DOCK-009", "DOCK-013", "DOCK-016"},
        )

    def test_secrets_example(self):
        result = scan_path(EXAMPLES / "secrets.Dockerfile")
        self.assertEqual(
            result.summary(),
            {"total": 6, "critical": 2, "high": 3, "medium": 0, "low": 1},
        )
        self.assertEqual(
            [f.rule_id for f in result.findings if f.severity == "critical"],
            ["DOCK-001", "DOCK-001"],
        )

    def test_bad_practices_example(self):
        result = scan_path(EXAMPLES / "bad-practices.Dockerfile")
        self.assertEqual(
            result.summary(),
            {"total": 14, "critical": 0, "high": 4, "medium": 3, "low": 7},
        )
        self.assertEqual(
            {f.rule_id for f in result.findings},
            {
                "DOCK-002", "DOCK-004", "DOCK-005", "DOCK-006", "DOCK-007",
                "DOCK-008", "DOCK-010", "DOCK-011", "DOCK-013", "DOCK-014",
                "DOCK-015", "DOCK-016",
            },
        )

    def test_directory_scan_of_all_examples(self):
        result = scan_path(EXAMPLES)
        self.assertEqual(result.files_scanned, 4)
        self.assertEqual(
            result.summary(),
            {"total": 27, "critical": 2, "high": 8, "medium": 5, "low": 12},
        )
        files = {Path(f.file).name for f in result.findings}
        self.assertEqual(
            files,
            {"root-latest.Dockerfile", "secrets.Dockerfile", "bad-practices.Dockerfile"},
        )

    def test_examples_use_expected_labels(self):
        result = scan_path(EXAMPLES / "root-latest.Dockerfile")
        self.assertTrue(all(f.file.endswith("root-latest.Dockerfile") for f in result.findings))


if __name__ == "__main__":
    unittest.main()
