"""Tests for text, JSON and SARIF renderers."""

import json
import unittest

from dockguard import __version__
from dockguard.formats import (
    FORMATS,
    SARIF_LEVELS,
    SARIF_SCHEMA,
    build_report,
    build_sarif,
    format_json,
    format_rules_text,
    format_sarif,
    format_text,
    render,
)
from dockguard.models import ScanResult
from dockguard.rules import RULES
from support import CLEAN_FINAL, findings_for

SAMPLE = "FROM ubuntu:latest\nRUN apt-get install -y curl\n"
CLEAN = CLEAN_FINAL


def sample_result():
    return ScanResult(files_scanned=1, findings=tuple(findings_for(SAMPLE)))


def clean_result(files=1):
    return ScanResult(files_scanned=files, findings=())


class TextFormatTests(unittest.TestCase):
    def test_header_contains_tool_version_and_counts(self):
        text = format_text(sample_result())
        self.assertIn(
            f"dockguard {__version__}: scanned 1 file, 6 findings "
            "(critical 0, high 1, medium 2, low 3)",
            text,
        )

    def test_finding_block_format(self):
        text = format_text(sample_result())
        self.assertIn(
            "[HIGH] DOCK-002 Container runs as root - test.Dockerfile:1", text
        )

    def test_finding_block_contains_evidence_and_fix(self):
        text = format_text(sample_result())
        self.assertIn("Evidence: reason=no USER instruction", text)
        self.assertIn("Fix: Create an unprivileged user", text)
        self.assertIn("Final stage has no USER instruction", text)

    def test_zero_findings_message(self):
        text = format_text(clean_result(1))
        self.assertIn("scanned 1 file, 0 findings", text)
        self.assertIn("No findings.", text)
        self.assertEqual(text.count("No findings."), 1)

    def test_plural_files(self):
        self.assertIn("scanned 4 files, 0 findings", format_text(clean_result(4)))

    def test_text_ends_with_newline(self):
        self.assertTrue(format_text(sample_result()).endswith("\n"))
        self.assertTrue(format_text(clean_result()).endswith("\n"))

    def test_list_evidence_is_json_encoded(self):
        text = format_text(sample_result())
        self.assertIn('Evidence: unpinned=["apt:curl"]', text)

    def test_clean_text_has_no_finding_blocks(self):
        text = format_text(clean_result())
        self.assertNotIn("[HIGH]", text)
        self.assertNotIn("Fix:", text)


class JsonFormatTests(unittest.TestCase):
    def test_report_top_level_keys(self):
        self.assertEqual(
            list(build_report(sample_result()).keys()),
            ["tool", "version", "files_scanned", "summary", "findings"],
        )

    def test_report_metadata(self):
        report = build_report(sample_result())
        self.assertEqual(report["tool"], "dockguard")
        self.assertEqual(report["version"], __version__)
        self.assertEqual(report["files_scanned"], 1)

    def test_summary_counts(self):
        self.assertEqual(
            build_report(sample_result())["summary"],
            {"total": 6, "critical": 0, "high": 1, "medium": 2, "low": 3},
        )

    def test_finding_shape(self):
        finding = build_report(sample_result())["findings"][0]
        self.assertEqual(
            list(finding.keys()),
            [
                "rule_id",
                "severity",
                "file",
                "line",
                "stage_index",
                "stage_name",
                "title",
                "detail",
                "remediation",
                "evidence",
            ],
        )

    def test_finding_values(self):
        finding = build_report(sample_result())["findings"][0]
        self.assertEqual(finding["rule_id"], "DOCK-002")
        self.assertEqual(finding["severity"], "high")
        self.assertEqual(finding["file"], "test.Dockerfile")
        self.assertEqual(finding["line"], 1)
        self.assertEqual(finding["stage_index"], 0)
        self.assertIsNone(finding["stage_name"])
        self.assertIsInstance(finding["evidence"], dict)

    def test_stage_name_is_serialized(self):
        result = ScanResult(
            files_scanned=1,
            findings=tuple(findings_for("FROM alpine:3.19 AS build\nRUN echo hi\n")),
        )
        report = build_report(result)
        named = [f for f in report["findings"] if f["stage_name"] == "build"]
        self.assertGreater(len(named), 0)

    def test_json_string_is_valid(self):
        text = format_json(sample_result())
        self.assertTrue(text.endswith("\n"))
        data = json.loads(text)
        self.assertEqual(data["summary"]["total"], 6)
        self.assertEqual(len(data["findings"]), 6)

    def test_json_clean_result(self):
        data = json.loads(format_json(clean_result(2)))
        self.assertEqual(data["files_scanned"], 2)
        self.assertEqual(data["summary"]["total"], 0)
        self.assertEqual(data["findings"], [])


class SarifFormatTests(unittest.TestCase):
    def test_top_level_keys(self):
        sarif = build_sarif(sample_result())
        self.assertEqual(list(sarif.keys()), ["$schema", "version", "runs"])
        self.assertEqual(sarif["$schema"], SARIF_SCHEMA)
        self.assertEqual(sarif["version"], "2.1.0")

    def test_single_run_driver(self):
        sarif = build_sarif(sample_result())
        self.assertEqual(len(sarif["runs"]), 1)
        driver = sarif["runs"][0]["tool"]["driver"]
        self.assertEqual(driver["name"], "dockguard")
        self.assertEqual(driver["version"], __version__)
        self.assertEqual(driver["informationUri"], "https://github.com/Deelade/dockguard")

    def test_rule_count_and_order(self):
        driver = build_sarif(sample_result())["runs"][0]["tool"]["driver"]
        self.assertEqual(len(driver["rules"]), len(RULES))
        self.assertEqual(
            [rule["id"] for rule in driver["rules"]], [rule.id for rule in RULES]
        )

    def test_rule_metadata(self):
        driver = build_sarif(sample_result())["runs"][0]["tool"]["driver"]
        first = driver["rules"][0]
        self.assertEqual(
            list(first.keys()),
            [
                "id",
                "name",
                "shortDescription",
                "fullDescription",
                "help",
                "defaultConfiguration",
                "properties",
            ],
        )
        self.assertEqual(first["id"], "DOCK-001")
        self.assertEqual(first["shortDescription"]["text"], RULES[0].title)
        self.assertIn("Fix:", first["help"]["text"])
        self.assertEqual(first["defaultConfiguration"]["level"], "error")
        self.assertEqual(first["properties"]["severity"], "critical")
        self.assertEqual(first["properties"]["security-severity"], "9.0")
        self.assertEqual(first["properties"]["tags"], list(RULES[0].tags))

    def test_rule_levels_follow_severity(self):
        driver = build_sarif(sample_result())["runs"][0]["tool"]["driver"]
        for rule, payload in zip(RULES, driver["rules"]):
            self.assertEqual(
                payload["defaultConfiguration"]["level"], SARIF_LEVELS[rule.severity], rule.id
            )

    def test_results_match_findings(self):
        result = sample_result()
        sarif = build_sarif(result)
        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), len(result.findings))
        driver = sarif["runs"][0]["tool"]["driver"]
        for finding, payload in zip(result.findings, results):
            self.assertEqual(payload["ruleId"], finding.rule_id)
            self.assertEqual(
                driver["rules"][payload["ruleIndex"]]["id"], finding.rule_id
            )
            self.assertEqual(payload["level"], SARIF_LEVELS[finding.severity])
            self.assertTrue(payload["message"]["text"].startswith(finding.title))
            location = payload["locations"][0]["physicalLocation"]
            self.assertEqual(location["artifactLocation"]["uri"], finding.file)
            self.assertEqual(location["region"]["startLine"], finding.line)
            self.assertEqual(payload["properties"]["severity"], finding.severity)
            self.assertEqual(payload["properties"]["line"], finding.line)
            self.assertEqual(payload["properties"]["stage_index"], finding.stage_index)
            self.assertEqual(payload["properties"]["stage_name"], finding.stage_name)
            self.assertEqual(payload["properties"]["evidence"], finding.evidence)

    def test_sarif_text_is_valid_json(self):
        text = format_sarif(sample_result())
        self.assertTrue(text.endswith("\n"))
        data = json.loads(text)
        self.assertEqual(len(data["runs"][0]["results"]), 6)

    def test_clean_sarif_has_no_results(self):
        sarif = build_sarif(clean_result())
        self.assertEqual(sarif["runs"][0]["results"], [])
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), len(RULES))


class RenderTests(unittest.TestCase):
    def test_formats_tuple(self):
        self.assertEqual(FORMATS, ("text", "json", "sarif"))

    def test_render_dispatch(self):
        result = sample_result()
        self.assertEqual(render(result, "text"), format_text(result))
        self.assertEqual(render(result, "json"), format_json(result))
        self.assertEqual(render(result, "sarif"), format_sarif(result))

    def test_render_unknown_format_raises(self):
        with self.assertRaises(ValueError):
            render(sample_result(), "xml")


class RulesTextTests(unittest.TestCase):
    def test_lists_every_rule_once(self):
        text = format_rules_text()
        for rule in RULES:
            self.assertEqual(text.count(rule.id + "  "), 1, rule.id)

    def test_contains_titles_severities_and_fixes(self):
        text = format_rules_text()
        for rule in RULES:
            self.assertIn(rule.title, text)
            self.assertRegex(text, rule.id + r"  " + rule.severity)
            self.assertIn("Fix: " + rule.remediation, text)

    def test_ends_with_newline(self):
        self.assertTrue(format_rules_text().endswith("\n"))

    def test_line_count(self):
        self.assertEqual(len(format_rules_text().splitlines()), len(RULES) * 3)


if __name__ == "__main__":
    unittest.main()
