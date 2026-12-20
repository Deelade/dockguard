"""Report renderers: text, JSON and SARIF 2.1.0."""

from __future__ import annotations

import json
from typing import Any

from . import __version__
from .models import SEVERITIES, Rule, ScanResult
from .rules import RULES

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_LEVELS = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}
FORMATS = ("text", "json", "sarif")


def _file_count(count: int) -> str:
    return f"{count} file" if count == 1 else f"{count} files"


def _finding_count(count: int) -> str:
    return f"{count} finding" if count == 1 else f"{count} findings"


def _evidence_text(evidence: dict[str, Any]) -> str:
    parts: list[str] = []
    for key, value in evidence.items():
        if isinstance(value, str):
            parts.append(f"{key}={value}")
        else:
            parts.append(f"{key}={json.dumps(value)}")
    return "; ".join(parts)


def format_text(result: ScanResult) -> str:
    """Human readable report with a summary and one block per finding."""
    summary = result.summary()
    lines = [
        f"dockguard {__version__}: scanned {_file_count(result.files_scanned)}, "
        f"{_finding_count(summary['total'])} "
        f"(critical {summary['critical']}, high {summary['high']}, "
        f"medium {summary['medium']}, low {summary['low']})"
    ]
    if not result.findings:
        lines.append("")
        lines.append("No findings.")
        return "\n".join(lines) + "\n"
    for finding in result.findings:
        lines.append("")
        lines.append(
            f"[{finding.severity.upper()}] {finding.rule_id} {finding.title} - "
            f"{finding.file}:{finding.line}"
        )
        lines.append(f"  {finding.detail}")
        lines.append(f"  Evidence: {_evidence_text(finding.evidence)}")
        lines.append(f"  Fix: {finding.remediation}")
    return "\n".join(lines) + "\n"


def build_report(result: ScanResult) -> dict[str, Any]:
    """Build the JSON report structure."""
    summary = result.summary()
    return {
        "tool": "dockguard",
        "version": __version__,
        "files_scanned": result.files_scanned,
        "summary": {
            "total": summary["total"],
            **{severity: summary[severity] for severity in SEVERITIES},
        },
        "findings": [finding.to_dict() for finding in result.findings],
    }


def format_json(result: ScanResult) -> str:
    return json.dumps(build_report(result), indent=2) + "\n"


def build_sarif(result: ScanResult, rules: tuple[Rule, ...] = RULES) -> dict[str, Any]:
    """Build a SARIF 2.1.0 log with rule metadata and one result per finding."""
    rule_index = {rule.id: index for index, rule in enumerate(rules)}
    sarif_rules = []
    for rule in rules:
        sarif_rules.append(
            {
                "id": rule.id,
                "name": rule.id,
                "shortDescription": {"text": rule.title},
                "fullDescription": {"text": rule.description},
                "help": {"text": f"{rule.description} Fix: {rule.remediation}"},
                "defaultConfiguration": {"level": SARIF_LEVELS[rule.severity]},
                "properties": {
                    "severity": rule.severity,
                    "security-severity": rule.security_severity,
                    "tags": list(rule.tags),
                },
            }
        )
    results = []
    for finding in result.findings:
        results.append(
            {
                "ruleId": finding.rule_id,
                "ruleIndex": rule_index[finding.rule_id],
                "level": SARIF_LEVELS[finding.severity],
                "message": {"text": f"{finding.title}: {finding.detail}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.file},
                            "region": {"startLine": finding.line},
                        }
                    }
                ],
                "properties": {
                    "severity": finding.severity,
                    "line": finding.line,
                    "stage_index": finding.stage_index,
                    "stage_name": finding.stage_name,
                    "evidence": finding.evidence,
                },
            }
        )
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "dockguard",
                        "version": __version__,
                        "informationUri": "https://github.com/Deelade/dockguard",
                        "rules": sarif_rules,
                    }
                },
                "results": results,
            }
        ],
    }


def format_sarif(result: ScanResult) -> str:
    return json.dumps(build_sarif(result), indent=2) + "\n"


def render(result: ScanResult, fmt: str) -> str:
    """Render a scan result in the requested format."""
    if fmt == "text":
        return format_text(result)
    if fmt == "json":
        return format_json(result)
    if fmt == "sarif":
        return format_sarif(result)
    raise ValueError(f"unknown format: {fmt}")


def format_rules_text(rules: tuple[Rule, ...] = RULES) -> str:
    """Plain text listing of every rule with its fix."""
    lines: list[str] = []
    for rule in rules:
        lines.append(f"{rule.id}  {rule.severity:<8}  {rule.title}")
        lines.append(f"    {rule.description}")
        lines.append(f"    Fix: {rule.remediation}")
    return "\n".join(lines) + "\n"
