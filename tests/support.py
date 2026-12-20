"""Shared helpers for the dockguard test suite."""

from dockguard.parser import parse_dockerfile
from dockguard.rules import evaluate_dockerfile

PINNED_DIGEST = "sha256:" + "a" * 64
PINNED_BASE = f"FROM python:3.12-slim@{PINNED_DIGEST}"
CLEAN_FINAL = f"{PINNED_BASE}\nUSER app\nHEALTHCHECK CMD [\"true\"]\n"


def findings_for(text, label="test.Dockerfile"):
    """Parse Dockerfile text and evaluate all rules."""
    return evaluate_dockerfile(parse_dockerfile(text, label))


def ids(findings):
    """Return the rule IDs of findings in order."""
    return [finding.rule_id for finding in findings]


def findings_for_rule(text, rule_id, label="test.Dockerfile"):
    """Return only findings for one rule ID."""
    return [
        finding
        for finding in findings_for(text, label)
        if finding.rule_id == rule_id
    ]
