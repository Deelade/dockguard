"""Data models shared by the dockguard modules."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low")
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


class DockError(Exception):
    """Raised when a Dockerfile cannot be read, parsed or understood."""


@dataclass(frozen=True)
class Rule:
    """Metadata for one detection rule."""

    id: str
    title: str
    severity: str
    description: str
    remediation: str
    security_severity: str
    tags: tuple[str, ...]


@dataclass(frozen=True)
class ImageRef:
    """Parsed base image reference such as ``python:3.12-slim@sha256:...``."""

    raw: str
    name: str
    tag: str | None
    digest: str | None
    unresolved: bool = False
    is_scratch: bool = False


@dataclass(frozen=True)
class Instruction:
    """One logical Dockerfile instruction."""

    keyword: str
    args: str
    line: int
    stage_index: int
    flags: tuple[tuple[str, str], ...] = ()
    json_args: tuple[str, ...] | None = None

    def flag_names(self) -> tuple[str, ...]:
        return tuple(name for name, _ in self.flags)

    def flag(self, name: str) -> str | None:
        for key, value in self.flags:
            if key == name:
                return value
        return None


@dataclass(frozen=True)
class Stage:
    """One build stage, starting at a FROM instruction."""

    index: int
    base_image: str
    alias: str | None
    from_line: int
    ref: ImageRef
    instructions: tuple[Instruction, ...] = ()


@dataclass(frozen=True)
class Dockerfile:
    """Parsed Dockerfile with every instruction and build stage."""

    file: str
    instructions: tuple[Instruction, ...]
    stages: tuple[Stage, ...]


@dataclass(frozen=True)
class Finding:
    """One rule hit on one instruction or one stage."""

    rule_id: str
    severity: str
    file: str
    line: int
    stage_index: int
    stage_name: str | None
    title: str
    detail: str
    remediation: str
    evidence: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "file": self.file,
            "line": self.line,
            "stage_index": self.stage_index,
            "stage_name": self.stage_name,
            "title": self.title,
            "detail": self.detail,
            "remediation": self.remediation,
            "evidence": self.evidence,
        }


@dataclass(frozen=True)
class ScanResult:
    """Result of scanning one Dockerfile or a directory of Dockerfiles."""

    files_scanned: int
    findings: tuple[Finding, ...] = field(default_factory=tuple)

    def summary(self) -> dict[str, int]:
        counts: dict[str, int] = {"total": len(self.findings)}
        for severity in SEVERITIES:
            counts[severity] = sum(1 for f in self.findings if f.severity == severity)
        return counts
