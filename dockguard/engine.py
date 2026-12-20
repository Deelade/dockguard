"""Dockerfile loading and scanning."""

from __future__ import annotations

from pathlib import Path

from .models import DockError, Dockerfile, SEVERITY_RANK, ScanResult
from .parser import parse_dockerfile
from .rules import evaluate_dockerfile


def is_dockerfile_name(name: str) -> bool:
    """True for names such as ``Dockerfile``, ``Dockerfile.prod`` or ``app.Dockerfile``."""
    lower = name.lower()
    return (
        lower == "dockerfile"
        or lower.startswith("dockerfile.")
        or lower.endswith(".dockerfile")
    )


def load_dockerfile(path: Path, label: str | None = None) -> Dockerfile:
    """Read and parse one Dockerfile."""
    label = label or path.as_posix()
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise DockError(f"{label}: file is not valid UTF-8 text") from exc
    except OSError as exc:
        raise DockError(
            f"{label}: cannot read file: {exc.strerror or exc}"
        ) from exc
    return parse_dockerfile(text, label)


def scan_path(path: str | Path) -> ScanResult:
    """Scan one Dockerfile or every Dockerfile under a directory."""
    root = Path(path)
    if not root.exists():
        raise DockError(f"{root}: no such file or directory")

    if root.is_dir():
        files = sorted(
            (
                candidate
                for candidate in root.rglob("*")
                if candidate.is_file() and is_dockerfile_name(candidate.name)
            ),
            key=lambda candidate: candidate.as_posix(),
        )
        if not files:
            raise DockError(f"{root}: no Dockerfiles found")
    else:
        files = [root]

    findings = []
    for file_path in files:
        label = file_path.as_posix()
        dock = load_dockerfile(file_path, label)
        findings.extend(evaluate_dockerfile(dock))

    findings.sort(
        key=lambda f: (-SEVERITY_RANK[f.severity], f.file, f.line, f.rule_id)
    )
    return ScanResult(files_scanned=len(files), findings=tuple(findings))
