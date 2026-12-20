# DockGuard

[![CI](https://github.com/Deelade/dockguard/actions/workflows/ci.yml/badge.svg)](https://github.com/Deelade/dockguard/actions/workflows/ci.yml)

Security linter for Dockerfiles. DockGuard parses a Dockerfile, flags 16 build and runtime risks mapped to stable IDs and severities, and reports them as text, JSON or SARIF 2.1.0 for code scanning. Written in Python 3.10+ with zero external dependencies.

## Why

A Dockerfile decides which base image, packages, secrets and privileges end up in a container. Common mistakes are easy to miss in review: `ENV PASSWORD=...` baked into an image layer, `curl ... | sh` in a RUN step, root users and `chmod 777`, unpinned packages, or a copy of `id_rsa` and `.env` in the build context. DockGuard is a fast offline check that runs in a terminal or a CI job before an image is built.

## How it works

1. **Parse** the Dockerfile: comments and blank lines, parser directives (`# escape=`), backslash or backtick line continuations, multi-stage `FROM ... AS name` stages, `--flag=value` options, JSON exec form and shell form, and `ARG` defaults expanded in `FROM`.
2. **Evaluate** every instruction against the rule catalog. Build stages are tracked separately: runtime rules (`USER`, `HEALTHCHECK`, `--chown`, `EXPOSE`) apply to the final stage only, while secret, package, copy and command rules apply to every stage.
3. **Report** findings sorted by severity (critical, high, medium, low), then line and rule ID. Each finding has the instruction line, detail, evidence and a concrete fix. Secret values are never printed; findings name the variable only.

## Requirements

Python 3.10 or newer. No third-party packages.

## Usage

Run from the repository root:

```
python -m dockguard scan PATH [--format text|json|sarif] [--min-severity critical|high|medium|low] [-o FILE]
python -m dockguard rules
python -m dockguard --version
```

`PATH` can be a single Dockerfile or a directory (searched recursively for files named `Dockerfile`, `Dockerfile.*` or `*.dockerfile`, sorted by path). `--fail-on` is accepted as an alias for `--min-severity`.

### Example: scan the bundled Dockerfiles

```
$ python -m dockguard scan examples
dockguard 1.0.0: scanned 4 files, 27 findings (critical 2, high 8, medium 5, low 12)

[CRITICAL] DOCK-001 Secret literal in ENV or ARG - examples/secrets.Dockerfile:3
  ENV stores literal secret value(s) for: DATABASE_PASSWORD.
  Evidence: variables=["DATABASE_PASSWORD"]; instruction=ENV
  Fix: Remove the literal value. Read the secret at runtime from a secret manager or inject it with a build secret mount.

[CRITICAL] DOCK-001 Secret literal in ENV or ARG - examples/secrets.Dockerfile:4
  ARG stores literal secret value(s) for: GITHUB_TOKEN.
  Evidence: variables=["GITHUB_TOKEN"]; instruction=ARG
  Fix: Remove the literal value. Read the secret at runtime from a secret manager or inject it with a build secret mount.
...
[LOW] DOCK-004 Base image not pinned by digest - examples/secrets.Dockerfile:2
  Base image `python:3.12-slim` is tagged but not pinned by a digest, so the image content can change between builds.
  Evidence: image=python:3.12-slim; tag=3.12-slim
  Fix: Pin the image with its digest, for example `FROM python:3.12-slim@sha256:<digest>`.
```

That run exits with code `1` because findings at or above the default `--min-severity high` threshold exist.

### Example: clean multi-stage Dockerfile

```
$ python -m dockguard scan examples/clean.Dockerfile
dockguard 1.0.0: scanned 1 file, 0 findings (critical 0, high 0, medium 0, low 0)

No findings.
```

This run exits with code `0`.

### Bundled examples

| File | What it contains | Findings |
| --- | --- | --- |
| `examples/clean.Dockerfile` | multi-stage Python build, `ARG`-expanded digest-pinned base, non-root `USER`, `HEALTHCHECK`, `--chown` | 0 |
| `examples/root-latest.Dockerfile` | `ubuntu:latest`, no `USER`, unpinned apt packages, no cache cleanup, no health check | 7 (0 critical, 1 high, 2 medium, 4 low) |
| `examples/secrets.Dockerfile` | literal `ENV`/`ARG` secrets, copied `id_rsa`, `.env` and `credentials.json` | 6 (2 critical, 3 high, 0 medium, 1 low) |
| `examples/bad-practices.Dockerfile` | `curl | sh`, `sudo`, `chmod 777`, `ADD` local and remote files, `USER root`, exposed ports 22 and 2375 | 14 (0 critical, 4 high, 3 medium, 7 low) |

### Other formats

```
$ python -m dockguard scan examples/secrets.Dockerfile --format json
{
  "tool": "dockguard",
  "version": "1.0.0",
  "files_scanned": 1,
  "summary": {
    "total": 6,
    "critical": 2,
    "high": 3,
    "medium": 0,
    "low": 1
  },
  "findings": [
    {
      "rule_id": "DOCK-001",
      "severity": "critical",
      "file": "examples/secrets.Dockerfile",
      "line": 3,
      "stage_index": 0,
      "stage_name": null,
      "title": "Secret literal in ENV or ARG",
      ...
```

`--format sarif` emits a SARIF 2.1.0 log with rule metadata (title, description, help text, `security-severity`, tags and default level) and one result per finding with file, start line and evidence properties. For `examples/secrets.Dockerfile` it contains 16 rules and 6 results. Use `-o report.sarif` to write to a file instead of stdout.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Scan completed, no finding at or above `--min-severity` (default `high`) |
| `1` | Scan completed and at least one finding is at or above `--min-severity` |
| `2` | Usage, I/O or parse error (missing path, invalid Dockerfile, no `FROM`, bad flag) |

## Rules

| ID | Severity | Detects |
| --- | --- | --- |
| DOCK-001 | critical | Secret-like variable (`PASSWORD`, `SECRET`, `TOKEN`, `API_KEY`, `ACCESS_KEY`, `CREDENTIAL`, ...) set to a literal value in `ENV` or `ARG`, in any stage |
| DOCK-002 | high | Final stage has no `USER`, or its last `USER` is `root`, `0`, `root:*` or `0:*` |
| DOCK-003 | medium | Base image uses the `latest` tag or no tag (in any build stage) |
| DOCK-004 | low | Base image has a version tag but no `@sha256:` digest (in any build stage) |
| DOCK-005 | medium | `ADD` copies local files instead of `COPY` |
| DOCK-006 | high | `RUN` pipes a remote script to a shell: `curl`/`wget` `|` `sh`/`bash`/..., process substitution or `sh -c "$(curl ...)"` |
| DOCK-007 | medium | `apt`, `apk` or `pip` installs packages without exact version pins (`=`, `==`) |
| DOCK-008 | low | Package caches left in the image: apt lists, apk cache, pip cache, yum/dnf cache |
| DOCK-009 | low | `apt-get install` / `apt install` without `--no-install-recommends` |
| DOCK-010 | high | `sudo` used as a command in `RUN` |
| DOCK-011 | high | `chmod` sets world-writable permissions (`777`, `666`, `o+w`, `a+w`, `+w`, `a+rwx`, ...) |
| DOCK-012 | high | `COPY`/`ADD` copies sensitive paths: `id_rsa`, `id_ed25519`, `.env`, `.env.production`, `.git`, `credentials.json`, `.aws/credentials`, in any stage |
| DOCK-013 | low | Final stage has no `HEALTHCHECK` or sets `HEALTHCHECK NONE` (skipped for `FROM scratch`) |
| DOCK-014 | low | `ADD` downloads a remote URL |
| DOCK-015 | medium | Final stage `EXPOSE`s a sensitive port: 22, 23, 3389 or 2375 |
| DOCK-016 | low | `COPY`/`ADD` in the final stage runs without `--chown` |

Every finding carries the rule ID, severity, file, instruction line, stage index and stage alias (when the stage has a name), plain detail, evidence and a concrete fix. There is at most one finding per rule per instruction (or per stage for DOCK-002 and DOCK-013).

## Project layout

```
dockguard/
  __init__.py    version
  __main__.py    python -m dockguard entry point
  models.py      Rule, ImageRef, Instruction, Stage, Dockerfile, Finding, ScanResult, DockError
  parser.py      logical lines, instructions, flags, stages, ARG expansion, image references
  rules.py       rule catalog, shell command analysis, rule checks
  engine.py      Dockerfile loading, directory scan, sorting
  formats.py     text, JSON and SARIF 2.1.0 renderers
  cli.py         argparse CLI and exit codes
tests/           unittest suite (319 tests)
examples/        four sample Dockerfiles
```

## Tests

```
python -m unittest discover -s tests -v
```

The suite has 319 tests and covers the parser (continuations, directives, flags, stages, `ARG` expansion, errors), every helper (image references, `ENV`/`ARG` forms, shell segmentation, package analysis, sudo, remote scripts, world-writable modes, sensitive paths), every rule with positive and negative cases, multi-stage behavior, directory scanning and sorting, all three output formats, SARIF rule metadata and result mapping, and CLI exit codes and thresholds. CI runs the same tests and demo commands on Python 3.10, 3.11 and 3.12.

## Limitations

- Static text analysis only. It does not run `docker build`, talk to a registry, inspect image layers or scan packages for CVEs.
- `ARG` defaults declared before `FROM` are expanded in image references; other variables are not expanded. Unresolved image references (containing `$`) skip DOCK-003 and DOCK-004, and `USER $VAR` skips DOCK-002.
- Package checks are heuristics for common `apt-get`/`apt`, `apk`, `pip`/`pip3`/`python -m pip` and `yum`/`dnf`/`microdnf` invocations. Heredocs, shell functions, subshells and builds hidden behind wrapper scripts are not interpreted.
- Version pin checks look for `=` (apt, apk) or `==` (pip) in each package argument. `-r requirements.txt` files are not read, so hash-pinned requirements files pass.
- Secret detection is name-based (`PASSWORD`, `TOKEN`, `SECRET`, ...). Unusual variable names are not detected, and values containing `$` are treated as references, not literals. Secret values are never printed.
- `DOCK-012` matches sensitive path names in `COPY`/`ADD` sources only; files added by `RUN` commands are not tracked.
- Findings point to the first line of an instruction; SARIF reports that line as `startLine`.

## License

MIT. See [LICENSE](LICENSE).
