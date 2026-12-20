"""Detection rules and Dockerfile evaluation for dockguard."""

from __future__ import annotations

import re
import shlex

from .models import (
    Dockerfile,
    Finding,
    Instruction,
    Rule,
    SEVERITY_RANK,
    Stage,
)
from .parser import (
    instruction_tokens,
    parse_arg_pairs,
    parse_env_pairs,
)

SENSITIVE_PORTS = ("22", "23", "3389", "2375")
SENSITIVE_VAR_WORDS = (
    "PASSWORD",
    "PASSWD",
    "SECRET",
    "TOKEN",
    "API_KEY",
    "APIKEY",
    "ACCESS_KEY",
    "PRIVATE_KEY",
    "CREDENTIAL",
)
SAFE_FILE_SUFFIXES = frozenset({"example", "sample", "template", "dist"})

APT_VALUE_FLAGS = frozenset(
    {"-o", "-t", "--option", "--target-release", "-c", "--config-file"}
)
APK_VALUE_FLAGS = frozenset(
    {
        "--repository",
        "-X",
        "--virtual",
        "-t",
        "--arch",
        "--root",
        "-p",
        "--keys-dir",
        "--repositories-file",
    }
)
PIP_VALUE_FLAGS = frozenset(
    {
        "-r",
        "--requirement",
        "-c",
        "--constraint",
        "-e",
        "--editable",
        "-i",
        "--index-url",
        "--extra-index-url",
        "-f",
        "--find-links",
        "-t",
        "--target",
        "--platform",
        "--python-version",
        "--implementation",
        "--abi",
        "--prefix",
        "--root",
        "--src",
        "--upgrade-strategy",
        "--no-binary",
        "--only-binary",
        "--progress-bar",
        "--log",
        "--cache-dir",
        "--config-settings",
        "-C",
        "--global-option",
        "--install-option",
        "--build-option",
    }
)

RULES: tuple[Rule, ...] = (
    Rule(
        id="DOCK-001",
        title="Secret literal in ENV or ARG",
        severity="critical",
        description=(
            "ENV or ARG sets a variable with a secret-like name (password, secret, "
            "token, API key, credential) to a literal value, which is stored in the "
            "image metadata and build history."
        ),
        remediation=(
            "Remove the literal value. Read the secret at runtime from a secret "
            "manager or inject it with a build secret mount."
        ),
        security_severity="9.0",
        tags=("security", "secrets", "docker", "credentials"),
    ),
    Rule(
        id="DOCK-002",
        title="Container runs as root",
        severity="high",
        description=(
            "The final stage has no USER instruction, or its last USER instruction "
            "sets root or UID 0, so the container runs as root."
        ),
        remediation=(
            "Create an unprivileged user in the final stage and switch to it with "
            "`USER app` (or a numeric UID) before the entry point."
        ),
        security_severity="8.0",
        tags=("security", "docker", "privilege"),
    ),
    Rule(
        id="DOCK-003",
        title="Base image uses latest or no tag",
        severity="medium",
        description=(
            "FROM uses an image with the `latest` tag or no tag, so the base image "
            "content changes without warning between builds."
        ),
        remediation=(
            "Use a specific version tag such as `python:3.12-slim` and pin it to a "
            "digest for repeatable builds."
        ),
        security_severity="5.5",
        tags=("security", "docker", "supply-chain"),
    ),
    Rule(
        id="DOCK-004",
        title="Base image not pinned by digest",
        severity="low",
        description=(
            "FROM uses a version tag without an `@sha256:` digest, so the tag can "
            "point to new image content later."
        ),
        remediation=(
            "Pin the image with its digest, for example "
            "`FROM python:3.12-slim@sha256:<digest>`."
        ),
        security_severity="3.0",
        tags=("security", "docker", "supply-chain"),
    ),
    Rule(
        id="DOCK-005",
        title="ADD used for local files",
        severity="medium",
        description=(
            "ADD copies local files into the image. COPY is clearer, does not "
            "auto-extract archives and does not fetch URLs."
        ),
        remediation="Replace `ADD <src> <dst>` with `COPY <src> <dst>` for local files.",
        security_severity="5.0",
        tags=("security", "docker", "best-practice"),
    ),
    Rule(
        id="DOCK-006",
        title="Remote script piped to a shell",
        severity="high",
        description=(
            "RUN downloads a remote script with curl or wget and executes it with a "
            "shell. The remote content can change at any time without review."
        ),
        remediation=(
            "Download a pinned release, verify its checksum, then execute it, or "
            "copy a reviewed script from the build context."
        ),
        security_severity="8.0",
        tags=("security", "docker", "supply-chain"),
    ),
    Rule(
        id="DOCK-007",
        title="Packages installed without version pins",
        severity="medium",
        description=(
            "apt, apk or pip installs packages without exact version pins, so a "
            "later build can pull different code."
        ),
        remediation=(
            "Pin every package to an exact version, for example `curl=8.5.0-2`, "
            "`apk add curl=8.5.0-r0` or `pip install requests==2.32.3`."
        ),
        security_severity="5.5",
        tags=("security", "docker", "supply-chain"),
    ),
    Rule(
        id="DOCK-008",
        title="Package caches left in the image",
        severity="low",
        description=(
            "A package install keeps its download cache in the image layer: apt "
            "lists, apk cache, pip cache or yum/dnf cache."
        ),
        remediation=(
            "Use `--no-cache-dir` for pip, `--no-cache` for apk, and remove apt "
            "lists or yum/dnf caches in the same RUN step."
        ),
        security_severity="3.0",
        tags=("security", "docker", "image-size"),
    ),
    Rule(
        id="DOCK-009",
        title="apt install without --no-install-recommends",
        severity="low",
        description=(
            "apt-get install runs without `--no-install-recommends`, so extra "
            "recommended packages are installed and enlarge the attack surface."
        ),
        remediation="Add `--no-install-recommends` to every apt-get install command.",
        security_severity="2.5",
        tags=("security", "docker", "best-practice"),
    ),
    Rule(
        id="DOCK-010",
        title="sudo used in RUN",
        severity="high",
        description=(
            "RUN calls sudo. Image builds already run as root, and sudo adds a "
            "setuid binary that widens the attack surface."
        ),
        remediation="Remove sudo from RUN commands and drop privileges with USER.",
        security_severity="7.0",
        tags=("security", "docker", "privilege"),
    ),
    Rule(
        id="DOCK-011",
        title="World-writable permissions with chmod",
        severity="high",
        description=(
            "chmod sets world-writable permissions such as 777, 666, o+w or a+w, so "
            "any process in the container can modify the target files."
        ),
        remediation=(
            "Grant only the permissions the app needs, for example `chmod 750` or "
            "`chmod u+rwX`, and change ownership with `--chown`."
        ),
        security_severity="7.5",
        tags=("security", "docker", "permissions"),
    ),
    Rule(
        id="DOCK-012",
        title="Sensitive file copied into the image",
        severity="high",
        description=(
            "COPY or ADD places a sensitive file into the image: private keys, "
            ".env files, .git metadata, credentials or cloud config."
        ),
        remediation=(
            "Keep sensitive files out of the build context, add them to "
            ".dockerignore, and mount secrets at runtime instead."
        ),
        security_severity="8.5",
        tags=("security", "secrets", "docker"),
    ),
    Rule(
        id="DOCK-013",
        title="Final stage has no HEALTHCHECK",
        severity="low",
        description=(
            "The final stage has no HEALTHCHECK instruction (or disables it with "
            "HEALTHCHECK NONE), so orchestrators cannot detect unhealthy containers."
        ),
        remediation=(
            "Add a HEALTHCHECK such as `HEALTHCHECK CMD [\"curl\", \"-f\", "
            "\"http://localhost:8080/healthz\"]` or a small probe script."
        ),
        security_severity="2.5",
        tags=("security", "docker", "reliability"),
    ),
    Rule(
        id="DOCK-014",
        title="ADD downloads a remote URL",
        severity="low",
        description=(
            "ADD fetches a remote URL without a checksum, so the downloaded content "
            "is not verified."
        ),
        remediation=(
            "Download the file in a RUN step with curl or wget, verify its checksum, "
            "then unpack it."
        ),
        security_severity="3.5",
        tags=("security", "docker", "supply-chain"),
    ),
    Rule(
        id="DOCK-015",
        title="Sensitive port exposed",
        severity="medium",
        description=(
            "The final stage exposes a port commonly used by remote administration "
            "or an unauthenticated daemon: 22, 23, 3389 or 2375."
        ),
        remediation=(
            "Remove the EXPOSE line for the sensitive port and reach the service "
            "through a private network or an authenticated proxy."
        ),
        security_severity="5.5",
        tags=("security", "docker", "network"),
    ),
    Rule(
        id="DOCK-016",
        title="Files copied without --chown",
        severity="low",
        description=(
            "COPY or ADD in the final stage runs without `--chown`, so the copied "
            "files are owned by root."
        ),
        remediation="Add `--chown=<user>:<group>` to COPY and ADD in the final stage.",
        security_severity="2.0",
        tags=("security", "docker", "permissions"),
    ),
)

RULE_BY_ID = {rule.id: rule for rule in RULES}


def _finding(
    rule: Rule,
    dock: Dockerfile,
    line: int,
    stage_index: int,
    stage_name: str | None,
    detail: str,
    evidence: dict,
) -> Finding:
    return Finding(
        rule_id=rule.id,
        severity=rule.severity,
        file=dock.file,
        line=line,
        stage_index=stage_index,
        stage_name=stage_name,
        title=rule.title,
        detail=detail,
        remediation=rule.remediation,
        evidence=evidence,
    )


# ---------------------------------------------------------------------------
# Instruction helpers


def run_command_text(instruction: Instruction) -> str:
    """Return the shell command text of a RUN instruction."""
    if instruction.json_args is not None:
        return " ".join(instruction.json_args)
    return instruction.args


def split_copy_instruction(instruction: Instruction) -> tuple[list[str], str]:
    """Return ``(sources, destination)`` for a COPY or ADD instruction."""
    tokens = instruction_tokens(instruction)
    if len(tokens) < 2:
        return [], ""
    return tokens[:-1], tokens[-1]


def sensitive_var_name(name: str) -> bool:
    """True when a variable name looks like it holds a secret."""
    upper = name.upper()
    return any(word in upper for word in SENSITIVE_VAR_WORDS)


def is_literal_secret_value(value: str) -> bool:
    """True when a value is a literal (not empty and not a variable reference)."""
    text = value.strip()
    return bool(text) and "$" not in text


def secret_variables(instruction: Instruction) -> list[str]:
    """Names of secret-like variables that receive a literal value."""
    if instruction.keyword == "ENV":
        candidates = list(parse_env_pairs(instruction.args))
    elif instruction.keyword == "ARG":
        candidates = [
            (name, value)
            for name, value in parse_arg_pairs(instruction.args)
            if value is not None
        ]
    else:
        return []
    names: list[str] = []
    for name, value in candidates:
        if sensitive_var_name(name) and is_literal_secret_value(value):
            names.append(name)
    return names


def sensitive_source_paths(sources: list[str]) -> list[str]:
    """Return the source paths that point at sensitive files or directories."""
    hits: list[str] = []
    for source in sources:
        normalized = source.replace("\\", "/")
        components = [
            part for part in normalized.split("/") if part not in ("", ".", "..")
        ]
        hit = False
        for component in components:
            name = component.lower()
            if name in (
                ".git",
                ".env",
                "id_rsa",
                "id_dsa",
                "id_ecdsa",
                "id_ed25519",
                ".git-credentials",
                "credentials",
                ".aws",
            ):
                hit = True
            elif name.startswith(".env."):
                if name[len(".env."):] not in SAFE_FILE_SUFFIXES:
                    hit = True
            elif name.startswith("credentials."):
                if name[len("credentials."):] not in SAFE_FILE_SUFFIXES:
                    hit = True
        if hit:
            hits.append(source)
    return hits


def is_world_writable_mode(mode: str) -> bool:
    """True when a chmod mode gives write permission to other users."""
    value = mode.strip()
    if not value:
        return False
    if re.fullmatch(r"0?[0-7]{3,4}", value):
        return bool(int(value[-1]) & 2)
    for clause in value.split(","):
        match = re.fullmatch(r"([ugoa]*)([+=-])([rwxXst]*)", clause)
        if not match:
            continue
        who, op, perms = match.groups()
        if op == "-" or "w" not in perms:
            continue
        if who == "" or "a" in who or "o" in who:
            return True
    return False


# ---------------------------------------------------------------------------
# Shell command analysis


def split_shell_segments(cmd: str) -> list[list[str]]:
    """Split a shell command on ``;``, ``&&``, ``||``, ``|`` and newlines."""
    raw_segments: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    index = 0
    length = len(cmd)
    while index < length:
        ch = cmd[index]
        if quote is not None:
            buf.append(ch)
            if ch == "\\" and quote == '"' and index + 1 < length:
                buf.append(cmd[index + 1])
                index += 2
                continue
            if ch == quote:
                quote = None
            index += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            index += 1
            continue
        if ch == "\\" and index + 1 < length:
            buf.append(ch)
            buf.append(cmd[index + 1])
            index += 2
            continue
        if ch in (";", "\n"):
            raw_segments.append("".join(buf))
            buf = []
            index += 1
            continue
        if cmd.startswith("&&", index) or cmd.startswith("||", index):
            raw_segments.append("".join(buf))
            buf = []
            index += 2
            continue
        if ch == "|":
            raw_segments.append("".join(buf))
            buf = []
            index += 1
            continue
        buf.append(ch)
        index += 1
    raw_segments.append("".join(buf))

    segments: list[list[str]] = []
    for raw in raw_segments:
        text = raw.strip()
        if not text:
            continue
        try:
            tokens = shlex.split(text)
        except ValueError:
            tokens = text.split()
        if tokens:
            segments.append(tokens)
    return segments


_ASSIGNMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_REDIRECT_RE = re.compile(r"^[0-9]*[<>]")
_PIP_RE = re.compile(r"^pip\d*(?:\.\d+)?$")
_PYTHON_RE = re.compile(r"^python\d*(?:\.\d+)?$")


def _strip_command_prefix(tokens: list[str]) -> list[str]:
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token in ("sudo", "env", "command", "exec"):
            index += 1
            if token == "sudo":
                while index < len(tokens) and tokens[index].startswith("-"):
                    index += 1
            continue
        if _ASSIGNMENT_RE.match(token):
            index += 1
            continue
        break
    return tokens[index:]


def _is_redirect(token: str) -> bool:
    return token in ("|", "&") or _REDIRECT_RE.match(token) is not None


def _collect_packages(
    tokens: list[str], start: int, value_flags: frozenset[str]
) -> list[str]:
    packages: list[str] = []
    index = start
    while index < len(tokens):
        token = tokens[index]
        if _is_redirect(token):
            break
        if token.startswith("-"):
            if "=" in token:
                index += 1
                continue
            if token in value_flags:
                index += 2
                continue
            index += 1
            continue
        packages.append(token)
        index += 1
    return packages


def _find_subcommand(tokens: list[str], names: tuple[str, ...], sub: str) -> int | None:
    for index, token in enumerate(tokens):
        if token.rsplit("/", 1)[-1] in names:
            for position in range(index + 1, len(tokens)):
                if tokens[position] == sub:
                    return position
    return None


def _pip_install_start(tokens: list[str]) -> int | None:
    count = len(tokens)
    for index, token in enumerate(tokens):
        base = token.rsplit("/", 1)[-1]
        if _PIP_RE.match(base):
            for position in range(index + 1, count):
                if tokens[position] == "install":
                    return position + 1
                if not tokens[position].startswith("-"):
                    break
        elif _PYTHON_RE.match(base):
            if (
                index + 2 < count
                and tokens[index + 1] == "-m"
                and _PIP_RE.match(tokens[index + 2].rsplit("/", 1)[-1])
            ):
                for position in range(index + 3, count):
                    if tokens[position] == "install":
                        return position + 1
                    if not tokens[position].startswith("-"):
                        break
    return None


def _pip_packages(tokens: list[str], start: int) -> list[str]:
    """Collect pip package arguments, skipping flags and direct URL references."""
    packages: list[str] = []
    index = start
    while index < len(tokens):
        token = tokens[index]
        if _is_redirect(token):
            break
        if token.startswith("-"):
            if "=" in token:
                index += 1
                continue
            if token in PIP_VALUE_FLAGS:
                index += 2
                continue
            index += 1
            continue
        if index + 1 < len(tokens) and tokens[index + 1] == "@":
            index += 3
            continue
        if "@" in token:
            index += 1
            continue
        packages.append(token)
        index += 1
    return packages


def _is_local_pip_target(token: str) -> bool:
    if token.startswith((".", "/", "~")):
        return True
    if "://" in token or token.startswith(("git+", "hg+", "svn+", "bzr+", "file:")):
        return True
    if "*" in token or "$" in token:
        return True
    if token.endswith((".whl", ".tar.gz", ".zip", ".tgz")):
        return True
    return False


def _unique(items: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


def analyze_run_command(cmd: str) -> dict:
    """Find unpinned packages, missing cache cleanup and apt flag issues in RUN."""
    unpinned: list[str] = []
    cache_missing: list[str] = []
    apt_no_recommends = False
    saw_apt = False
    saw_apk = False
    saw_pip = False
    saw_yum = False

    for tokens in split_shell_segments(cmd):
        cmd_tokens = _strip_command_prefix(tokens)
        if not cmd_tokens:
            continue
        base0 = cmd_tokens[0].rsplit("/", 1)[-1]
        if base0 in ("apt-get", "apt"):
            position = _find_subcommand(cmd_tokens, ("apt-get", "apt"), "install")
            if position is not None:
                saw_apt = True
                if "--no-install-recommends" not in cmd_tokens:
                    apt_no_recommends = True
                for package in _collect_packages(
                    cmd_tokens, position + 1, APT_VALUE_FLAGS
                ):
                    if "=" not in package:
                        unpinned.append(f"apt:{package}")
        elif base0 == "apk":
            position = _find_subcommand(cmd_tokens, ("apk",), "add")
            if position is not None:
                saw_apk = True
                for package in _collect_packages(
                    cmd_tokens, position + 1, APK_VALUE_FLAGS
                ):
                    if "=" not in package:
                        unpinned.append(f"apk:{package}")
        elif base0 in ("yum", "dnf", "microdnf"):
            position = _find_subcommand(
                cmd_tokens, ("yum", "dnf", "microdnf"), "install"
            )
            if position is not None:
                saw_yum = True
        else:
            start = _pip_install_start(cmd_tokens)
            if start is not None:
                saw_pip = True
                for package in _pip_packages(cmd_tokens, start):
                    if _is_local_pip_target(package):
                        continue
                    if "==" not in package:
                        unpinned.append(f"pip:{package}")

    if saw_apt and not re.search(r"rm\s+(?:-\w+\s+)*/var/lib/apt/lists", cmd):
        cache_missing.append("apt lists cleanup")
    if (
        saw_apk
        and re.search(r"(?:^|\s)--no-cache(?:\s|$)", cmd) is None
        and not re.search(r"rm\s+(?:-\w+\s+)*/var/cache/apk", cmd)
    ):
        cache_missing.append("apk cache")
    if saw_pip and re.search(r"(?:^|\s)--no-cache-dir(?:\s|$)", cmd) is None:
        cache_missing.append("pip --no-cache-dir")
    if saw_yum and not re.search(r"(?:yum|dnf|microdnf)\s+clean\s+all", cmd):
        cache_missing.append("yum/dnf clean all")

    return {
        "unpinned": _unique(unpinned),
        "cache_missing": cache_missing,
        "apt_no_recommends": apt_no_recommends,
    }


_REMOTE_PIPE_RE = re.compile(
    r"(?:^|[;&|]\s*)(?:sudo\s+)?(?:curl|wget)\b[^|;&]*\|\s*(?:sudo\s+)?"
    r"(?:env\s+)?(?:sh|bash|zsh|dash|ash)\b",
    re.IGNORECASE,
)
_REMOTE_PROCSUB_RE = re.compile(
    r"\b(?:sh|bash|zsh|dash|ash)\s+<\(\s*(?:curl|wget)\b",
    re.IGNORECASE,
)
_REMOTE_CMDSUB_RE = re.compile(
    r"\b(?:sh|bash|zsh|dash|ash)\s+-c\s+[\"']?\$\(\s*(?:curl|wget)\b",
    re.IGNORECASE,
)
def uses_sudo(cmd: str) -> bool:
    """True when sudo is called as a command (not as a word or group name)."""
    for tokens in split_shell_segments(cmd):
        index = 0
        while index < len(tokens):
            token = tokens[index]
            if token in ("env", "command", "exec", "nohup", "time"):
                index += 1
                continue
            if _ASSIGNMENT_RE.match(token):
                index += 1
                continue
            break
        if index < len(tokens) and tokens[index].rsplit("/", 1)[-1] == "sudo":
            return True
    return False


def find_remote_script(cmd: str) -> str | None:
    """Return the matched snippet when a remote script is piped to a shell."""
    for pattern in (_REMOTE_PIPE_RE, _REMOTE_PROCSUB_RE, _REMOTE_CMDSUB_RE):
        match = pattern.search(cmd)
        if match:
            return match.group(0).strip()
    return None


def find_world_writable_modes(cmd: str) -> list[str]:
    """Return the world-writable chmod modes used in a shell command."""
    modes: list[str] = []
    for tokens in split_shell_segments(cmd):
        cmd_tokens = _strip_command_prefix(tokens)
        if not cmd_tokens:
            continue
        if cmd_tokens[0].rsplit("/", 1)[-1] != "chmod":
            continue
        mode: str | None = None
        for token in cmd_tokens[1:]:
            if _is_redirect(token):
                break
            if token.startswith("-"):
                continue
            mode = token
            break
        if mode is not None and is_world_writable_mode(mode):
            modes.append(mode)
    return _unique(modes)


# ---------------------------------------------------------------------------
# Rule checks


def _check_base_images(dock: Dockerfile) -> list[Finding]:
    findings: list[Finding] = []
    aliases: set[str] = set()
    for stage in dock.stages:
        ref = stage.ref
        is_stage_ref = ref.name.lower() in aliases and ref.tag is None and ref.digest is None
        skip = ref.unresolved or ref.is_scratch or is_stage_ref or not ref.name
        if not skip and ref.digest is None:
            if ref.tag is None or ref.tag.lower() == "latest":
                if ref.tag is None:
                    detail = (
                        f"Base image `{stage.base_image}` has no tag, so Docker "
                        "uses the moving `latest` tag."
                    )
                else:
                    detail = (
                        f"Base image `{stage.base_image}` uses the moving `latest` tag."
                    )
                findings.append(
                    _finding(
                        RULE_BY_ID["DOCK-003"],
                        dock,
                        stage.from_line,
                        stage.index,
                        stage.alias,
                        detail,
                        {"image": stage.base_image},
                    )
                )
            else:
                detail = (
                    f"Base image `{stage.base_image}` is tagged but not pinned by a "
                    "digest, so the image content can change between builds."
                )
                findings.append(
                    _finding(
                        RULE_BY_ID["DOCK-004"],
                        dock,
                        stage.from_line,
                        stage.index,
                        stage.alias,
                        detail,
                        {"image": stage.base_image, "tag": ref.tag},
                    )
                )
        if stage.alias:
            aliases.add(stage.alias)
    return findings


def _check_secret_literals(
    dock: Dockerfile, instr: Instruction, stage_name: str | None
) -> list[Finding]:
    names = secret_variables(instr)
    if not names:
        return []
    detail = (
        f"{instr.keyword} stores literal secret value(s) for: " + ", ".join(names) + "."
    )
    return [
        _finding(
            RULE_BY_ID["DOCK-001"],
            dock,
            instr.line,
            instr.stage_index,
            stage_name,
            detail,
            {"variables": names, "instruction": instr.keyword},
        )
    ]


def _check_add_local(
    dock: Dockerfile, instr: Instruction, stage_name: str | None
) -> list[Finding]:
    if instr.keyword != "ADD":
        return []
    sources, _ = split_copy_instruction(instr)
    local = [source for source in sources if "://" not in source]
    if not local:
        return []
    detail = "ADD copies local files; COPY is the clearer and safer choice for local files."
    return [
        _finding(
            RULE_BY_ID["DOCK-005"],
            dock,
            instr.line,
            instr.stage_index,
            stage_name,
            detail,
            {"sources": local, "instruction": instr.keyword},
        )
    ]


def _check_add_remote(
    dock: Dockerfile, instr: Instruction, stage_name: str | None
) -> list[Finding]:
    if instr.keyword != "ADD":
        return []
    sources, _ = split_copy_instruction(instr)
    remote = [source for source in sources if "://" in source]
    if not remote:
        return []
    detail = (
        "ADD downloads remote URLs directly without a checksum; fetch with curl or "
        "wget in a RUN step and verify the download."
    )
    return [
        _finding(
            RULE_BY_ID["DOCK-014"],
            dock,
            instr.line,
            instr.stage_index,
            stage_name,
            detail,
            {"urls": remote, "instruction": instr.keyword},
        )
    ]


def _check_sensitive_copy(
    dock: Dockerfile, instr: Instruction, stage_name: str | None
) -> list[Finding]:
    sources, _ = split_copy_instruction(instr)
    hits = sensitive_source_paths(sources)
    if not hits:
        return []
    detail = (
        f"{instr.keyword} copies sensitive path(s) into the image: " + ", ".join(hits) + "."
    )
    return [
        _finding(
            RULE_BY_ID["DOCK-012"],
            dock,
            instr.line,
            instr.stage_index,
            stage_name,
            detail,
            {"paths": hits, "instruction": instr.keyword},
        )
    ]


def _check_final_copy_chown(
    dock: Dockerfile, instr: Instruction, stage_name: str | None
) -> list[Finding]:
    if "chown" in instr.flag_names():
        return []
    sources, _ = split_copy_instruction(instr)
    detail = (
        f"{instr.keyword} copies files owned by root; add --chown=<user>:<group>."
    )
    return [
        _finding(
            RULE_BY_ID["DOCK-016"],
            dock,
            instr.line,
            instr.stage_index,
            stage_name,
            detail,
            {"instruction": instr.keyword, "sources": sources},
        )
    ]


def _check_remote_script(
    dock: Dockerfile, instr: Instruction, stage_name: str | None
) -> list[Finding]:
    snippet = find_remote_script(run_command_text(instr))
    if snippet is None:
        return []
    detail = (
        "RUN downloads a remote script and pipes it to a shell; the remote content "
        "can change without review."
    )
    return [
        _finding(
            RULE_BY_ID["DOCK-006"],
            dock,
            instr.line,
            instr.stage_index,
            stage_name,
            detail,
            {"command": snippet},
        )
    ]


def _check_packages(
    dock: Dockerfile, instr: Instruction, stage_name: str | None
) -> list[Finding]:
    findings: list[Finding] = []
    analysis = analyze_run_command(run_command_text(instr))
    if analysis["unpinned"]:
        detail = (
            "Packages are installed without exact version pins: "
            + ", ".join(analysis["unpinned"])
            + "."
        )
        findings.append(
            _finding(
                RULE_BY_ID["DOCK-007"],
                dock,
                instr.line,
                instr.stage_index,
                stage_name,
                detail,
                {"unpinned": analysis["unpinned"]},
            )
        )
    if analysis["cache_missing"]:
        detail = (
            "Package installs leave caches in the image layer: "
            + ", ".join(analysis["cache_missing"])
            + "."
        )
        findings.append(
            _finding(
                RULE_BY_ID["DOCK-008"],
                dock,
                instr.line,
                instr.stage_index,
                stage_name,
                detail,
                {"missing": analysis["cache_missing"]},
            )
        )
    if analysis["apt_no_recommends"]:
        detail = (
            "apt install runs without --no-install-recommends, so extra "
            "recommended packages are installed."
        )
        findings.append(
            _finding(
                RULE_BY_ID["DOCK-009"],
                dock,
                instr.line,
                instr.stage_index,
                stage_name,
                detail,
                {"missing_flag": "--no-install-recommends"},
            )
        )
    return findings


def _check_sudo(
    dock: Dockerfile, instr: Instruction, stage_name: str | None
) -> list[Finding]:
    command = run_command_text(instr)
    if not uses_sudo(command):
        return []
    detail = "RUN calls sudo; image builds already run as root and sudo adds a setuid binary."
    return [
        _finding(
            RULE_BY_ID["DOCK-010"],
            dock,
            instr.line,
            instr.stage_index,
            stage_name,
            detail,
            {"command": command},
        )
    ]


def _check_world_writable(
    dock: Dockerfile, instr: Instruction, stage_name: str | None
) -> list[Finding]:
    modes = find_world_writable_modes(run_command_text(instr))
    if not modes:
        return []
    detail = (
        "chmod sets world-writable permissions: " + ", ".join(modes) + "."
    )
    return [
        _finding(
            RULE_BY_ID["DOCK-011"],
            dock,
            instr.line,
            instr.stage_index,
            stage_name,
            detail,
            {"modes": modes},
        )
    ]


def _check_expose(
    dock: Dockerfile, instr: Instruction, stage_name: str | None
) -> list[Finding]:
    tokens = instr.args.split()
    matched = [token for token in tokens if token.split("/")[0] in SENSITIVE_PORTS]
    if not matched:
        return []
    detail = "Final stage exposes sensitive port(s): " + ", ".join(matched) + "."
    return [
        _finding(
            RULE_BY_ID["DOCK-015"],
            dock,
            instr.line,
            instr.stage_index,
            stage_name,
            detail,
            {"ports": matched},
        )
    ]


def _last_instruction(stage: Stage, keyword: str) -> Instruction | None:
    for instr in reversed(stage.instructions):
        if instr.keyword == keyword:
            return instr
    return None


def _check_root_user(dock: Dockerfile, stage: Stage) -> list[Finding]:
    user_instr = _last_instruction(stage, "USER")
    if user_instr is None:
        detail = "Final stage has no USER instruction, so the container runs as root."
        return [
            _finding(
                RULE_BY_ID["DOCK-002"],
                dock,
                stage.from_line,
                stage.index,
                stage.alias,
                detail,
                {"reason": "no USER instruction"},
            )
        ]
    tokens = instruction_tokens(user_instr)
    user_spec = tokens[0] if tokens else ""
    user = user_spec.split(":")[0].lower()
    if not user or user.startswith("$"):
        return []
    if user in ("root", "0"):
        detail = f"Final stage sets USER {user_spec}, so the container runs as root."
        return [
            _finding(
                RULE_BY_ID["DOCK-002"],
                dock,
                user_instr.line,
                stage.index,
                stage.alias,
                detail,
                {"user": user_spec},
            )
        ]
    return []


def _check_healthcheck(dock: Dockerfile, stage: Stage) -> list[Finding]:
    if stage.ref.is_scratch:
        return []
    health = _last_instruction(stage, "HEALTHCHECK")
    if health is None:
        detail = "Final stage has no HEALTHCHECK instruction."
        return [
            _finding(
                RULE_BY_ID["DOCK-013"],
                dock,
                stage.from_line,
                stage.index,
                stage.alias,
                detail,
                {"reason": "no HEALTHCHECK instruction"},
            )
        ]
    if health.args.strip().upper() == "NONE":
        detail = "Final stage disables its health check with HEALTHCHECK NONE."
        return [
            _finding(
                RULE_BY_ID["DOCK-013"],
                dock,
                health.line,
                stage.index,
                stage.alias,
                detail,
                {"reason": "HEALTHCHECK NONE"},
            )
        ]
    return []


def evaluate_dockerfile(dock: Dockerfile) -> list[Finding]:
    """Evaluate every rule against a parsed Dockerfile."""
    findings: list[Finding] = []
    stage_names = {stage.index: stage.alias for stage in dock.stages}
    final_stage = dock.stages[-1]

    findings.extend(_check_base_images(dock))

    for instr in dock.instructions:
        stage_name = stage_names.get(instr.stage_index)
        if instr.keyword in ("ENV", "ARG"):
            findings.extend(_check_secret_literals(dock, instr, stage_name))
        if instr.keyword in ("COPY", "ADD"):
            findings.extend(_check_add_local(dock, instr, stage_name))
            findings.extend(_check_add_remote(dock, instr, stage_name))
            findings.extend(_check_sensitive_copy(dock, instr, stage_name))
            if instr.stage_index == final_stage.index:
                findings.extend(_check_final_copy_chown(dock, instr, stage_name))
        if instr.keyword == "RUN":
            findings.extend(_check_remote_script(dock, instr, stage_name))
            findings.extend(_check_packages(dock, instr, stage_name))
            findings.extend(_check_sudo(dock, instr, stage_name))
            findings.extend(_check_world_writable(dock, instr, stage_name))
        if instr.keyword == "EXPOSE" and instr.stage_index == final_stage.index:
            findings.extend(_check_expose(dock, instr, stage_name))

    findings.extend(_check_root_user(dock, final_stage))
    findings.extend(_check_healthcheck(dock, final_stage))

    findings.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.line, f.rule_id))
    return findings
