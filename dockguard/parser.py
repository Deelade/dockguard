"""Dockerfile parser and shared instruction parsers for dockguard."""

from __future__ import annotations

import json
import re
import shlex
from dataclasses import dataclass, field
from typing import Iterator, Mapping

from .models import DockError, Dockerfile, ImageRef, Instruction, Stage

_DIRECTIVE_RE = re.compile(r"^#\s*([A-Za-z]+)\s*=\s*(.*?)\s*$")
_FLAG_RE = re.compile(r"^(--[A-Za-z0-9][A-Za-z0-9-]*)(?:=(\S+))?(?:\s+|$)")
_ALIAS_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._-]*$")
_VAR_RE = re.compile(
    r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?-([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)"
)


def logical_lines(text: str, label: str = "Dockerfile") -> Iterator[tuple[int, str]]:
    """Yield ``(line_number, logical_line)`` pairs with continuations joined."""
    lines = text.splitlines()
    escape = "\\"
    index = 0
    while index < len(lines):
        stripped = lines[index].strip()
        match = _DIRECTIVE_RE.match(stripped)
        if not match:
            break
        key = match.group(1).lower()
        value = match.group(2)
        if key == "escape":
            if value not in ("\\", "`"):
                raise DockError(
                    f"{label}: line {index + 1}: invalid escape directive {value!r}"
                )
            escape = value
        elif key not in ("syntax", "check"):
            break
        index += 1

    parts: list[str] = []
    start_line: int | None = None
    for number in range(index, len(lines)):
        raw = lines[number]
        stripped = raw.strip()
        if stripped.startswith("#") or not stripped:
            continue
        if start_line is None:
            start_line = number + 1
        rstem = raw.rstrip()
        if rstem.endswith(escape):
            parts.append(rstem[:-1])
            continue
        parts.append(raw)
        logical = "".join(parts).strip()
        parts = []
        if logical:
            yield start_line, logical
        start_line = None
    if parts:
        logical = "".join(parts).strip()
        if logical and start_line is not None:
            yield start_line, logical


def _split_keyword(logical: str) -> tuple[str, str]:
    parts = logical.split(None, 1)
    keyword = parts[0].upper()
    rest = parts[1].strip() if len(parts) > 1 else ""
    return keyword, rest


def instruction_tokens(instruction: Instruction) -> list[str]:
    """Split instruction arguments into tokens (exec form or shell words)."""
    if instruction.json_args is not None:
        return list(instruction.json_args)
    try:
        return shlex.split(instruction.args)
    except ValueError:
        return instruction.args.split()


def _parse_instruction(
    line: int, logical: str, stage_index: int, label: str
) -> Instruction:
    keyword, rest = _split_keyword(logical)
    flags: list[tuple[str, str]] = []
    remainder = rest
    while remainder.startswith("--"):
        match = _FLAG_RE.match(remainder)
        if not match:
            break
        flags.append((match.group(1)[2:], match.group(2) or ""))
        remainder = remainder[match.end():]
    remainder = remainder.strip()
    if not remainder:
        raise DockError(f"{label}: line {line}: {keyword} requires arguments")
    json_args: tuple[str, ...] | None = None
    if remainder.startswith("[") and remainder.endswith("]"):
        try:
            decoded = json.loads(remainder)
        except json.JSONDecodeError:
            decoded = None
        if isinstance(decoded, list) and all(isinstance(item, str) for item in decoded):
            json_args = tuple(decoded)
    instruction = Instruction(
        keyword=keyword,
        args=remainder,
        line=line,
        stage_index=stage_index,
        flags=tuple(flags),
        json_args=json_args,
    )
    if keyword in ("COPY", "ADD"):
        tokens = instruction_tokens(instruction)
        if len(tokens) < 2:
            raise DockError(
                f"{label}: line {line}: {keyword} requires at least a source and "
                "a destination"
            )
    return instruction


def parse_image_ref(ref: str) -> ImageRef:
    """Split an image reference into name, tag and digest."""
    raw = ref
    value = ref.strip()
    if not value:
        return ImageRef(raw=raw, name="", tag=None, digest=None)
    if "$" in value:
        return ImageRef(raw=raw, name=value, tag=None, digest=None, unresolved=True)
    name_part = value
    digest: str | None = None
    if "@" in name_part:
        name_part, digest = name_part.split("@", 1)
    tag: str | None = None
    last_slash = name_part.rfind("/")
    last_colon = name_part.rfind(":")
    if last_colon > last_slash:
        name = name_part[:last_colon]
        tag = name_part[last_colon + 1:] or None
    else:
        name = name_part
    is_scratch = name.lower() == "scratch" and tag is None and digest is None
    return ImageRef(
        raw=raw,
        name=name,
        tag=tag,
        digest=digest,
        unresolved=False,
        is_scratch=is_scratch,
    )


def expand_vars(text: str, variables: Mapping[str, str]) -> str:
    """Expand ``$NAME`` and ``${NAME}`` using known ARG default values."""

    def replace(match: re.Match[str]) -> str:
        name = match.group(1) or match.group(3)
        fallback = match.group(2)
        if name in variables:
            value = variables[name]
            if (
                value == ""
                and fallback is not None
                and match.group(0).startswith("${")
                and ":-" in match.group(0)
            ):
                return fallback
            return value
        if fallback is not None:
            return fallback
        return match.group(0)

    return _VAR_RE.sub(replace, text)


def parse_env_pairs(args: str) -> tuple[tuple[str, str], ...]:
    """Parse ``ENV`` arguments in both ``KEY=value`` and legacy ``KEY value`` form."""
    text = args.strip()
    if not text:
        return ()
    try:
        tokens = shlex.split(text)
    except ValueError:
        tokens = text.split()
    if not tokens:
        return ()
    if "=" not in tokens[0]:
        key = tokens[0]
        remainder = text[len(key):].strip()
        return ((key, remainder),)
    pairs: list[tuple[str, str]] = []
    for token in tokens:
        if "=" in token:
            key, value = token.split("=", 1)
            pairs.append((key, value))
    return tuple(pairs)


def parse_arg_pairs(args: str) -> tuple[tuple[str, str | None], ...]:
    """Parse ``ARG`` arguments into ``(name, default_or_none)`` pairs."""
    text = args.strip()
    if not text:
        return ()
    try:
        tokens = shlex.split(text)
    except ValueError:
        tokens = text.split()
    pairs: list[tuple[str, str | None]] = []
    for token in tokens:
        if "=" in token:
            key, value = token.split("=", 1)
            pairs.append((key, value))
        else:
            pairs.append((token, None))
    return tuple(pairs)


@dataclass
class _StageBuilder:
    index: int
    from_line: int
    base_image: str
    alias: str | None
    ref: ImageRef
    instructions: list[Instruction] = field(default_factory=list)


def _parse_from(
    instruction: Instruction, global_args: Mapping[str, str], label: str
) -> tuple[str, str | None]:
    tokens = instruction.args.split()
    if len(tokens) == 1:
        raw_image, alias = tokens[0], None
    elif len(tokens) == 3 and tokens[1].lower() == "as":
        raw_image, alias = tokens[0], tokens[2]
        if not _ALIAS_RE.match(alias):
            raise DockError(
                f"{label}: line {instruction.line}: invalid stage name {alias!r}"
            )
        alias = alias.lower()
    else:
        raise DockError(
            f"{label}: line {instruction.line}: invalid FROM: expected "
            "'FROM <image> [AS <name>]'"
        )
    return expand_vars(raw_image, global_args), alias


def parse_dockerfile(text: str, label: str = "Dockerfile") -> Dockerfile:
    """Parse Dockerfile text into instructions and build stages."""
    instructions: list[Instruction] = []
    stage_count = 0
    for line_no, logical in logical_lines(text, label):
        keyword, _ = _split_keyword(logical)
        if keyword == "FROM":
            stage_index = stage_count
            stage_count += 1
        else:
            stage_index = stage_count - 1
        instructions.append(_parse_instruction(line_no, logical, stage_index, label))

    if stage_count == 0:
        raise DockError(f"{label}: no FROM instruction found")

    global_args: dict[str, str] = {}
    builders: list[_StageBuilder] = []
    current: _StageBuilder | None = None
    for instruction in instructions:
        if instruction.keyword == "FROM":
            image, alias = _parse_from(instruction, global_args, label)
            ref = parse_image_ref(image)
            current = _StageBuilder(
                index=instruction.stage_index,
                from_line=instruction.line,
                base_image=image,
                alias=alias,
                ref=ref,
            )
            builders.append(current)
        elif instruction.stage_index == -1:
            if instruction.keyword == "ARG":
                for name, value in parse_arg_pairs(instruction.args):
                    if value is not None:
                        global_args[name] = value
        else:
            if current is not None:
                current.instructions.append(instruction)

    stages = tuple(
        Stage(
            index=builder.index,
            base_image=builder.base_image,
            alias=builder.alias,
            from_line=builder.from_line,
            ref=builder.ref,
            instructions=tuple(builder.instructions),
        )
        for builder in builders
    )
    return Dockerfile(
        file=label,
        instructions=tuple(instructions),
        stages=stages,
    )
