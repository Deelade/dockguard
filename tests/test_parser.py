"""Tests for the Dockerfile parser and shared instruction parsers."""

import unittest

from dockguard.models import DockError
from dockguard.parser import (
    expand_vars,
    instruction_tokens,
    logical_lines,
    parse_arg_pairs,
    parse_dockerfile,
    parse_env_pairs,
    parse_image_ref,
)


def lines(text):
    return list(logical_lines(text, "test.Dockerfile"))


class LogicalLinesTests(unittest.TestCase):
    def test_simple_line(self):
        self.assertEqual(lines("FROM alpine:3.19\n"), [(1, "FROM alpine:3.19")])

    def test_line_numbers_skip_comments_and_blank_lines(self):
        text = "# header comment\n\nFROM alpine:3.19\n   \nRUN echo hi\n"
        self.assertEqual(
            lines(text), [(3, "FROM alpine:3.19"), (5, "RUN echo hi")]
        )

    def test_continuation_joins_lines(self):
        text = "RUN apt-get update \\\n    && apt-get install -y curl\n"
        result = lines(text)
        self.assertEqual(len(result), 1)
        number, logical = result[0]
        self.assertEqual(number, 1)
        self.assertTrue(logical.startswith("RUN apt-get update"))
        self.assertTrue(logical.endswith("&& apt-get install -y curl"))
        self.assertNotIn("\\", logical)

    def test_continuation_reports_first_line_number(self):
        text = "FROM alpine:3.19\nRUN echo one \\\n  two \\\n  three\nCOPY a b\n"
        result = lines(text)
        self.assertEqual([number for number, _ in result], [1, 2, 5])
        self.assertTrue(result[1][1].endswith("one   two   three"))

    def test_comment_inside_continuation_is_removed(self):
        text = "RUN echo a \\\n# inside comment\n  b\n"
        result = lines(text)
        self.assertEqual(len(result), 1)
        self.assertNotIn("inside comment", result[0][1])
        self.assertTrue(result[0][1].endswith("b"))

    def test_blank_line_inside_continuation_is_removed(self):
        text = "RUN echo a \\\n\n  b\n"
        result = lines(text)
        self.assertEqual(len(result), 1)
        self.assertTrue(result[0][1].endswith("b"))

    def test_trailing_continuation_at_eof(self):
        result = lines("RUN echo a \\\n")
        self.assertEqual(len(result), 1)
        self.assertTrue(result[0][1].startswith("RUN echo a"))

    def test_syntax_directive_is_ignored(self):
        text = "# syntax=docker/dockerfile:1\nFROM alpine:3.19\n"
        self.assertEqual(lines(text), [(2, "FROM alpine:3.19")])

    def test_escape_directive_backtick(self):
        text = "# escape=`\nRUN echo a `\n  b\n"
        result = lines(text)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0][0], 2)
        self.assertTrue(result[0][1].startswith("RUN echo a"))
        self.assertTrue(result[0][1].endswith("b"))
        self.assertNotIn("`", result[0][1])

    def test_escape_directive_backslash(self):
        text = "# escape=\\\nRUN echo a \\\n  b\n"
        result = lines(text)
        self.assertEqual(len(result), 1)
        self.assertTrue(result[0][1].endswith("b"))

    def test_invalid_escape_directive_raises(self):
        with self.assertRaises(DockError) as ctx:
            lines("# escape=!\nFROM alpine:3.19\n")
        self.assertIn("invalid escape directive", str(ctx.exception))
        self.assertIn("line 1", str(ctx.exception))

    def test_directive_is_only_recognized_at_top(self):
        text = "# note\n# escape=`\nFROM alpine:3.19\n"
        self.assertEqual(lines(text), [(3, "FROM alpine:3.19")])

    def test_empty_text_yields_nothing(self):
        self.assertEqual(lines(""), [])
        self.assertEqual(lines("# only comments\n\n"), [])


class InstructionParsingTests(unittest.TestCase):
    def test_keyword_is_uppercased(self):
        dock = parse_dockerfile("from alpine:3.19\nrun echo hi\n")
        self.assertEqual(dock.instructions[0].keyword, "FROM")
        self.assertEqual(dock.instructions[1].keyword, "RUN")
        self.assertEqual(dock.instructions[1].args, "echo hi")

    def test_line_numbers(self):
        dock = parse_dockerfile("# c\nFROM alpine:3.19\n\nRUN echo hi\n")
        self.assertEqual(dock.instructions[0].line, 2)
        self.assertEqual(dock.instructions[1].line, 4)

    def test_json_form_is_parsed(self):
        dock = parse_dockerfile('FROM alpine:3.19\nCMD ["echo", "hello world"]\n')
        cmd = dock.instructions[1]
        self.assertEqual(cmd.json_args, ("echo", "hello world"))
        self.assertEqual(cmd.args, '["echo", "hello world"]')
        self.assertEqual(instruction_tokens(cmd), ["echo", "hello world"])

    def test_invalid_json_falls_back_to_shell_text(self):
        dock = parse_dockerfile('FROM alpine:3.19\nCMD ["echo", 2]\n')
        self.assertIsNone(dock.instructions[1].json_args)
        dock = parse_dockerfile("FROM alpine:3.19\nRUN [not json\n")
        self.assertIsNone(dock.instructions[1].json_args)

    def test_shell_quoting_tokens(self):
        dock = parse_dockerfile('FROM alpine:3.19\nCOPY "my file.txt" /app/\n')
        self.assertEqual(
            instruction_tokens(dock.instructions[1]), ["my file.txt", "/app/"]
        )

    def test_unmatched_quote_falls_back_to_split(self):
        dock = parse_dockerfile('FROM alpine:3.19\nRUN echo "oops\n')
        self.assertEqual(instruction_tokens(dock.instructions[1]), ["echo", '"oops'])

    def test_value_flags_are_parsed(self):
        dock = parse_dockerfile(
            "FROM alpine:3.19\nCOPY --from=builder --chown=1000:1000 /a /b\n"
        )
        copy = dock.instructions[1]
        self.assertEqual(copy.args, "/a /b")
        self.assertEqual(
            copy.flags, (("from", "builder"), ("chown", "1000:1000"))
        )
        self.assertEqual(copy.flag_names(), ("from", "chown"))
        self.assertEqual(copy.flag("from"), "builder")
        self.assertIsNone(copy.flag("chmod"))

    def test_boolean_flag_gets_empty_value(self):
        dock = parse_dockerfile("FROM alpine:3.19\nCOPY --link a b\n")
        copy = dock.instructions[1]
        self.assertEqual(copy.flags, (("link", ""),))
        self.assertEqual(copy.args, "a b")

    def test_run_mount_and_network_flags(self):
        dock = parse_dockerfile(
            "FROM alpine:3.19\n"
            "RUN --mount=type=cache,target=/root/.cache --network=none pip install a==1\n"
        )
        run = dock.instructions[1]
        self.assertEqual(run.flag("mount"), "type=cache,target=/root/.cache")
        self.assertEqual(run.flag("network"), "none")
        self.assertEqual(run.args, "pip install a==1")

    def test_healthcheck_flags_are_parsed(self):
        dock = parse_dockerfile(
            'FROM alpine:3.19\nHEALTHCHECK --interval=30s CMD ["true"]\n'
        )
        health = dock.instructions[1]
        self.assertEqual(health.flag("interval"), "30s")
        self.assertEqual(health.args, 'CMD ["true"]')

    def test_from_requires_arguments(self):
        with self.assertRaises(DockError) as ctx:
            parse_dockerfile("FROM\n")
        self.assertIn("FROM requires arguments", str(ctx.exception))

    def test_run_requires_arguments(self):
        with self.assertRaises(DockError) as ctx:
            parse_dockerfile("FROM alpine:3.19\nRUN\n")
        self.assertIn("RUN requires arguments", str(ctx.exception))
        self.assertIn("line 2", str(ctx.exception))

    def test_env_requires_arguments(self):
        with self.assertRaises(DockError):
            parse_dockerfile("FROM alpine:3.19\nENV\n")

    def test_copy_requires_source_and_destination(self):
        with self.assertRaises(DockError) as ctx:
            parse_dockerfile("FROM alpine:3.19\nCOPY onlyone\n")
        self.assertIn("COPY requires at least a source and a destination", str(ctx.exception))

    def test_copy_json_form_requires_two_items(self):
        with self.assertRaises(DockError):
            parse_dockerfile('FROM alpine:3.19\nCOPY ["onlyone"]\n')

    def test_add_requires_two_items(self):
        with self.assertRaises(DockError):
            parse_dockerfile("FROM alpine:3.19\nADD onlyone\n")


class StageParsingTests(unittest.TestCase):
    def test_single_stage(self):
        dock = parse_dockerfile("FROM alpine:3.19\nRUN echo hi\n")
        self.assertEqual(len(dock.stages), 1)
        stage = dock.stages[0]
        self.assertEqual(stage.index, 0)
        self.assertEqual(stage.base_image, "alpine:3.19")
        self.assertIsNone(stage.alias)
        self.assertEqual(stage.from_line, 1)
        self.assertEqual(len(stage.instructions), 1)
        self.assertEqual(stage.instructions[0].stage_index, 0)

    def test_multi_stage_aliases_and_instructions(self):
        text = (
            "FROM golang:1.24 AS builder\n"
            "RUN go build ./...\n"
            "FROM alpine:3.19 AS runtime\n"
            "COPY --from=builder /app /app\n"
            "USER app\n"
        )
        dock = parse_dockerfile(text)
        self.assertEqual(len(dock.stages), 2)
        first, second = dock.stages
        self.assertEqual(first.alias, "builder")
        self.assertEqual(second.alias, "runtime")
        self.assertEqual(first.from_line, 1)
        self.assertEqual(second.from_line, 3)
        self.assertEqual(
            [instr.keyword for instr in first.instructions], ["RUN"]
        )
        self.assertEqual(
            [instr.keyword for instr in second.instructions], ["COPY", "USER"]
        )
        self.assertEqual(second.instructions[0].stage_index, 1)

    def test_alias_is_lowercased(self):
        dock = parse_dockerfile("FROM alpine:3.19 AS BuildStage\nRUN echo hi\n")
        self.assertEqual(dock.stages[0].alias, "buildstage")

    def test_stage_reference_keeps_name(self):
        dock = parse_dockerfile(
            "FROM alpine:3.19 AS base\nFROM base AS final\nUSER app\n"
        )
        self.assertEqual(dock.stages[1].base_image, "base")
        self.assertEqual(dock.stages[1].ref.name, "base")
        self.assertIsNone(dock.stages[1].ref.tag)

    def test_invalid_from_with_two_tokens(self):
        with self.assertRaises(DockError) as ctx:
            parse_dockerfile("FROM alpine extra\n")
        self.assertIn("invalid FROM", str(ctx.exception))

    def test_invalid_from_missing_alias(self):
        with self.assertRaises(DockError):
            parse_dockerfile("FROM alpine AS\n")

    def test_invalid_stage_name(self):
        with self.assertRaises(DockError) as ctx:
            parse_dockerfile("FROM alpine AS 123bad\n")
        self.assertIn("invalid stage name", str(ctx.exception))

    def test_from_platform_flag_is_removed(self):
        dock = parse_dockerfile(
            "FROM --platform=linux/amd64 alpine:3.19 AS app\nRUN echo hi\n"
        )
        self.assertEqual(dock.stages[0].base_image, "alpine:3.19")
        self.assertEqual(dock.stages[0].alias, "app")

    def test_no_from_raises(self):
        with self.assertRaises(DockError) as ctx:
            parse_dockerfile("RUN echo hi\n")
        self.assertIn("no FROM instruction found", str(ctx.exception))

    def test_global_arg_default_expands_in_from(self):
        dock = parse_dockerfile(
            "ARG VERSION=3.12\nFROM python:${VERSION}-slim AS app\n"
        )
        self.assertEqual(dock.stages[0].base_image, "python:3.12-slim")

    def test_global_arg_without_default_is_unresolved(self):
        dock = parse_dockerfile("ARG BASE\nFROM ${BASE}\n")
        self.assertTrue(dock.stages[0].ref.unresolved)
        self.assertEqual(dock.stages[0].base_image, "${BASE}")

    def test_second_global_arg_overrides_default(self):
        dock = parse_dockerfile(
            "ARG VERSION=3.11\nARG VERSION=3.12\nFROM python:${VERSION}\n"
        )
        self.assertEqual(dock.stages[0].base_image, "python:3.12")

    def test_global_arg_fallback_syntax(self):
        dock = parse_dockerfile("FROM python:${VERSION:-3.12}-slim\n")
        self.assertEqual(dock.stages[0].base_image, "python:3.12-slim")

    def test_arg_inside_stage_does_not_change_from(self):
        dock = parse_dockerfile(
            "FROM python:${VERSION}\nARG VERSION=3.12\n"
        )
        self.assertTrue(dock.stages[0].ref.unresolved)

    def test_stage_arg_is_kept_in_stage_instructions(self):
        dock = parse_dockerfile(
            "FROM alpine:3.19\nARG APP_VERSION=1.0\nUSER app\n"
        )
        self.assertEqual(
            [instr.keyword for instr in dock.stages[0].instructions],
            ["ARG", "USER"],
        )

    def test_no_instructions_before_from_except_args(self):
        dock = parse_dockerfile(
            "ARG BASE=alpine:3.19\nFROM $BASE\nRUN echo hi\n"
        )
        self.assertEqual(len(dock.instructions), 3)
        self.assertEqual(dock.instructions[0].stage_index, -1)
        self.assertEqual(dock.stages[0].base_image, "alpine:3.19")

    def test_escape_directive_applies_to_parser(self):
        dock = parse_dockerfile("# escape=`\nFROM alpine:3.19\nRUN echo a `\n  b\n")
        run = dock.stages[0].instructions[0]
        self.assertTrue(run.args.startswith("echo a"))
        self.assertTrue(run.args.endswith("b"))


class ImageRefTests(unittest.TestCase):
    def test_plain_name(self):
        ref = parse_image_ref("ubuntu")
        self.assertEqual((ref.name, ref.tag, ref.digest), ("ubuntu", None, None))
        self.assertFalse(ref.is_scratch)
        self.assertFalse(ref.unresolved)

    def test_name_and_tag(self):
        ref = parse_image_ref("python:3.12-slim")
        self.assertEqual((ref.name, ref.tag), ("python", "3.12-slim"))

    def test_registry_port_is_not_a_tag(self):
        ref = parse_image_ref("localhost:5000/app")
        self.assertEqual((ref.name, ref.tag), ("localhost:5000/app", None))

    def test_registry_port_and_tag(self):
        ref = parse_image_ref("localhost:5000/app:1.2")
        self.assertEqual((ref.name, ref.tag), ("localhost:5000/app", "1.2"))

    def test_digest_only(self):
        ref = parse_image_ref("ubuntu@sha256:abc123")
        self.assertEqual((ref.name, ref.tag, ref.digest), ("ubuntu", None, "sha256:abc123"))
        self.assertFalse(ref.is_scratch)

    def test_tag_and_digest(self):
        ref = parse_image_ref("python:3.12-slim@sha256:deadbeef")
        self.assertEqual(ref.name, "python")
        self.assertEqual(ref.tag, "3.12-slim")
        self.assertEqual(ref.digest, "sha256:deadbeef")

    def test_scratch(self):
        self.assertTrue(parse_image_ref("scratch").is_scratch)
        self.assertFalse(parse_image_ref("scratch:latest").is_scratch)

    def test_unresolved_variable(self):
        ref = parse_image_ref("python:${VERSION}")
        self.assertTrue(ref.unresolved)
        self.assertIsNone(ref.tag)

    def test_empty_reference(self):
        ref = parse_image_ref("  ")
        self.assertEqual(ref.name, "")
        self.assertFalse(ref.unresolved)

    def test_trailing_colon_has_no_tag(self):
        ref = parse_image_ref("python:")
        self.assertEqual(ref.name, "python")
        self.assertIsNone(ref.tag)


class ExpandVarsTests(unittest.TestCase):
    def test_dollar_form(self):
        self.assertEqual(expand_vars("python:$VERSION", {"VERSION": "3.12"}), "python:3.12")

    def test_brace_form(self):
        self.assertEqual(
            expand_vars("python:${VERSION}-slim", {"VERSION": "3.12"}),
            "python:3.12-slim",
        )

    def test_unknown_variable_is_kept(self):
        self.assertEqual(expand_vars("${MISSING}/app", {}), "${MISSING}/app")

    def test_fallback_used_when_unknown(self):
        self.assertEqual(expand_vars("${MISSING:-3.12}", {}), "3.12")

    def test_fallback_used_when_known_value_is_empty(self):
        self.assertEqual(expand_vars("${VERSION:-3.12}", {"VERSION": ""}), "3.12")

    def test_dash_fallback_keeps_empty_known_value(self):
        self.assertEqual(expand_vars("${VERSION-3.12}", {"VERSION": ""}), "")

    def test_replaces_multiple_variables(self):
        self.assertEqual(
            expand_vars("$A-$B-${C}", {"A": "1", "B": "2", "C": "3"}), "1-2-3"
        )


class EnvAndArgParsingTests(unittest.TestCase):
    def test_env_key_value(self):
        self.assertEqual(parse_env_pairs("APP_HOME=/app"), (("APP_HOME", "/app"),))

    def test_env_multiple_pairs(self):
        self.assertEqual(
            parse_env_pairs("A=1 B=two"),
            (("A", "1"), ("B", "two")),
        )

    def test_env_quoted_value_with_space(self):
        self.assertEqual(
            parse_env_pairs('GREETING="hello world" MODE=prod'),
            (("GREETING", "hello world"), ("MODE", "prod")),
        )

    def test_env_legacy_form(self):
        self.assertEqual(
            parse_env_pairs("MY_NAME John Doe"), (("MY_NAME", "John Doe"),)
        )

    def test_env_value_with_equals_sign(self):
        self.assertEqual(parse_env_pairs("URL=https://x?a=1"), (("URL", "https://x?a=1"),))

    def test_env_empty(self):
        self.assertEqual(parse_env_pairs(""), ())

    def test_arg_with_default(self):
        self.assertEqual(parse_arg_pairs("VERSION=3.12"), (("VERSION", "3.12"),))

    def test_arg_without_default(self):
        self.assertEqual(parse_arg_pairs("TOKEN"), (("TOKEN", None),))

    def test_arg_multiple(self):
        self.assertEqual(
            parse_arg_pairs("A=1 B"), (("A", "1"), ("B", None))
        )

    def test_arg_quoted_default(self):
        self.assertEqual(
            parse_arg_pairs('MESSAGE="hello world"'), (("MESSAGE", "hello world"),)
        )

    def test_arg_empty(self):
        self.assertEqual(parse_arg_pairs(""), ())


if __name__ == "__main__":
    unittest.main()
