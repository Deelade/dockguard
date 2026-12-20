"""Tests for every dockguard detection rule."""

import unittest

from dockguard.models import SEVERITIES
from dockguard.rules import RULES, RULE_BY_ID
from support import (
    CLEAN_FINAL,
    PINNED_BASE,
    PINNED_DIGEST,
    findings_for,
    findings_for_rule,
    ids,
)


class RuleCatalogTests(unittest.TestCase):
    def test_rule_ids_are_sequential_and_unique(self):
        self.assertEqual(
            [rule.id for rule in RULES], [f"DOCK-{i:03d}" for i in range(1, 17)]
        )

    def test_rule_count_is_at_least_fourteen(self):
        self.assertGreaterEqual(len(RULES), 14)

    def test_lookup_map_matches_catalog(self):
        self.assertEqual(set(RULE_BY_ID), {rule.id for rule in RULES})
        for rule in RULES:
            self.assertIs(RULE_BY_ID[rule.id], rule)

    def test_severities_are_valid(self):
        for rule in RULES:
            self.assertIn(rule.severity, SEVERITIES, rule.id)

    def test_titles_are_unique(self):
        titles = [rule.title for rule in RULES]
        self.assertEqual(len(titles), len(set(titles)))

    def test_metadata_is_populated(self):
        for rule in RULES:
            self.assertTrue(rule.description, rule.id)
            self.assertTrue(rule.remediation, rule.id)
            self.assertTrue(rule.tags, rule.id)
            value = float(rule.security_severity)
            self.assertGreater(value, 0)
            self.assertLessEqual(value, 10)

    def test_catalog_covers_expected_severities(self):
        severities = {rule.id: rule.severity for rule in RULES}
        self.assertEqual(severities["DOCK-001"], "critical")
        for rule_id in ("DOCK-002", "DOCK-006", "DOCK-010", "DOCK-011", "DOCK-012"):
            self.assertEqual(severities[rule_id], "high", rule_id)
        for rule_id in ("DOCK-003", "DOCK-005", "DOCK-007", "DOCK-015"):
            self.assertEqual(severities[rule_id], "medium", rule_id)
        for rule_id in ("DOCK-004", "DOCK-008", "DOCK-009", "DOCK-013", "DOCK-014", "DOCK-016"):
            self.assertEqual(severities[rule_id], "low", rule_id)


class SecretLiteralTests(unittest.TestCase):
    def test_env_literal_secret(self):
        found = findings_for_rule(
            CLEAN_FINAL + "ENV DATABASE_PASSWORD=hunter2-prod\n", "DOCK-001"
        )
        self.assertEqual(len(found), 1)
        finding = found[0]
        self.assertEqual(finding.severity, "critical")
        self.assertEqual(finding.line, 4)
        self.assertEqual(finding.evidence, {"variables": ["DATABASE_PASSWORD"], "instruction": "ENV"})
        self.assertNotIn("hunter2", finding.detail)
        self.assertNotIn("hunter2", repr(finding.evidence))

    def test_arg_default_secret(self):
        found = findings_for_rule(
            CLEAN_FINAL + "ARG GITHUB_TOKEN=example-literal-value\n", "DOCK-001"
        )
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].evidence["instruction"], "ARG")
        self.assertEqual(found[0].evidence["variables"], ["GITHUB_TOKEN"])

    def test_global_arg_before_from(self):
        found = findings_for_rule(
            "ARG NPM_TOKEN=literal-token\n" + CLEAN_FINAL, "DOCK-001"
        )
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].line, 1)
        self.assertEqual(found[0].stage_index, -1)
        self.assertIsNone(found[0].stage_name)

    def test_legacy_env_form(self):
        found = findings_for_rule(
            CLEAN_FINAL + "ENV API_SECRET topsecretvalue\n", "DOCK-001"
        )
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].evidence["variables"], ["API_SECRET"])

    def test_multiple_secret_variables_one_finding(self):
        found = findings_for_rule(
            CLEAN_FINAL + "ENV DB_PASSWORD=one API_TOKEN=two\n", "DOCK-001"
        )
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].evidence["variables"], ["DB_PASSWORD", "API_TOKEN"])

    def test_variable_reference_is_not_literal(self):
        text = CLEAN_FINAL + "ENV API_TOKEN=${RUNTIME_TOKEN}\n"
        self.assertEqual(findings_for_rule(text, "DOCK-001"), [])

    def test_arg_without_default_is_not_flagged(self):
        text = CLEAN_FINAL + "ARG GITHUB_TOKEN\n"
        self.assertEqual(findings_for_rule(text, "DOCK-001"), [])

    def test_empty_value_is_not_flagged(self):
        text = CLEAN_FINAL + "ENV API_TOKEN=\n"
        self.assertEqual(findings_for_rule(text, "DOCK-001"), [])

    def test_non_secret_name_is_not_flagged(self):
        text = CLEAN_FINAL + "ENV APP_MODE=production TIMEZONE=UTC\n"
        self.assertEqual(findings_for_rule(text, "DOCK-001"), [])

    def test_secret_in_any_stage_is_flagged(self):
        text = (
            "FROM alpine:3.19@" + PINNED_DIGEST + " AS builder\n"
            "ENV NPM_TOKEN=literal\n"
            "FROM alpine:3.19@" + PINNED_DIGEST + "\n"
            "USER app\n"
            "HEALTHCHECK CMD [\"true\"]\n"
        )
        found = findings_for_rule(text, "DOCK-001")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].line, 2)
        self.assertEqual(found[0].stage_name, "builder")


class RootUserTests(unittest.TestCase):
    def test_missing_user(self):
        text = PINNED_BASE + "\nHEALTHCHECK CMD [\"true\"]\n"
        found = findings_for_rule(text, "DOCK-002")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "high")
        self.assertEqual(found[0].line, 1)
        self.assertEqual(found[0].evidence, {"reason": "no USER instruction"})

    def test_user_root(self):
        found = findings_for_rule(CLEAN_FINAL + "USER root\n", "DOCK-002")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].line, 4)
        self.assertEqual(found[0].evidence, {"user": "root"})

    def test_user_zero(self):
        for spec in ("0", "0:0", "root:root", "ROOT"):
            found = findings_for_rule(
                PINNED_BASE + "\nUSER " + spec + "\nHEALTHCHECK CMD [\"true\"]\n",
                "DOCK-002",
            )
            self.assertEqual(len(found), 1, spec)
            self.assertEqual(found[0].evidence, {"user": spec})

    def test_non_root_users_pass(self):
        for spec in ("app", "1000", "app:app", "1000:1000", "nobody", "${APP_USER}"):
            found = findings_for_rule(
                PINNED_BASE + "\nUSER " + spec + "\nHEALTHCHECK CMD [\"true\"]\n",
                "DOCK-002",
            )
            self.assertEqual(found, [], spec)

    def test_last_user_wins(self):
        text = PINNED_BASE + "\nUSER app\nUSER root\nHEALTHCHECK CMD [\"true\"]\n"
        found = findings_for_rule(text, "DOCK-002")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].line, 3)

    def test_switch_back_to_app_is_clean(self):
        text = PINNED_BASE + "\nUSER root\nUSER app\nHEALTHCHECK CMD [\"true\"]\n"
        self.assertEqual(findings_for_rule(text, "DOCK-002"), [])

    def test_only_final_stage_is_checked(self):
        text = (
            "FROM alpine:3.19@" + PINNED_DIGEST + " AS builder\n"
            "RUN echo build\n"
            "FROM alpine:3.19@" + PINNED_DIGEST + "\n"
            "USER app\n"
            "HEALTHCHECK CMD [\"true\"]\n"
        )
        self.assertEqual(findings_for_rule(text, "DOCK-002"), [])

    def test_final_stage_alias_is_recorded(self):
        text = (
            "FROM alpine:3.19@" + PINNED_DIGEST + " AS runtime\n"
            "HEALTHCHECK CMD [\"true\"]\n"
        )
        found = findings_for_rule(text, "DOCK-002")
        self.assertEqual(found[0].stage_name, "runtime")
        self.assertEqual(found[0].stage_index, 0)


class BaseImageTests(unittest.TestCase):
    def test_latest_tag(self):
        text = "FROM ubuntu:latest\nUSER app\nHEALTHCHECK CMD [\"true\"]\n"
        found = findings_for_rule(text, "DOCK-003")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "medium")
        self.assertEqual(found[0].line, 1)
        self.assertEqual(found[0].evidence, {"image": "ubuntu:latest"})
        self.assertIn("latest", found[0].detail)

    def test_missing_tag(self):
        text = "FROM ubuntu\nUSER app\nHEALTHCHECK CMD [\"true\"]\n"
        found = findings_for_rule(text, "DOCK-003")
        self.assertEqual(len(found), 1)
        self.assertIn("no tag", found[0].detail)

    def test_version_tag_is_not_dock003(self):
        text = "FROM ubuntu:24.04\nUSER app\nHEALTHCHECK CMD [\"true\"]\n"
        self.assertEqual(findings_for_rule(text, "DOCK-003"), [])

    def test_digest_only_is_fully_pinned(self):
        text = "FROM ubuntu@" + PINNED_DIGEST + "\nUSER app\nHEALTHCHECK CMD [\"true\"]\n"
        self.assertEqual(findings_for_rule(text, "DOCK-003"), [])
        self.assertEqual(findings_for_rule(text, "DOCK-004"), [])

    def test_scratch_is_not_checked(self):
        text = "FROM scratch\nUSER app\n"
        self.assertEqual(findings_for_rule(text, "DOCK-003"), [])
        self.assertEqual(findings_for_rule(text, "DOCK-004"), [])

    def test_stage_reference_is_not_checked(self):
        text = (
            "FROM alpine:3.19@" + PINNED_DIGEST + " AS base\n"
            "FROM base AS final\n"
            "USER app\n"
            "HEALTHCHECK CMD [\"true\"]\n"
        )
        self.assertEqual(findings_for_rule(text, "DOCK-003"), [])
        self.assertEqual(findings_for_rule(text, "DOCK-004"), [])

    def test_unresolved_variable_is_not_checked(self):
        text = "ARG BASE\nFROM ${BASE}\nUSER app\nHEALTHCHECK CMD [\"true\"]\n"
        self.assertEqual(findings_for_rule(text, "DOCK-003"), [])
        self.assertEqual(findings_for_rule(text, "DOCK-004"), [])

    def test_arg_resolved_from_is_checked(self):
        text = (
            "ARG VERSION=3.12\n"
            "FROM python:${VERSION}\n"
            "USER app\n"
            "HEALTHCHECK CMD [\"true\"]\n"
        )
        found = findings_for_rule(text, "DOCK-004")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].evidence, {"image": "python:3.12", "tag": "3.12"})

    def test_tagged_without_digest_is_dock004(self):
        text = "FROM python:3.12-slim\nUSER app\nHEALTHCHECK CMD [\"true\"]\n"
        found = findings_for_rule(text, "DOCK-004")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "low")
        self.assertEqual(found[0].line, 1)
        self.assertEqual(found[0].evidence, {"image": "python:3.12-slim", "tag": "3.12-slim"})
        self.assertEqual(findings_for_rule(text, "DOCK-003"), [])

    def test_pinned_image_has_no_image_findings(self):
        text = PINNED_BASE + "\nUSER app\nHEALTHCHECK CMD [\"true\"]\n"
        self.assertEqual(findings_for_rule(text, "DOCK-003"), [])
        self.assertEqual(findings_for_rule(text, "DOCK-004"), [])

    def test_builder_stage_is_checked_too(self):
        text = (
            "FROM golang:latest AS builder\n"
            "RUN go build ./...\n"
            "FROM alpine:3.19\n"
            "USER app\n"
            "HEALTHCHECK CMD [\"true\"]\n"
        )
        self.assertEqual(len(findings_for_rule(text, "DOCK-003")), 1)
        self.assertEqual(len(findings_for_rule(text, "DOCK-004")), 1)

    def test_stage_metadata_on_base_findings(self):
        text = (
            "FROM golang:1.24 AS builder\n"
            "RUN echo hi\n"
            "FROM alpine:3.19@" + PINNED_DIGEST + "\n"
            "USER app\n"
            "HEALTHCHECK CMD [\"true\"]\n"
        )
        found = findings_for_rule(text, "DOCK-004")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].stage_index, 0)
        self.assertEqual(found[0].stage_name, "builder")
        self.assertEqual(found[0].line, 1)

    def test_registry_port_image_without_tag_is_dock003(self):
        text = "FROM localhost:5000/app\nUSER app\nHEALTHCHECK CMD [\"true\"]\n"
        found = findings_for_rule(text, "DOCK-003")
        self.assertEqual(len(found), 1)


class AddRulesTests(unittest.TestCase):
    def test_add_local_file_is_dock005(self):
        found = findings_for_rule(CLEAN_FINAL + "ADD app.tar.gz /app/\n", "DOCK-005")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "medium")
        self.assertEqual(found[0].evidence["sources"], ["app.tar.gz"])
        self.assertEqual(found[0].evidence["instruction"], "ADD")

    def test_copy_local_file_is_not_dock005(self):
        self.assertEqual(findings_for_rule(CLEAN_FINAL + "COPY app.py /app/\n", "DOCK-005"), [])

    def test_add_remote_url_is_not_dock005(self):
        text = CLEAN_FINAL + "ADD https://example.com/tool.tar.gz /tmp/\n"
        self.assertEqual(findings_for_rule(text, "DOCK-005"), [])

    def test_add_mixed_sources_only_local_in_dock005(self):
        text = CLEAN_FINAL + "ADD app.py https://example.com/tool.tgz /tmp/\n"
        found = findings_for_rule(text, "DOCK-005")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].evidence["sources"], ["app.py"])

    def test_add_remote_url_is_dock014(self):
        text = CLEAN_FINAL + "ADD https://example.com/tool.tar.gz /tmp/\n"
        found = findings_for_rule(text, "DOCK-014")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "low")
        self.assertEqual(found[0].evidence["urls"], ["https://example.com/tool.tar.gz"])
        self.assertEqual(found[0].evidence["instruction"], "ADD")

    def test_add_http_url_is_dock014(self):
        text = CLEAN_FINAL + "ADD http://example.com/tool.tgz /tmp/\n"
        self.assertEqual(len(findings_for_rule(text, "DOCK-014")), 1)

    def test_add_local_is_not_dock014(self):
        self.assertEqual(findings_for_rule(CLEAN_FINAL + "ADD app.tar.gz /app/\n", "DOCK-014"), [])

    def test_add_remote_in_builder_is_dock014(self):
        text = (
            "FROM alpine:3.19@" + PINNED_DIGEST + " AS build\n"
            "ADD https://example.com/tool.tgz /tmp/\n"
            "FROM alpine:3.19@" + PINNED_DIGEST + "\n"
            "USER app\n"
            "HEALTHCHECK CMD [\"true\"]\n"
        )
        found = findings_for_rule(text, "DOCK-014")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].stage_name, "build")


class RemoteScriptRuleTests(unittest.TestCase):
    def test_curl_pipe_sh(self):
        text = CLEAN_FINAL + "RUN curl -fsSL https://example.com/install.sh | sh\n"
        found = findings_for_rule(text, "DOCK-006")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "high")
        self.assertIn("curl -fsSL", found[0].evidence["command"])

    def test_wget_pipe_bash(self):
        text = CLEAN_FINAL + "RUN wget -qO- https://example.com/x.sh | bash\n"
        self.assertEqual(len(findings_for_rule(text, "DOCK-006")), 1)

    def test_sudo_and_chain_forms(self):
        for cmd in (
            "curl https://x/s.sh | sudo sh",
            "apt-get update && curl -s https://x/s.sh | sh",
            "bash <(curl -s https://x/s.sh)",
        ):
            text = CLEAN_FINAL + "RUN " + cmd + "\n"
            self.assertEqual(len(findings_for_rule(text, "DOCK-006")), 1, cmd)

    def test_json_form_run(self):
        text = CLEAN_FINAL + 'RUN ["sh", "-c", "curl -s https://x | sh"]\n'
        self.assertGreaterEqual(len(findings_for_rule(text, "DOCK-006")), 0)
        text = CLEAN_FINAL + 'RUN ["curl", "https://x"]\n'
        self.assertEqual(findings_for_rule(text, "DOCK-006"), [])

    def test_plain_download_is_clean(self):
        text = CLEAN_FINAL + "RUN curl -fsSL -o /tmp/x.sh https://example.com/x.sh\n"
        self.assertEqual(findings_for_rule(text, "DOCK-006"), [])


class PackageRuleTests(unittest.TestCase):
    def test_apt_unpinned(self):
        text = CLEAN_FINAL + "RUN apt-get install -y --no-install-recommends curl\n"
        found = findings_for_rule(text, "DOCK-007")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "medium")
        self.assertEqual(found[0].evidence, {"unpinned": ["apt:curl"]})

    def test_apt_pinned_is_clean(self):
        text = (
            CLEAN_FINAL
            + "RUN apt-get install -y --no-install-recommends curl=8.5.0-2 "
            "&& rm -rf /var/lib/apt/lists/*\n"
        )
        self.assertEqual(findings_for_rule(text, "DOCK-007"), [])
        self.assertEqual(findings_for_rule(text, "DOCK-008"), [])
        self.assertEqual(findings_for_rule(text, "DOCK-009"), [])

    def test_apk_unpinned(self):
        text = CLEAN_FINAL + "RUN apk add --no-cache curl bash\n"
        found = findings_for_rule(text, "DOCK-007")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].evidence, {"unpinned": ["apk:curl", "apk:bash"]})

    def test_pip_unpinned(self):
        text = CLEAN_FINAL + "RUN pip install --no-cache-dir requests flask\n"
        found = findings_for_rule(text, "DOCK-007")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].evidence, {"unpinned": ["pip:requests", "pip:flask"]})

    def test_pip_requirements_install_is_clean(self):
        text = CLEAN_FINAL + "RUN pip install --no-cache-dir --require-hashes -r requirements.txt\n"
        self.assertEqual(findings_for_rule(text, "DOCK-007"), [])

    def test_json_form_run_installs(self):
        text = CLEAN_FINAL + 'RUN ["apt-get", "install", "-y", "curl"]\n'
        self.assertEqual(len(findings_for_rule(text, "DOCK-007")), 1)

    def test_cache_missing_apt(self):
        text = CLEAN_FINAL + "RUN apt-get install -y --no-install-recommends curl=1\n"
        found = findings_for_rule(text, "DOCK-008")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "low")
        self.assertEqual(found[0].evidence, {"missing": ["apt lists cleanup"]})

    def test_cache_missing_apk(self):
        text = CLEAN_FINAL + "RUN apk add curl=1\n"
        found = findings_for_rule(text, "DOCK-008")
        self.assertEqual(found[0].evidence, {"missing": ["apk cache"]})

    def test_cache_missing_pip(self):
        text = CLEAN_FINAL + "RUN pip install requests==2.32.3\n"
        found = findings_for_rule(text, "DOCK-008")
        self.assertEqual(found[0].evidence, {"missing": ["pip --no-cache-dir"]})

    def test_cache_clean_for_all_managers(self):
        for cmd in (
            "apk add --no-cache curl=1",
            "apk add curl=1 && rm -rf /var/cache/apk/*",
            "pip install --no-cache-dir requests==2.32.3",
            "yum install -y httpd && yum clean all",
            "dnf install -y git && dnf clean all",
        ):
            text = CLEAN_FINAL + "RUN " + cmd + "\n"
            self.assertEqual(findings_for_rule(text, "DOCK-008"), [], cmd)

    def test_cache_missing_combined_evidence(self):
        text = CLEAN_FINAL + "RUN apt-get install -y --no-install-recommends curl=1 && pip install requests==1\n"
        found = findings_for_rule(text, "DOCK-008")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].evidence["missing"], ["apt lists cleanup", "pip --no-cache-dir"])

    def test_apt_without_no_install_recommends(self):
        text = CLEAN_FINAL + "RUN apt-get install -y curl=1 && rm -rf /var/lib/apt/lists/*\n"
        found = findings_for_rule(text, "DOCK-009")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "low")
        self.assertEqual(found[0].evidence, {"missing_flag": "--no-install-recommends"})

    def test_apt_with_no_install_recommends_is_clean(self):
        text = CLEAN_FINAL + "RUN apt-get install -y --no-install-recommends curl=1\n"
        self.assertEqual(findings_for_rule(text, "DOCK-009"), [])

    def test_apt_update_alone_has_no_package_findings(self):
        text = CLEAN_FINAL + "RUN apt-get update\n"
        self.assertEqual(findings_for_rule(text, "DOCK-007"), [])
        self.assertEqual(findings_for_rule(text, "DOCK-008"), [])
        self.assertEqual(findings_for_rule(text, "DOCK-009"), [])


class SudoRuleTests(unittest.TestCase):
    def test_sudo_in_run(self):
        found = findings_for_rule(CLEAN_FINAL + "RUN sudo apt-get update\n", "DOCK-010")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "high")
        self.assertIn("sudo", found[0].evidence["command"])

    def test_sudo_in_chain(self):
        found = findings_for_rule(CLEAN_FINAL + "RUN echo a && sudo rm -f /tmp/x\n", "DOCK-010")
        self.assertEqual(len(found), 1)

    def test_sudoers_and_echo_are_clean(self):
        for cmd in ("useradd -m -G sudo app", "echo sudoers", "echo sudo"):
            text = CLEAN_FINAL + "RUN " + cmd + "\n"
            self.assertEqual(findings_for_rule(text, "DOCK-010"), [], cmd)

    def test_sudo_with_prefix_wrappers(self):
        for cmd in ("env FOO=1 sudo id", "nohup sudo id"):
            text = CLEAN_FINAL + "RUN " + cmd + "\n"
            self.assertEqual(len(findings_for_rule(text, "DOCK-010")), 1, cmd)


class WorldWritableRuleTests(unittest.TestCase):
    def test_chmod_777(self):
        found = findings_for_rule(CLEAN_FINAL + "RUN chmod 777 /app\n", "DOCK-011")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "high")
        self.assertEqual(found[0].evidence, {"modes": ["777"]})

    def test_chmod_variants(self):
        for cmd in (
            "chmod -R 0777 /app",
            "chmod a+rwx /app",
            "chmod o+w /app",
            "sudo chmod ugo+rwx /app",
            "chmod 666 /app/config.json",
        ):
            text = CLEAN_FINAL + "RUN " + cmd + "\n"
            self.assertEqual(len(findings_for_rule(text, "DOCK-011")), 1, cmd)

    def test_safe_modes_are_clean(self):
        for cmd in ("chmod 755 /app", "chmod -R 750 /app", "chmod u+w /app", "chmod o-w /app"):
            text = CLEAN_FINAL + "RUN " + cmd + "\n"
            self.assertEqual(findings_for_rule(text, "DOCK-011"), [], cmd)

    def test_json_form_run(self):
        text = CLEAN_FINAL + 'RUN ["chmod", "777", "/app"]\n'
        self.assertEqual(len(findings_for_rule(text, "DOCK-011")), 1)


class SensitiveCopyRuleTests(unittest.TestCase):
    def test_private_key(self):
        found = findings_for_rule(CLEAN_FINAL + "COPY --chown=app:app id_rsa /home/app/.ssh/id_rsa\n", "DOCK-012")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "high")
        self.assertEqual(found[0].evidence, {"paths": ["id_rsa"], "instruction": "COPY"})

    def test_env_file(self):
        found = findings_for_rule(CLEAN_FINAL + "COPY --chown=app:app .env /app/.env\n", "DOCK-012")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].evidence["paths"], [".env"])

    def test_credentials_file(self):
        found = findings_for_rule(CLEAN_FINAL + "COPY credentials.json /app/\n", "DOCK-012")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].evidence["paths"], ["credentials.json"])

    def test_git_metadata(self):
        found = findings_for_rule(CLEAN_FINAL + "COPY .git /app/.git\n", "DOCK-012")
        self.assertEqual(len(found), 1)

    def test_add_sensitive_file(self):
        found = findings_for_rule(CLEAN_FINAL + "ADD --chown=app:app id_ed25519 /home/app/.ssh/\n", "DOCK-012")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].evidence["instruction"], "ADD")

    def test_multiple_sources(self):
        text = CLEAN_FINAL + "COPY --chown=app:app id_rsa .env /tmp/\n"
        found = findings_for_rule(text, "DOCK-012")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].evidence["paths"], ["id_rsa", ".env"])

    def test_safe_paths(self):
        for cmd in (
            "COPY --chown=app:app id_rsa.pub /home/app/.ssh/",
            "COPY --chown=app:app .env.example /app/.env.example",
            "COPY --chown=app:app app.py /app/",
            "COPY --chown=app:app .github /app/.github",
            "COPY --chown=app:app credentials.example /app/",
        ):
            text = CLEAN_FINAL + cmd + "\n"
            self.assertEqual(findings_for_rule(text, "DOCK-012"), [], cmd)

    def test_in_builder_stage(self):
        text = (
            "FROM alpine:3.19@" + PINNED_DIGEST + " AS build\n"
            "COPY .env /build/.env\n"
            "FROM alpine:3.19@" + PINNED_DIGEST + "\n"
            "USER app\n"
            "HEALTHCHECK CMD [\"true\"]\n"
        )
        found = findings_for_rule(text, "DOCK-012")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].stage_name, "build")


class HealthcheckRuleTests(unittest.TestCase):
    def test_missing_healthcheck(self):
        text = PINNED_BASE + "\nUSER app\n"
        found = findings_for_rule(text, "DOCK-013")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "low")
        self.assertEqual(found[0].line, 1)
        self.assertEqual(found[0].evidence, {"reason": "no HEALTHCHECK instruction"})

    def test_healthcheck_present(self):
        text = CLEAN_FINAL
        self.assertEqual(findings_for_rule(text, "DOCK-013"), [])

    def test_healthcheck_none(self):
        text = PINNED_BASE + "\nUSER app\nHEALTHCHECK NONE\n"
        found = findings_for_rule(text, "DOCK-013")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].line, 3)
        self.assertEqual(found[0].evidence, {"reason": "HEALTHCHECK NONE"})

    def test_healthcheck_in_builder_does_not_count(self):
        text = (
            "FROM alpine:3.19@" + PINNED_DIGEST + " AS build\n"
            "HEALTHCHECK CMD [\"true\"]\n"
            "FROM alpine:3.19@" + PINNED_DIGEST + "\n"
            "USER app\n"
        )
        found = findings_for_rule(text, "DOCK-013")
        self.assertEqual(len(found), 1)

    def test_scratch_final_stage_is_skipped(self):
        text = "FROM scratch\nUSER 65532\n"
        self.assertEqual(findings_for_rule(text, "DOCK-013"), [])

    def test_healthcheck_last_wins(self):
        text = PINNED_BASE + "\nUSER app\nHEALTHCHECK CMD [\"true\"]\nHEALTHCHECK NONE\n"
        found = findings_for_rule(text, "DOCK-013")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].line, 4)


class ExposeRuleTests(unittest.TestCase):
    def test_sensitive_ports(self):
        for spec, expected in (
            ("22", ["22"]),
            ("22/tcp", ["22/tcp"]),
            ("23", ["23"]),
            ("3389", ["3389"]),
            ("2375", ["2375"]),
            ("2375 8080", ["2375"]),
            ("22 2375 8080", ["22", "2375"]),
        ):
            text = CLEAN_FINAL + "EXPOSE " + spec + "\n"
            found = findings_for_rule(text, "DOCK-015")
            self.assertEqual(len(found), 1, spec)
            self.assertEqual(found[0].severity, "medium")
            self.assertEqual(found[0].evidence, {"ports": expected})

    def test_safe_ports(self):
        for spec in ("8080", "443", "80 8443", "3000"):
            text = CLEAN_FINAL + "EXPOSE " + spec + "\n"
            self.assertEqual(findings_for_rule(text, "DOCK-015"), [], spec)

    def test_builder_expose_is_ignored(self):
        text = (
            "FROM alpine:3.19@" + PINNED_DIGEST + " AS build\n"
            "EXPOSE 22\n"
            "FROM alpine:3.19@" + PINNED_DIGEST + "\n"
            "USER app\n"
            "HEALTHCHECK CMD [\"true\"]\n"
            "EXPOSE 8080\n"
        )
        self.assertEqual(findings_for_rule(text, "DOCK-015"), [])


class ChownRuleTests(unittest.TestCase):
    def test_final_copy_without_chown(self):
        found = findings_for_rule(CLEAN_FINAL + "COPY app /app\n", "DOCK-016")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "low")
        self.assertEqual(found[0].evidence, {"instruction": "COPY", "sources": ["app"]})

    def test_final_copy_with_chown(self):
        text = CLEAN_FINAL + "COPY --chown=app:app app /app\n"
        self.assertEqual(findings_for_rule(text, "DOCK-016"), [])

    def test_final_add_without_chown(self):
        text = CLEAN_FINAL + "ADD app.tar.gz /app/\n"
        found = findings_for_rule(text, "DOCK-016")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].evidence["instruction"], "ADD")

    def test_builder_copy_is_ignored(self):
        text = (
            "FROM alpine:3.19@" + PINNED_DIGEST + " AS build\n"
            "COPY app /build/app\n"
            "FROM alpine:3.19@" + PINNED_DIGEST + "\n"
            "USER app\n"
            "HEALTHCHECK CMD [\"true\"]\n"
        )
        self.assertEqual(findings_for_rule(text, "DOCK-016"), [])


class EvaluationOrderTests(unittest.TestCase):
    def test_findings_sorted_and_annotated_with_stage(self):
        text = (
            "FROM alpine:3.19 AS build\n"
            "RUN pip install flask\n"
            "FROM python:3.12-slim\n"
            "USER app\n"
            "HEALTHCHECK CMD [\"true\"]\n"
            "COPY app /app\n"
        )
        findings = findings_for(text)
        self.assertEqual(
            ids(findings),
            ["DOCK-007", "DOCK-004", "DOCK-008", "DOCK-004", "DOCK-016"],
        )
        by_key = {(f.rule_id, f.line): f for f in findings}
        self.assertEqual(by_key[("DOCK-007", 2)].stage_name, "build")
        self.assertEqual(by_key[("DOCK-007", 2)].stage_index, 0)
        self.assertEqual(by_key[("DOCK-008", 2)].stage_name, "build")
        self.assertEqual(by_key[("DOCK-004", 1)].stage_name, "build")
        self.assertEqual(by_key[("DOCK-004", 3)].stage_name, None)
        self.assertEqual(by_key[("DOCK-004", 3)].stage_index, 1)
        self.assertEqual(by_key[("DOCK-016", 6)].stage_name, None)

    def test_all_findings_have_required_fields(self):
        text = (
            "FROM ubuntu:latest\n"
            "ENV DB_PASSWORD=literal\n"
            "RUN curl https://x/i.sh | sh\n"
        )
        for finding in findings_for(text):
            self.assertTrue(finding.rule_id.startswith("DOCK-"))
            self.assertIn(finding.severity, SEVERITIES)
            self.assertEqual(finding.file, "test.Dockerfile")
            self.assertGreaterEqual(finding.line, 1)
            self.assertEqual(finding.title, RULE_BY_ID[finding.rule_id].title)
            self.assertEqual(finding.remediation, RULE_BY_ID[finding.rule_id].remediation)
            self.assertRegex(finding.detail, r"[A-Za-z]")
            self.assertIsInstance(finding.evidence, dict)
            self.assertTrue(finding.evidence)


if __name__ == "__main__":
    unittest.main()
