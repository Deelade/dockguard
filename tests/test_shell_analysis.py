"""Tests for shell command analysis helpers in dockguard.rules."""

import unittest

from dockguard.rules import (
    analyze_run_command,
    find_remote_script,
    find_world_writable_modes,
    is_literal_secret_value,
    is_world_writable_mode,
    sensitive_source_paths,
    sensitive_var_name,
    split_copy_instruction,
    split_shell_segments,
)
from dockguard.parser import parse_dockerfile


class SplitShellSegmentsTests(unittest.TestCase):
    def test_single_command(self):
        self.assertEqual(
            split_shell_segments("pip install requests==2.32.3"),
            [["pip", "install", "requests==2.32.3"]],
        )

    def test_and_chain(self):
        segments = split_shell_segments("apt-get update && apt-get install -y curl")
        self.assertEqual(len(segments), 2)
        self.assertEqual(segments[0], ["apt-get", "update"])
        self.assertEqual(segments[1], ["apt-get", "install", "-y", "curl"])

    def test_or_and_semicolon(self):
        segments = split_shell_segments("a || b; c")
        self.assertEqual(segments, [["a"], ["b"], ["c"]])

    def test_single_pipe_splits(self):
        segments = split_shell_segments("curl https://x | sh")
        self.assertEqual(segments, [["curl", "https://x"], ["sh"]])

    def test_quoted_operators_are_kept(self):
        segments = split_shell_segments('echo "a && b" && true')
        self.assertEqual(len(segments), 2)
        self.assertEqual(segments[0], ["echo", "a && b"])

    def test_single_quotes(self):
        segments = split_shell_segments("echo 'x | y' && echo done")
        self.assertEqual(len(segments), 2)
        self.assertEqual(segments[0], ["echo", "x | y"])

    def test_newlines_split_commands(self):
        segments = split_shell_segments("echo one\necho two")
        self.assertEqual(segments, [["echo", "one"], ["echo", "two"]])

    def test_unmatched_quote_falls_back(self):
        segments = split_shell_segments('echo "oops && true')
        self.assertEqual(segments, [["echo", '"oops', "&&", "true"]])

    def test_empty_command(self):
        self.assertEqual(split_shell_segments(""), [])
        self.assertEqual(split_shell_segments("   &&  ;  "), [])


class AnalyzeRunCommandTests(unittest.TestCase):
    def test_apt_unpinned(self):
        result = analyze_run_command("apt-get install -y curl")
        self.assertEqual(result["unpinned"], ["apt:curl"])
        self.assertTrue(result["apt_no_recommends"])
        self.assertEqual(result["cache_missing"], ["apt lists cleanup"])

    def test_apt_pinned(self):
        result = analyze_run_command("apt-get install -y --no-install-recommends curl=8.5.0-2")
        self.assertEqual(result["unpinned"], [])
        self.assertFalse(result["apt_no_recommends"])

    def test_apt_with_cleanup(self):
        result = analyze_run_command(
            "apt-get update && apt-get install -y --no-install-recommends curl=8.5.0-2 "
            "&& rm -rf /var/lib/apt/lists/*"
        )
        self.assertEqual(result["cache_missing"], [])

    def test_apt_cleanup_before_install_counts(self):
        result = analyze_run_command(
            "rm -rf /var/lib/apt/lists/* && apt-get install -y curl=1"
        )
        self.assertEqual(result["cache_missing"], [])

    def test_apt_short_form_install(self):
        result = analyze_run_command("apt install -y curl")
        self.assertEqual(result["unpinned"], ["apt:curl"])
        self.assertTrue(result["apt_no_recommends"])

    def test_apt_update_only_is_ignored(self):
        result = analyze_run_command("apt-get update")
        self.assertEqual(result["unpinned"], [])
        self.assertFalse(result["apt_no_recommends"])
        self.assertEqual(result["cache_missing"], [])

    def test_apt_value_flag_argument_is_skipped(self):
        result = analyze_run_command(
            "apt-get install -y -o Dpkg::Options::=--force-confold curl=1"
        )
        self.assertEqual(result["unpinned"], [])
        self.assertIn("apt lists cleanup", result["cache_missing"])

    def test_apk_unpinned_without_cache_flag(self):
        result = analyze_run_command("apk add curl bash")
        self.assertEqual(result["unpinned"], ["apk:curl", "apk:bash"])
        self.assertEqual(result["cache_missing"], ["apk cache"])

    def test_apk_pinned_and_no_cache(self):
        result = analyze_run_command("apk add --no-cache curl=8.5.0-r0 bash=5.2.21-r0")
        self.assertEqual(result["unpinned"], [])
        self.assertEqual(result["cache_missing"], [])

    def test_apk_cache_removed(self):
        result = analyze_run_command("apk add curl=1 && rm -rf /var/cache/apk/*")
        self.assertEqual(result["cache_missing"], [])

    def test_apk_virtual_flag_value_is_skipped(self):
        result = analyze_run_command("apk add --no-cache --virtual .build-deps gcc=1")
        self.assertEqual(result["unpinned"], [])

    def test_pip_unpinned(self):
        result = analyze_run_command("pip install requests")
        self.assertEqual(result["unpinned"], ["pip:requests"])
        self.assertEqual(result["cache_missing"], ["pip --no-cache-dir"])

    def test_pip_pinned_and_no_cache_dir(self):
        result = analyze_run_command("pip install --no-cache-dir requests==2.32.3")
        self.assertEqual(result["unpinned"], [])
        self.assertEqual(result["cache_missing"], [])

    def test_pip3_unpinned(self):
        result = analyze_run_command("pip3 install flask --no-cache-dir")
        self.assertEqual(result["unpinned"], ["pip:flask"])
        self.assertEqual(result["cache_missing"], [])

    def test_python_m_pip_unpinned(self):
        result = analyze_run_command("python3 -m pip install flask --no-cache-dir")
        self.assertEqual(result["unpinned"], ["pip:flask"])

    def test_pip_requirements_file_is_skipped(self):
        result = analyze_run_command("pip install --no-cache-dir -r requirements.txt")
        self.assertEqual(result["unpinned"], [])

    def test_pip_local_targets_are_skipped(self):
        for target in (".", "./app", "/tmp/pkg", "git+https://github.com/x/y.git"):
            result = analyze_run_command(f"pip install --no-cache-dir {target}")
            self.assertEqual(result["unpinned"], [], target)

    def test_pip_editable_install_is_skipped(self):
        result = analyze_run_command("pip install --no-cache-dir -e .")
        self.assertEqual(result["unpinned"], [])

    def test_pip_wheel_file_is_skipped(self):
        result = analyze_run_command("pip install --no-cache-dir dist/app-1.0-py3-none-any.whl")
        self.assertEqual(result["unpinned"], [])

    def test_pip_url_reference_is_treated_as_pinned(self):
        result = analyze_run_command(
            "pip install --no-cache-dir requests @ https://example.com/requests.whl"
        )
        self.assertEqual(result["unpinned"], [])

    def test_pip_extras_are_kept_in_package_name(self):
        result = analyze_run_command("pip install --no-cache-dir 'requests[socks]'")
        self.assertEqual(result["unpinned"], ["pip:requests[socks]"])

    def test_yum_install_has_no_pin_rule(self):
        result = analyze_run_command("yum install -y httpd")
        self.assertEqual(result["unpinned"], [])
        self.assertEqual(result["cache_missing"], ["yum/dnf clean all"])

    def test_yum_clean_all(self):
        result = analyze_run_command("yum install -y httpd && yum clean all")
        self.assertEqual(result["cache_missing"], [])

    def test_dnf_install_without_clean(self):
        result = analyze_run_command("dnf install -y git")
        self.assertEqual(result["cache_missing"], ["yum/dnf clean all"])

    def test_env_prefix_and_sudo_are_skipped(self):
        result = analyze_run_command(
            "DEBIAN_FRONTEND=noninteractive sudo apt-get install -y curl"
        )
        self.assertEqual(result["unpinned"], ["apt:curl"])

    def test_env_command_prefix(self):
        result = analyze_run_command("env FOO=bar pip install --no-cache-dir flask")
        self.assertEqual(result["unpinned"], ["pip:flask"])

    def test_multiple_managers_combine_evidence(self):
        result = analyze_run_command(
            "apt-get install -y curl && pip install --no-cache-dir flask"
        )
        self.assertEqual(result["unpinned"], ["apt:curl", "pip:flask"])
        self.assertEqual(result["cache_missing"], ["apt lists cleanup"])

    def test_duplicate_packages_are_reported_once(self):
        result = analyze_run_command(
            "apt-get install -y curl && apt-get install -y curl"
        )
        self.assertEqual(result["unpinned"], ["apt:curl"])

    def test_redirects_stop_package_collection(self):
        result = analyze_run_command("apt-get install -y curl > /dev/null")
        self.assertEqual(result["unpinned"], ["apt:curl"])

    def test_unrelated_command_is_clean(self):
        result = analyze_run_command("echo hello && make build")
        self.assertEqual(
            result,
            {"unpinned": [], "cache_missing": [], "apt_no_recommends": False},
        )


class RemoteScriptTests(unittest.TestCase):
    def test_curl_pipe_sh(self):
        match = find_remote_script("curl -fsSL https://example.com/install.sh | sh")
        self.assertIsNotNone(match)
        self.assertIn("curl", match)
        self.assertIn("| sh", match)

    def test_wget_pipe_bash(self):
        self.assertIsNotNone(
            find_remote_script("wget -qO- https://example.com/setup.sh | bash -s -- --yes")
        )

    def test_curl_pipe_sudo_sh(self):
        self.assertIsNotNone(
            find_remote_script("curl https://example.com/x.sh | sudo sh")
        )

    def test_curl_pipe_env_sh(self):
        self.assertIsNotNone(
            find_remote_script("curl https://example.com/x.sh | env sh")
        )

    def test_after_and_chain(self):
        self.assertIsNotNone(
            find_remote_script("apt-get update && curl -s https://x | bash")
        )

    def test_process_substitution(self):
        self.assertIsNotNone(find_remote_script("bash <(curl -s https://example.com/x.sh)"))

    def test_command_substitution(self):
        self.assertIsNotNone(
            find_remote_script('sh -c "$(curl -fsSL https://example.com/x.sh)"')
        )

    def test_case_insensitive(self):
        self.assertIsNotNone(find_remote_script("CURL https://x | SH"))

    def test_plain_download_is_not_flagged(self):
        self.assertIsNone(find_remote_script("curl -fsSL -o /tmp/x.sh https://example.com/x.sh"))

    def test_echo_naming_curl_is_not_flagged(self):
        self.assertIsNone(find_remote_script('echo "use curl" | sh'))

    def test_download_then_run_separately_is_not_flagged(self):
        self.assertIsNone(
            find_remote_script("curl -fsSL -o /tmp/x.sh https://x && bash /tmp/x.sh")
        )


class WorldWritableModeTests(unittest.TestCase):
    def test_numeric_world_writable(self):
        for mode in ("777", "0777", "1777", "666", "0666", "776", "757"):
            self.assertTrue(is_world_writable_mode(mode), mode)

    def test_numeric_not_world_writable(self):
        for mode in ("755", "0755", "750", "700", "644", "0444", "775", "770"):
            self.assertFalse(is_world_writable_mode(mode), mode)

    def test_symbolic_world_writable(self):
        for mode in ("a+w", "+w", "o+w", "a+rwx", "ugo+rwx", "o+rw", "+rwx", "a=rwx"):
            self.assertTrue(is_world_writable_mode(mode), mode)

    def test_symbolic_not_world_writable(self):
        for mode in ("u+w", "g+w", "u+w,g+w", "u+rwx", "o-w", "a-w", "u=rwx,g=rx,o=", "755", "u+x"):
            self.assertFalse(is_world_writable_mode(mode), mode)

    def test_special_bits_numeric(self):
        self.assertTrue(is_world_writable_mode("2777"))
        self.assertFalse(is_world_writable_mode("4755"))

    def test_empty_and_invalid(self):
        self.assertFalse(is_world_writable_mode(""))
        self.assertFalse(is_world_writable_mode("rwxr-xr-x"))


class WorldWritableCommandTests(unittest.TestCase):
    def test_simple_chmod(self):
        self.assertEqual(find_world_writable_modes("chmod 777 /app"), ["777"])

    def test_recursive_flag(self):
        self.assertEqual(find_world_writable_modes("chmod -R 0777 /app"), ["0777"])

    def test_sudo_prefix(self):
        self.assertEqual(find_world_writable_modes("sudo chmod o+w /app"), ["o+w"])

    def test_chmod_in_chain(self):
        modes = find_world_writable_modes("mkdir -p /app && chmod a+rwx /app && echo ok")
        self.assertEqual(modes, ["a+rwx"])

    def test_multiple_modes_are_unique(self):
        modes = find_world_writable_modes("chmod 777 /a && chmod 777 /b")
        self.assertEqual(modes, ["777"])

    def test_safe_modes(self):
        self.assertEqual(find_world_writable_modes("chmod 755 /app && chmod u+w /app"), [])

    def test_other_commands_are_ignored(self):
        self.assertEqual(find_world_writable_modes("echo chmod 777 /app"), [])

    def test_chmod_without_mode(self):
        self.assertEqual(find_world_writable_modes("chmod --help"), [])


class SensitiveHelperTests(unittest.TestCase):
    def test_sensitive_var_names(self):
        for name in (
            "DATABASE_PASSWORD", "db_passwd", "API_SECRET", "GITHUB_TOKEN",
            "AWS_ACCESS_KEY_ID", "STRIPE_API_KEY", "PRIVATE_KEY", "CREDENTIALS",
            "apiKey", "NPM_TOKEN",
        ):
            self.assertTrue(sensitive_var_name(name), name)

    def test_safe_var_names(self):
        for name in ("APP_HOME", "PORT", "PYTHON_VERSION", "PATH", "AUTHOR", "PWD"):
            self.assertFalse(sensitive_var_name(name), name)

    def test_literal_secret_values(self):
        self.assertTrue(is_literal_secret_value("hunter2"))
        self.assertTrue(is_literal_secret_value("abc123"))
        self.assertFalse(is_literal_secret_value(""))
        self.assertFalse(is_literal_secret_value("   "))
        self.assertFalse(is_literal_secret_value("${SECRET}"))
        self.assertFalse(is_literal_secret_value("$TOKEN"))

    def test_sensitive_paths(self):
        cases = {
            "id_rsa": True,
            "id_ed25519": True,
            ".env": True,
            "config/.env": True,
            ".env.production": True,
            "credentials": True,
            "credentials.json": True,
            ".git/config": True,
            ".git": True,
            ".aws/credentials": True,
            "id_rsa.pub": False,
            ".env.example": False,
            ".env.sample": False,
            ".env.template": False,
            "credentials.example": False,
            ".gitignore": False,
            ".github/workflows/ci.yml": False,
            "src/app.py": False,
            ".": False,
            "*": False,
        }
        for source, expected in cases.items():
            self.assertEqual(sensitive_source_paths([source]), [source] if expected else [], source)

    def test_sensitive_paths_multiple_hits_keep_order(self):
        self.assertEqual(
            sensitive_source_paths(["id_rsa", "app.py", ".env", "credentials.json"]),
            ["id_rsa", ".env", "credentials.json"],
        )


class SplitCopyInstructionTests(unittest.TestCase):
    def test_shell_form(self):
        dock = parse_dockerfile(
            "FROM alpine:3.19\nCOPY --chown=app:app src /dest\n"
        )
        sources, dest = split_copy_instruction(dock.stages[0].instructions[0])
        self.assertEqual(sources, ["src"])
        self.assertEqual(dest, "/dest")

    def test_json_form(self):
        dock = parse_dockerfile(
            'FROM alpine:3.19\nCOPY ["file one.txt", "/app/"]\n'
        )
        sources, dest = split_copy_instruction(dock.stages[0].instructions[0])
        self.assertEqual(sources, ["file one.txt"])
        self.assertEqual(dest, "/app/")

    def test_multiple_sources(self):
        dock = parse_dockerfile("FROM alpine:3.19\nCOPY a b /dest/\n")
        sources, dest = split_copy_instruction(dock.stages[0].instructions[0])
        self.assertEqual(sources, ["a", "b"])
        self.assertEqual(dest, "/dest/")


if __name__ == "__main__":
    unittest.main()
