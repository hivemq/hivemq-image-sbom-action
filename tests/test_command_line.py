"""The command line of bin/image-sbom: what it refuses before it downloads a tool or reaches a registry."""

import http.server
import os
import shlex
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest

from pathlib import Path

from tests.support import ROOT

IMAGE = ("--image", "hivemq/hivemq4:4.49.0")
LICENSE = ("--license", "Apache-2.0", "--license-url", "https://www.apache.org/licenses/LICENSE-2.0")


def image_sbom(*args: str, path_prefix: str | None = None, env: dict[str, str] | None = None
               ) -> subprocess.CompletedProcess:
    """Runs the script with a tool directory it cannot create, so a run past the checks stops before any download;
    `path_prefix` goes first on PATH and `env` adds to the environment."""
    # a caller's COSIGN_REPOSITORY would send cosign elsewhere and stop the script
    env = {k: v for k, v in os.environ.items() if k not in ("IMAGE_SBOM_USE_PATH", "COSIGN_REPOSITORY")} | (env or {})
    if path_prefix is not None:
        env["PATH"] = f"{path_prefix}{os.pathsep}{env['PATH']}"
    return subprocess.run(
        ["bash", str(ROOT / "bin" / "image-sbom"), *args], capture_output=True, timeout=30,
        env=dict(env, IMAGE_SBOM_TOOLS_DIR="/dev/null/none"),
    )


class Server(http.server.ThreadingHTTPServer):
    """A local server that counts its requests and answers each with a redirect to `location`, or 200 without one;
    https with the cert.pem and key.pem of a `certificates` folder, plain http without one."""

    def __init__(self, location: str, certificates: Path | None = None):
        super().__init__(("127.0.0.1", 0), Redirect)
        self.location = location
        self.requests = 0
        if certificates is not None:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(certificates / "cert.pem", certificates / "key.pem")
            self.socket = context.wrap_socket(self.socket, server_side=True)
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def stop(self):
        self.shutdown()
        self.server_close()


class Redirect(http.server.BaseHTTPRequestHandler):
    server: Server

    # noinspection PyPep8Naming
    def do_GET(self):
        self.server.requests += 1
        self.send_response(302 if self.server.location else 200)
        if self.server.location:
            self.send_header("Location", self.server.location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, format: str, *args) -> None:
        pass


def stub_python(directory: str, script: str) -> str:
    """A directory with a python3 that runs `script`, to be put first on PATH."""
    stub = Path(directory) / "python3"
    stub.write_text(f"#!/usr/bin/env bash\n{script}\n")
    stub.chmod(0o755)
    return directory


class CommandLineTest(unittest.TestCase):

    def assert_usage_error(self, message: str, *args: str) -> subprocess.CompletedProcess:
        result = image_sbom(*args)
        self.assertEqual(2, result.returncode, result.stderr.decode())
        self.assertIn(message, result.stderr.decode())
        return result

    def assert_past_the_checks(self, *args: str):
        """The run gets to the tool install, which stops it: on Linux at the tool directory, elsewhere at once."""
        with tempfile.TemporaryDirectory() as directory:
            result = image_sbom(*args, "--out", directory)
        self.assertEqual(1, result.returncode, result.stderr.decode())
        self.assertRegex(result.stderr.decode(), "cannot create /dev/null/none|pinned tools exist for Linux only")

    def test_help_goes_to_stdout_with_exit_code_0(self):
        for args in (["-h"], ["generate", "--help"]):
            with self.subTest(args=args):
                result = image_sbom(*args)
                self.assertEqual(0, result.returncode)
                self.assertTrue(result.stdout.startswith(b"Usage:"))

    def test_no_command(self):
        self.assert_usage_error("Usage:")

    def test_unknown_command(self):
        self.assert_usage_error("unknown command 'frob'", "frob", "--bogus")

    def test_unknown_option_even_in_last_position(self):
        self.assert_usage_error("unknown argument --frobnicate", "generate", *IMAGE, "--frobnicate")

    def test_option_without_value(self):
        self.assert_usage_error("--out needs a value", "generate", *IMAGE, "--out")

    def test_required_options(self):
        self.assert_usage_error("--version is required", "generate", *IMAGE, "--out", "x", *LICENSE)
        self.assert_usage_error("--license is required", "generate", *IMAGE, "--version", "1", "--out", "x")
        self.assert_usage_error(
            "--license-url is required", "publish", *IMAGE, "--version", "1", "--out", "x", "--license", "MIT",
            "--key", "k", "--public-key", "p",
        )
        self.assert_usage_error("--key is required", "publish", *IMAGE, "--version", "1", "--out", "x", *LICENSE)
        self.assert_usage_error("--public-key is required", "verify", *IMAGE, "--out", "x")
        self.assert_usage_error("--version is required", "generate", *IMAGE, "--version", "", "--out", "x", *LICENSE)

    def test_blank_values(self):
        commands = {
            "generate": ["generate", *IMAGE, "--version", "1", "--out", "x", *LICENSE, "--license-text", "t"],
            "publish": ["publish", *IMAGE, "--version", "1", "--out", "x", *LICENSE, "--key", "k", "--public-key", "p"],
            "verify": ["verify", *IMAGE, "--out", "x", "--public-key", "p"],
        }
        options = {
            "--image": "generate", "--version": "generate", "--out": "generate", "--license": "generate",
            "--license-url": "generate", "--license-text": "generate", "--key": "publish", "--public-key": "verify",
        }
        for option, command in options.items():
            for blank in (" ", "\u00a0"):
                with self.subTest(option=option, blank=blank):
                    args = list(commands[command])
                    args[args.index(option) + 1] = blank
                    self.assert_usage_error(f"{option} is blank", *args)

    def test_a_run_that_fails_at_the_tool_install_leaves_no_sbom_in_out(self):
        with tempfile.TemporaryDirectory() as directory:
            for name in ("hivemq4-4.49.0-linux-amd64.cdx.json", "hivemq4-4.49.0-linux-amd64.cdx.json.sha256"):
                (Path(directory) / name).write_text("{}")
            result = image_sbom("generate", *IMAGE, "--version", "1", *LICENSE, "--out", directory)
            self.assertEqual(1, result.returncode, result.stderr.decode())
            self.assertRegex(result.stderr.decode(), "cannot create /dev/null/none|pinned tools exist for Linux only")
            self.assertEqual([], list(Path(directory).iterdir()))

    def test_an_empty_value_is_not_blank(self):
        self.assert_past_the_checks("generate", *IMAGE, "--version", "1", *LICENSE, "--license-text", "")

    def test_license_texts_that_are_not_blank(self):
        for text in (" The terms ", "-see-terms"):
            with self.subTest(text=text):
                self.assert_past_the_checks("generate", *IMAGE, "--version", "1", *LICENSE, "--license-text", text)

    def test_an_image_that_is_not_a_repository_and_tag(self):
        reasons = {
            "hivemq/hivemq4": "has no tag", "hivemq/hivemq4:": "has no tag", "-x/y:1": "The repository '-x/y'",
            " -x/y:1": "The repository ' -x/y'", "-h": "has no tag", "Hivemq/x:1": "The repository 'Hivemq/x'",
        }
        for image, reason in reasons.items():
            with self.subTest(image=image):
                result = self.assert_usage_error(
                    "--image is not a valid <repository>:<tag>", "generate", "--image", image,
                    "--version", "1", "--out", "x", *LICENSE,
                )
                # Python's reason reaches the log, and the check runs before the tool install, should main change
                self.assertIn(reason, result.stderr.decode())
                self.assertNotRegex(result.stderr.decode(), "cannot create|pinned tools")

    def test_without_python_3_11(self):
        # an older python3 answers the version check with 1, a missing one leaves bash's 127; python3's own words show
        for code in (1, 127):
            with self.subTest(code=code), tempfile.TemporaryDirectory() as directory:
                result = image_sbom(
                    "generate", *IMAGE, "--version", "1", "--out", "x", *LICENSE,
                    path_prefix=stub_python(directory, f'echo "stub reason" >&2; exit {code}'),
                )
                self.assertEqual(1, result.returncode, result.stderr.decode())
                self.assertIn(b"stub reason", result.stderr)
                self.assertIn(b"needs python3 3.11 or later", result.stderr)

    def test_a_python_failure_is_no_bad_image(self):
        python = shlex.quote(sys.executable)
        script = f'[[ "$1" == -m ]] && {{ echo "broken package" >&2; exit 1; }}; exec {python} "$@"'
        with tempfile.TemporaryDirectory() as directory:
            result = image_sbom(
                "generate", *IMAGE, "--version", "1", "--out", "x", *LICENSE,
                path_prefix=stub_python(directory, script),
            )
        self.assertEqual(1, result.returncode, result.stderr.decode())
        self.assertIn(b"broken package", result.stderr)
        self.assertIn(b"cannot read --image", result.stderr)

    def test_license_options_that_are_not_valid(self):
        for license_options in (
            ("--license", "Apache 2.0", "--license-url", "https://example.com/l"),
            ("--license", "Apache-2.0", "--license-url", "www.example.com/l"),
        ):
            with self.subTest(license_options=license_options):
                result = self.assert_usage_error(
                    "the license options are not valid", "generate", *IMAGE, "--version", "1", "--out", "x",
                    *license_options,
                )
                self.assertNotRegex(result.stderr.decode(), "cannot create|pinned tools")

    def test_options_a_command_does_not_take(self):
        self.assert_usage_error(
            "--key is not for generate", "generate", *IMAGE, "--version", "1", "--out", "x", *LICENSE, "--key", "k"
        )
        self.assert_usage_error(
            "--base-image is not for publish", "publish", *IMAGE, "--version", "1", "--out", "x", *LICENSE,
            "--key", "k", "--public-key", "p", "--base-image",
        )
        for option in (["--version", "1"], ["--license-text", "t"], ["--key", "k"], ["--no-java-runtime"]):
            with self.subTest(option=option):
                self.assert_usage_error(
                    f"{option[0]} is not for verify", "verify", *IMAGE, "--out", "x", "--public-key", "p", *option
                )

    def test_check_takes_the_keys_and_the_license_options(self):
        self.assert_usage_error("--key is required", "check", "--public-key", "p")
        self.assert_usage_error("--public-key is required", "check", "--key", "k")
        for option in (IMAGE, ["--version", "1"], ["--out", "x"], ["--base-image"], ["--no-java-runtime"]):
            with self.subTest(option=option):
                self.assert_usage_error(
                    f"{option[0]} is not for check", "check", "--key", "k", "--public-key", "p", *option
                )
        # the license options publish would refuse after the push
        self.assert_usage_error(
            "the license options are not valid", "check", "--key", "k", "--public-key", "p",
            "--license", "Apache 2.0", "--license-url", "https://www.apache.org/licenses/LICENSE-2.0",
        )

    def test_check_needs_no_image_and_stops_where_publish_would(self):
        with tempfile.TemporaryDirectory() as directory:
            public_key = Path(directory) / "cosign.pub"
            public_key.write_text("key")
            result = image_sbom("check", "--key", "k", "--public-key", str(public_key), *LICENSE)
            self.assertEqual(1, result.returncode, result.stderr.decode())
            self.assertRegex(result.stderr.decode(), "cannot create /dev/null/none|pinned tools exist for Linux only")
            result = image_sbom("check", "--key", "k", "--public-key", str(public_key), env={"COSIGN_REPOSITORY": "y"})
            self.assertEqual(1, result.returncode, result.stderr.decode())
            self.assertIn(b"COSIGN_REPOSITORY is set", result.stderr)

    def test_a_base_image_needs_no_license_and_takes_none(self):
        self.assert_usage_error(
            "a base image takes no license options", "generate", "--base-image", *IMAGE, "--version", "1",
            "--out", "x", "--license", "MIT",
        )
        self.assert_past_the_checks("generate", "--base-image", *IMAGE, "--version", "1")

    def test_no_java_runtime_is_not_for_a_base_image(self):
        self.assert_usage_error(
            "--no-java-runtime is not for a base image", "generate", "--base-image", *IMAGE, "--version", "1",
            "--out", "x", "--no-java-runtime",
        )

    def test_public_key_over_plain_http(self):
        # noinspection HttpUrlsUsage
        for url in ("http://www.hivemq.com/cosign.pub", "HTTP://www.hivemq.com/cosign.pub"):
            with self.subTest(url=url):
                self.assert_usage_error(
                    "--public-key must be an https URL or a file", "verify", *IMAGE, "--out", "x", "--public-key", url
                )

    def test_a_public_key_url_that_redirects_to_plain_http(self):
        if shutil.which("openssl") is None:
            self.skipTest("openssl makes the certificate of the local https server")
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(work / "key.pem"),
                 "-out", str(work / "cert.pem"), "-days", "1", "-subj", "/CN=127.0.0.1",
                 "-addext", "subjectAltName=IP:127.0.0.1"],
                check=True, capture_output=True,
            )
            plain = Server("")
            secure = Server(f"http://127.0.0.1:{plain.server_address[1]}/cosign.pub", work)
            try:
                result = image_sbom(
                    "verify", *IMAGE, "--out", directory,
                    "--public-key", f"https://127.0.0.1:{secure.server_address[1]}/cosign.pub",
                    env={"CURL_CA_BUNDLE": str(work / "cert.pem")},
                )
            finally:
                plain.stop()
                secure.stop()
        self.assertEqual(1, result.returncode, result.stderr.decode())
        self.assertIn(b"cannot download", result.stderr)
        self.assertEqual(1, secure.requests)
        self.assertEqual(0, plain.requests)

    def test_cosign_repository_is_refused_where_cosign_runs(self):
        result = image_sbom("verify", *IMAGE, "--out", "x", "--public-key", "p", env={"COSIGN_REPOSITORY": "y"})
        self.assertEqual(1, result.returncode, result.stderr.decode())
        self.assertIn(b"COSIGN_REPOSITORY is set", result.stderr)
        self.assertNotRegex(result.stderr.decode(), "cannot create|pinned tools")
        # a command line it cannot run stays a usage error
        result = image_sbom("verify", "--image", "x", "--out", "x", "--public-key", "p", env={"COSIGN_REPOSITORY": "y"})
        self.assertEqual(2, result.returncode, result.stderr.decode())
        # publish stops after clearing this release's earlier files from <out>
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "hivemq4-4.49.0-linux-amd64.cdx.json").write_text("{}")
            result = image_sbom(
                "publish", *IMAGE, "--version", "1", "--out", directory, *LICENSE, "--key", "k", "--public-key", "p",
                env={"COSIGN_REPOSITORY": "y"},
            )
            self.assertEqual(1, result.returncode, result.stderr.decode())
            self.assertIn(b"COSIGN_REPOSITORY is set", result.stderr)
            self.assertEqual([], list(Path(directory).iterdir()))
        # generate runs no cosign
        with tempfile.TemporaryDirectory() as directory:
            result = image_sbom(
                "generate", *IMAGE, "--version", "1", "--out", directory, *LICENSE, env={"COSIGN_REPOSITORY": "y"}
            )
        self.assertEqual(1, result.returncode, result.stderr.decode())
        self.assertRegex(result.stderr.decode(), "cannot create /dev/null/none|pinned tools exist for Linux only")

    def test_a_value_that_is_not_utf_8(self):
        result = subprocess.run(
            ["bash", str(ROOT / "bin" / "image-sbom"), "generate", *IMAGE, "--version", b"1\xff", "--out", "x",
             *LICENSE],
            capture_output=True, timeout=30,
        )
        self.assertEqual(2, result.returncode, result.stderr.decode(errors="replace"))
        self.assertIn(b"--version is not UTF-8", result.stderr)

    def test_unreadable_public_key_is_a_failed_step_that_leaves_out_alone(self):
        with tempfile.TemporaryDirectory() as directory:
            # verify reads <out>, so it never clears it
            (Path(directory) / "hivemq4-4.49.0-linux-amd64.cdx.json").write_text("{}")
            result = image_sbom("verify", *IMAGE, "--out", directory, "--public-key", f"{directory}/missing.pub")
            self.assertEqual(1, result.returncode, result.stderr.decode())
            self.assertIn(b"neither an https URL nor a readable file", result.stderr)
            self.assertEqual(["hivemq4-4.49.0-linux-amd64.cdx.json"], [p.name for p in Path(directory).iterdir()])


class VerifyWithRetriesTest(unittest.TestCase):
    """verify_with_retries of bin/image-sbom, with a verify that fails a given number of times and no waiting."""

    def run_retries(self, failures: int) -> tuple[subprocess.CompletedProcess, int]:
        """The run and how often verify was tried."""
        script = """
source "$1"
STUB_DIR=$2 STUB_FAILURES=$3
sleep() { :; }
verify() {
  echo "$*" >>"${STUB_DIR}/attempts"
  (($(wc -l <"${STUB_DIR}/attempts") > STUB_FAILURES)) || fail "stub verify failed"
}
verify_with_retries "$STUB_DIR" adopt
"""
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                ["bash", "-c", script, "bash", str(ROOT / "bin" / "image-sbom"), directory, str(failures)],
                capture_output=True, timeout=30,
            )
            calls = (Path(directory) / "attempts").read_text().splitlines()
        # every attempt gets verify's arguments, adopt included
        self.assertEqual([f"{directory} adopt"] * len(calls), calls)
        return result, len(calls)

    def test_passes_when_a_later_attempt_verifies(self):
        result, attempts = self.run_retries(2)
        self.assertEqual(0, result.returncode, result.stderr.decode())
        self.assertEqual(3, attempts)
        self.assertIn(b"trying verify again", result.stderr)

    def test_fails_after_three_attempts(self):
        result, attempts = self.run_retries(3)
        self.assertEqual(1, result.returncode, result.stderr.decode())
        self.assertEqual(3, attempts)
        self.assertIn(b"did not verify in three attempts", result.stderr)


if __name__ == "__main__":
    unittest.main()
