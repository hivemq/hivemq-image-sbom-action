"""Whole `generate` runs of bin/image-sbom with stub tools on PATH, so the values of the command line reach the Python
commands as given."""

import hashlib
import json
import os
import shlex
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from tests.support import DIGEST, FIXTURES, ROOT

AMD64 = {"digest": DIGEST, "platform": {"architecture": "amd64", "os": "linux"}}
ARM64_DIGEST = "sha256:" + "d" * 64
ARM64 = {"digest": ARM64_DIGEST, "platform": {"architecture": "arm64", "os": "linux"}}
INDEX_TYPE = "application/vnd.oci.image.index.v1+json"
INDEX = {"mediaType": INDEX_TYPE, "manifests": [AMD64]}
TWO_PLATFORMS = {"mediaType": INDEX_TYPE, "manifests": [AMD64, ARM64]}
LICENSE = ("--license", "Apache-2.0", "--license-url", "https://www.apache.org/licenses/LICENSE-2.0")
FILE = "mqtt-cli-4.58.0-linux-amd64.cdx.json"
# one script for every tool, told apart by the name it is called by; syft writes the trimmed Temurin scan, and fails
# for the digest STUB_FAIL_DIGEST names
STUB = """#!/usr/bin/env bash
case "$(basename "$0") $1" in
  "syft version" | "crane version" | "cosign version" | "cyclonedx version") echo "stub" ;;
  "syft scan")
    if [[ -n "${STUB_FAIL_DIGEST:-}" && "$2" == *"@${STUB_FAIL_DIGEST}" ]]; then
      echo "stub scan failed" >&2
      exit 1
    fi
    for arg in "$@"; do
      case $arg in
        cyclonedx-json@1.6=*) cp "${STUB_FIXTURES}/temurin.cdx.json" "${arg#*=}" ;;
        syft-json=*) cp "${STUB_FIXTURES}/temurin.syft.json" "${arg#*=}" ;;
      esac
    done
    ;;
  "crane digest") echo "${STUB_INDEX_DIGEST}" ;;
  "crane manifest") echo "${STUB_INDEX}" ;;
  "crane export") python3 -c 'import sys, tarfile; tarfile.open(fileobj=sys.stdout.buffer, mode="w|").close()' ;;
  "cyclonedx validate") ;;
  *) echo "unexpected call: $(basename "$0") $*" >&2; exit 1 ;;
esac
"""


class GenerateTest(unittest.TestCase):

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.work = Path(self.directory.name)
        tools = self.work / "tools"
        tools.mkdir()
        (tools / "stub").write_text(STUB)
        (tools / "stub").chmod(0o755)
        for name in ("syft", "crane", "cosign", "cyclonedx"):
            (tools / name).symlink_to(tools / "stub")
        self.env = dict(
            os.environ, PATH=f"{tools}{os.pathsep}{os.environ['PATH']}", IMAGE_SBOM_USE_PATH="1",
            STUB_FIXTURES=str(FIXTURES), STUB_INDEX_DIGEST="sha256:" + "c" * 64, STUB_INDEX=json.dumps(INDEX),
        )
        self.env.pop("REGISTRY_USERNAME", None)
        self.env.pop("COSIGN_REPOSITORY", None)

    def tearDown(self):
        self.directory.cleanup()

    def run_generate(self, out: str, *extra: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [
                "bash", str(ROOT / "bin" / "image-sbom"), "generate", "--image", "hivemq/mqtt-cli:4.58.0",
                "--version", "4.58.0", "--out", out, *LICENSE, *extra,
            ],
            capture_output=True, timeout=120, cwd=self.work, env=self.env,
        )

    def generate(self, out: str, *extra: str) -> dict:
        """Runs generate for the trimmed scan into `out`, checks the .sha256 and returns the written SBOM."""
        result = self.run_generate(out, *extra)
        self.assertEqual(0, result.returncode, result.stderr.decode())
        written = (self.work / out / FILE).read_bytes()
        self.assertEqual(hashlib.sha256(written).hexdigest(), (self.work / out / f"{FILE}.sha256").read_text())
        return json.loads(written)

    def test_values_that_start_with_a_dash(self):
        written = self.generate("-out", "--license-text", "-see-terms")
        self.assertEqual("-see-terms", written["metadata"]["component"]["licenses"][0]["license"]["text"]["content"])

    def test_a_failed_scan_of_one_platform_image_writes_nothing(self):
        self.env.update(STUB_INDEX=json.dumps(TWO_PLATFORMS), STUB_FAIL_DIGEST=ARM64_DIGEST)
        # this release's files of an earlier run do not survive the failed run, whatever their architecture; a file that
        # is no SBOM stays
        out = self.work / "out"
        out.mkdir()
        for name in (FILE, f"{FILE}.sha256", "mqtt-cli-4.58.0-linux-s390x.cdx.json", "notes.txt"):
            (out / name).write_text("{}")
        result = self.run_generate("out")
        self.assertEqual(1, result.returncode, result.stderr.decode())
        self.assertIn(b"stub scan failed", result.stderr)
        self.assertEqual(["notes.txt"], [p.name for p in out.iterdir()])

    def test_sbom_files_of_other_releases_stop_the_run_after_this_releases_are_gone(self):
        out = self.work / "out"
        out.mkdir()
        others = [
            "aaa-1-linux-amd64.cdx.json", "zzz-1-linux-amd64.cdx.json.sha256", ".hidden-1-linux-amd64.cdx.json",
            ".hidden-1-linux-amd64.cdx.json.sha256", ".cdx.json", "mqtt-cli-4.58.0-linux-amd64-old.cdx.json",
        ]
        for name in [*others, FILE, f"{FILE}.sha256"]:
            (out / name).write_text("{}")
        (out / "dangling-1-linux-amd64.cdx.json").symlink_to(self.work / "missing")
        result = self.run_generate("out")
        self.assertEqual(1, result.returncode, result.stderr.decode())
        for name in [*others, "dangling-1-linux-amd64.cdx.json"]:
            self.assertIn(name.encode(), result.stderr)
        # whatever the order of the names, this release's files are gone and the others stay
        self.assertEqual(sorted([*others, "dangling-1-linux-amd64.cdx.json"]), sorted(p.name for p in out.iterdir()))

    def test_a_move_into_out_that_fails_takes_back_the_files_already_moved(self):
        self.env["STUB_INDEX"] = json.dumps(TWO_PLATFORMS)
        # moves the arm64 SBOM but fails before its .sha256, the partial move the rollback has to take back too
        real = shlex.quote(shutil.which("mv") or "/bin/mv")
        mv = self.work / "tools" / "mv"
        mv.write_text(
            f'#!/usr/bin/env bash\nif [[ "$*" == *linux-arm64* ]]; then {real} "$2" "${{@: -1}}"; exit 1; fi\n'
            f'exec {real} "$@"\n'
        )
        mv.chmod(0o755)
        result = self.run_generate("out")
        self.assertEqual(1, result.returncode, result.stderr.decode())
        self.assertIn(b"cannot move mqtt-cli-4.58.0-linux-arm64.cdx.json", result.stderr)
        self.assertEqual([], list((self.work / "out").iterdir()))

    def test_an_empty_license_text_counts_as_absent(self):
        written = self.generate("out", "--license-text", "")
        self.assertNotIn("text", written["metadata"]["component"]["licenses"][0]["license"])


if __name__ == "__main__":
    unittest.main()
