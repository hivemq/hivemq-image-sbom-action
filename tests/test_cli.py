"""The commands bin/image-sbom calls, run as it runs them."""

import base64
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

from image_sbom.bom import serialize
from tests.support import DIGEST, FIXTURES, ROOT

LICENSE = ("--license", "Apache-2.0", "--license-url", "https://www.apache.org/licenses/LICENSE-2.0")


def run(*args: str, stdin: bytes = b"") -> subprocess.CompletedProcess:
    """Runs a command of the package the way bin/image-sbom runs it."""
    env = dict(os.environ, PYTHONPATH=str(ROOT / "lib"), PYTHONSAFEPATH="1")
    return subprocess.run(
        [sys.executable, "-m", "image_sbom", *args], input=stdin, capture_output=True, env=env, cwd=ROOT
    )


def postprocess(out: Path, *extra: str, vendors: Path = ROOT / "vendors.json", scan: str = "temurin",
                repository: str = "hivemq/mqtt-cli") -> subprocess.CompletedProcess:
    """Runs postprocess on a fixture scan."""
    return run(
        "postprocess", "--scan-cdx", str(FIXTURES / f"{scan}.cdx.json"),
        "--scan-syft", str(FIXTURES / f"{scan}.syft.json"), "--vendors", str(vendors),
        "--repository", repository, "--tag", "4.58.0", "--version", "4.58.0", "--digest", DIGEST,
        "--arch", "amd64", "--out", str(out), *extra,
    )


def attestation_output(predicate: dict, form: str = "go") -> bytes:
    """One line of cosign verify-attestation output, the statement in Go encoding/json's form as cosign up to 3.0.5
    writes it ("go"), or as protojson, which cosign 3.0.6 and later use, writes it: the statement's fields in their
    proto order, the predicate's keys sorted, nothing escaped beyond JSON's needs ("protojson"), and in some builds a
    space after each comma ("protojson-spaced")."""
    if form == "go":
        payload = serialize({"predicateType": "https://cyclonedx.org/bom", "predicate": predicate})
    else:
        separators = (", ", ":") if form == "protojson-spaced" else (",", ":")
        text = json.dumps(predicate, sort_keys=True, ensure_ascii=False, separators=separators)
        payload = f'{{"predicateType":"https://cyclonedx.org/bom"{separators[0]}"predicate":{text}}}'.encode()
    return (json.dumps({"payload": base64.b64encode(payload).decode()}) + "\n").encode()


class PostprocessTest(unittest.TestCase):

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.out = Path(self.directory.name) / "out.cdx.json"

    def tearDown(self):
        self.directory.cleanup()

    def test_writes_the_processed_sbom_in_go_encoding_json_form(self):
        result = postprocess(self.out, *LICENSE)
        self.assertEqual(0, result.returncode, result.stderr.decode())
        bom = json.loads(self.out.read_text())
        self.assertIn("temurin", [c["name"] for c in bom["components"]])
        self.assertEqual(serialize(bom), self.out.read_bytes())

    def test_merges_the_plugin_sboms_of_a_folder(self):
        result = postprocess(
            self.out, *LICENSE, "--plugin-dir", str(FIXTURES / "plugin"), scan="operator",
            repository="hivemq/hivemq-platform-operator",
        )
        self.assertEqual(0, result.returncode, result.stderr.decode())
        components = json.loads(self.out.read_text())["components"]
        self.assertIn("caffeine", [c["name"] for c in components])
        self.assertFalse(any("HiveMQPlatformOperatorMain" in c.get("purl", "") for c in components))

    def test_fails_on_an_unknown_vendor_and_writes_nothing(self):
        vendors = Path(self.directory.name) / "vendors.json"
        vendors.write_text(json.dumps({"vendors": []}))
        result = postprocess(self.out, *LICENSE, vendors=vendors)
        self.assertEqual(2, result.returncode)
        self.assertIn("Eclipse Adoptium", result.stderr.decode())
        self.assertFalse(self.out.exists())

    def test_fails_on_a_vendors_file_without_vendors(self):
        vendors = Path(self.directory.name) / "vendors.json"
        vendors.write_text(json.dumps({"other": []}))
        result = postprocess(self.out, *LICENSE, vendors=vendors)
        self.assertEqual(2, result.returncode)
        self.assertIn("no list named vendors", result.stderr.decode())

    def test_fails_on_a_failed_check_and_writes_nothing(self):
        result = postprocess(self.out)
        self.assertEqual(1, result.returncode)
        self.assertIn("product license", result.stderr.decode())
        self.assertFalse(self.out.exists())

    def test_fails_on_a_license_without_url(self):
        result = postprocess(self.out, "--license", "Apache-2.0")
        self.assertEqual(2, result.returncode)
        self.assertIn("URL of its terms", result.stderr.decode())

    def test_takes_a_license_text_that_starts_with_a_dash(self):
        result = postprocess(self.out, *LICENSE, "--license-text=-see-terms")
        self.assertEqual(0, result.returncode, result.stderr.decode())
        written = json.loads(self.out.read_text())["metadata"]["component"]["licenses"][0]["license"]
        self.assertEqual("-see-terms", written["text"]["content"])

    def test_writes_license_text(self):
        result = postprocess(
            self.out, "--license", "LicenseRef-Terms", "--license-url", "https://example.com/terms",
            "--license-text", "The terms",
        )
        self.assertEqual(0, result.returncode, result.stderr.decode())
        written = json.loads(self.out.read_text())["metadata"]["component"]["licenses"][0]["license"]
        self.assertEqual({"contentType": "text/plain", "content": "The terms"}, written["text"])

    def test_a_base_image_needs_no_license(self):
        result = postprocess(self.out, "--base-image")
        self.assertEqual(0, result.returncode, result.stderr.decode())

    def test_an_image_declared_without_java_runtime(self):
        result = postprocess(
            self.out, *LICENSE, "--no-java-runtime", scan="init", repository="hivemq/hivemq-platform-operator-init"
        )
        self.assertEqual(0, result.returncode, result.stderr.decode())
        names = [c["name"] for c in json.loads(self.out.read_text())["components"]]
        self.assertIn("busybox", names)

    def test_an_image_without_java_runtime_fails_unless_declared(self):
        result = postprocess(self.out, *LICENSE, scan="init", repository="hivemq/hivemq-platform-operator-init")
        self.assertEqual(2, result.returncode)
        self.assertIn("found 0; an image without one needs --no-java-runtime", result.stderr.decode())

    def test_a_java_runtime_fails_an_image_declared_without_one(self):
        result = postprocess(self.out, *LICENSE, "--no-java-runtime")
        self.assertEqual(1, result.returncode)
        self.assertIn("declared without a Java runtime", result.stderr.decode())


class HelpersTest(unittest.TestCase):

    def test_platforms(self):
        digest = "sha256:" + "a" * 64
        index = {
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [{"digest": digest, "platform": {"architecture": "amd64", "os": "linux"}}],
        }
        result = run("platforms", stdin=json.dumps(index).encode())
        self.assertEqual(f"{digest} amd64\n", result.stdout.decode())

    def test_platforms_of_something_that_is_not_json(self):
        result = run("platforms", stdin=b"<html>")
        self.assertEqual(2, result.returncode)
        self.assertIn("image index", result.stderr.decode())

    def test_split_image(self):
        self.assertEqual("hivemq/hivemq4\n4.49.0\n", run("split-image", "hivemq/hivemq4:4.49.0").stdout.decode())

    def test_registry_urls(self):
        result = run("registry-urls", "--repository", "hivemq/hivemq4", "--digest", DIGEST)
        base = "https://registry-1.docker.io/v2/hivemq/hivemq4"
        self.assertEqual(
            f"{base}/referrers/{DIGEST}\n{base}/manifests/sha256-{DIGEST.removeprefix('sha256:')}\nhttps-only\n",
            result.stdout.decode(),
        )

    def test_registry_urls_of_a_local_registry(self):
        result = run("registry-urls", "--repository", "127.0.0.1:5000/x", "--digest", DIGEST)
        self.assertEqual("plain-http", result.stdout.decode().splitlines()[2])

    def test_sbom_bundle(self):
        statement = {"predicateType": "https://cyclonedx.org/bom"}
        bundle = {"dsseEnvelope": {"payload": base64.b64encode(json.dumps(statement).encode()).decode()}}
        self.assertEqual(0, run("sbom-bundle", stdin=json.dumps(bundle).encode()).returncode)
        self.assertEqual(3, run("sbom-bundle", stdin=b'{"messageSignature": {}}').returncode)
        self.assertEqual(2, run("sbom-bundle", stdin=b"not json").returncode)

    def test_referrer_digests_and_bundle_layer(self):
        index = {"manifests": [{"digest": DIGEST}]}
        self.assertEqual(f"{DIGEST}\n", run("referrer-digests", stdin=json.dumps(index).encode()).stdout.decode())
        manifest = {"layers": [{"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json", "digest": DIGEST}]}
        self.assertEqual(f"{DIGEST}\n", run("bundle-layer", stdin=json.dumps(manifest).encode()).stdout.decode())

    def test_check_license(self):
        self.assertEqual(0, run("check-license", *LICENSE).returncode)
        result = run("check-license", "--license", "Apache 2.0", "--license-url", "https://example.com/l")
        self.assertEqual(3, result.returncode)
        self.assertIn("Apache 2.0", result.stderr.decode())

    def test_registry_host(self):
        self.assertEqual("docker.io\n", run("registry-host", "--repository", "hivemq/hivemq4").stdout.decode())

    def test_file_name(self):
        result = run("file-name", "--repository", "hivemq/hivemq4", "--tag", "4.49.0", "--arch", "amd64")
        self.assertEqual("hivemq4-4.49.0-linux-amd64.cdx.json\n", result.stdout.decode())

    def test_sha256_without_newline(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "f"
            path.write_bytes(b"abc")
            self.assertEqual(
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                run("sha256", str(path)).stdout.decode(),
            )

    def test_error_message_without_traceback(self):
        result = run("split-image", "no-tag")
        self.assertEqual(3, result.returncode)
        self.assertIn("<repository>:<tag>", result.stderr.decode())
        self.assertNotIn("Traceback", result.stderr.decode())


class PredicateTest(unittest.TestCase):

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.sbom = Path(self.directory.name) / "sbom.cdx.json"
        self.assertEqual(0, postprocess(self.sbom, *LICENSE).returncode)
        self.output = attestation_output(json.loads(self.sbom.read_text()))
        self.target = Path(self.directory.name) / "written.cdx.json"

    def tearDown(self):
        self.directory.cleanup()

    def write(self, stdin: bytes, *extra: str, version: str = "4.58.0") -> subprocess.CompletedProcess:
        return run(
            "predicate", "--write", str(self.target), "--vendors", str(ROOT / "vendors.json"), "--version", version,
            "--digest", DIGEST, "--arch", "amd64", *extra, stdin=stdin,
        )

    def init_output(self) -> bytes:
        """The attestation of an image without a Java runtime, written by postprocess with --no-java-runtime."""
        sbom = Path(self.directory.name) / "init.cdx.json"
        result = postprocess(
            sbom, *LICENSE, "--no-java-runtime", scan="init", repository="hivemq/hivemq-platform-operator-init"
        )
        self.assertEqual(0, result.returncode, result.stderr.decode())
        return attestation_output(json.loads(sbom.read_text()))

    def test_match(self):
        self.assertEqual(0, run("predicate", "--match", str(self.sbom), stdin=self.output).returncode)

    def test_no_match(self):
        other = json.loads(self.sbom.read_text())
        other["metadata"]["component"]["version"] = "other"
        self.assertEqual(3, run("predicate", "--match", str(self.sbom), stdin=attestation_output(other)).returncode)

    def test_write_gives_the_bytes_of_the_first_run(self):
        result = self.write(self.output)
        self.assertEqual(0, result.returncode, result.stderr.decode())
        self.assertEqual(self.sbom.read_bytes(), self.target.read_bytes())

    def test_write_fails_on_an_sbom_of_another_release(self):
        result = self.write(self.output, version="4.59.0")
        self.assertEqual(1, result.returncode)
        self.assertIn("4.59.0", result.stderr.decode())
        self.assertFalse(self.target.exists())

    def test_write_takes_an_sbom_without_java_runtime_when_declared(self):
        result = self.write(self.init_output(), "--no-java-runtime")
        self.assertEqual(0, result.returncode, result.stderr.decode())
        self.assertTrue(self.target.exists())

    def test_write_fails_on_an_sbom_without_java_runtime_unless_declared(self):
        result = self.write(self.init_output())
        self.assertEqual(1, result.returncode)
        self.assertIn("found 0", result.stderr.decode())
        self.assertFalse(self.target.exists())

    def test_write_fails_without_attestation(self):
        result = self.write(b"")
        self.assertEqual(2, result.returncode)
        self.assertFalse(self.target.exists())

    def test_write_takes_the_oldest_of_several_attestations(self):
        older = json.loads(self.sbom.read_text())
        newer = json.loads(json.dumps(older))
        newer["metadata"]["timestamp"] = "2999-01-01T00:00:00Z"
        newer["serialNumber"] = "urn:uuid:00000000-0000-0000-0000-000000000000"
        result = self.write(attestation_output(newer) + attestation_output(older))
        self.assertEqual(0, result.returncode, result.stderr.decode())
        self.assertIn("2 SBOM attestations, the oldest one is used", result.stderr.decode())
        self.assertEqual(self.sbom.read_bytes(), self.target.read_bytes())

    def test_match_content_and_adopt_take_another_form(self):
        for form in ("protojson", "protojson-spaced"):
            with self.subTest(form=form):
                self.assertEqual(0, postprocess(self.sbom, *LICENSE).returncode)
                other = attestation_output(json.loads(self.sbom.read_text()), form)
                self.assertEqual(3, run("predicate", "--match", str(self.sbom), stdin=other).returncode)
                self.assertEqual(0, run("predicate", "--match-content", str(self.sbom), stdin=other).returncode)
                result = run("predicate", "--adopt", str(self.sbom), stdin=other)
                self.assertEqual(0, result.returncode, result.stderr.decode())
                self.assertEqual(0, run("predicate", "--match", str(self.sbom), stdin=other).returncode)

    def test_adopt_picks_the_same_attestation_whatever_the_order(self):
        data, original = json.loads(self.sbom.read_text()), self.sbom.read_bytes()
        spaced, compact = attestation_output(data, "protojson-spaced"), attestation_output(data, "protojson")
        adopted = []
        for stdin in (spaced + compact, compact + spaced):
            self.sbom.write_bytes(original)
            self.assertEqual(0, run("predicate", "--adopt", str(self.sbom), stdin=stdin).returncode)
            adopted.append(self.sbom.read_bytes())
        self.assertEqual(adopted[0], adopted[1])
        self.assertNotEqual(original, adopted[0])

    def test_adopt_keeps_the_exact_bytes_among_several(self):
        data, original = json.loads(self.sbom.read_text()), self.sbom.read_bytes()
        stdin = attestation_output(data, "protojson-spaced") + self.output + attestation_output(data, "protojson")
        self.assertEqual(0, run("predicate", "--adopt", str(self.sbom), stdin=stdin).returncode)
        self.assertEqual(original, self.sbom.read_bytes())

    def test_adopt_takes_only_the_attestation_of_the_same_content(self):
        data = json.loads(self.sbom.read_text())
        other = json.loads(json.dumps(data))
        other["metadata"]["component"]["version"] = "other"
        stdin = attestation_output(other, "protojson") + attestation_output(data, "protojson-spaced")
        self.assertEqual(0, run("predicate", "--adopt", str(self.sbom), stdin=stdin).returncode)
        self.assertEqual("4.58.0", json.loads(self.sbom.read_text())["metadata"]["component"]["version"])

    def test_adopt_without_an_attestation_of_the_same_content(self):
        other = json.loads(self.sbom.read_text())
        other["metadata"]["component"]["version"] = "other"
        before = self.sbom.read_bytes()
        self.assertEqual(3, run("predicate", "--adopt", str(self.sbom), stdin=attestation_output(other)).returncode)
        self.assertEqual(before, self.sbom.read_bytes())

    def test_write_prefers_the_attestation_the_index_carries(self):
        older = json.loads(self.sbom.read_text())
        newer = json.loads(json.dumps(older))
        newer["metadata"]["timestamp"] = "2999-01-01T00:00:00Z"
        index = Path(self.directory.name) / "index.jsonl"
        # the index's copy in another form, as another cosign version may have written it
        index.write_bytes(attestation_output(newer, "protojson-spaced"))
        result = self.write(attestation_output(newer) + attestation_output(older), "--index", str(index))
        self.assertEqual(0, result.returncode, result.stderr.decode())
        self.assertIn("the oldest one the index carries is used", result.stderr.decode())
        self.assertEqual("2999-01-01T00:00:00Z", json.loads(self.target.read_text())["metadata"]["timestamp"])

    def test_write_takes_the_oldest_when_the_index_carries_none(self):
        older = json.loads(self.sbom.read_text())
        newer = json.loads(json.dumps(older))
        newer["metadata"]["timestamp"] = "2999-01-01T00:00:00Z"
        index = Path(self.directory.name) / "index.jsonl"
        index.write_bytes(b"")
        result = self.write(attestation_output(newer) + attestation_output(older), "--index", str(index))
        self.assertEqual(0, result.returncode, result.stderr.decode())
        self.assertEqual(self.sbom.read_bytes(), self.target.read_bytes())

    def test_write_fails_on_another_license_than_this_run(self):
        result = run(
            "predicate", "--write", str(self.target), "--vendors", str(ROOT / "vendors.json"), "--version", "4.58.0",
            "--digest", DIGEST, "--arch", "amd64", "--license", "MIT", "--license-url", "https://example.com/mit",
            stdin=self.output,
        )
        self.assertEqual(1, result.returncode)
        self.assertIn("another product license", result.stderr.decode())
        self.assertFalse(self.target.exists())

    def test_write_takes_the_oldest_instant_whatever_the_offset(self):
        earlier = json.loads(self.sbom.read_text())
        later = json.loads(json.dumps(earlier))
        earlier["metadata"]["timestamp"] = "2026-12-10T10:00:00+02:00"
        later["metadata"]["timestamp"] = "2026-12-10T09:30:00+01:00"
        result = self.write(attestation_output(later) + attestation_output(earlier))
        self.assertEqual(0, result.returncode, result.stderr.decode())
        self.assertEqual("2026-12-10T10:00:00+02:00", json.loads(self.target.read_text())["metadata"]["timestamp"])

    def test_any_other_failure_is_a_problem_not_a_no(self):
        result = run("predicate", "--match", str(ROOT), stdin=self.output)
        self.assertEqual(2, result.returncode)

    def test_count(self):
        result = run("predicate", "--count", stdin=self.output + self.output)
        self.assertEqual("2\n", result.stdout.decode())

    def test_match_fails_when_cosign_printed_nothing_readable(self):
        result = run("predicate", "--match", str(self.sbom), stdin=b"Error fetching payload\n")
        self.assertEqual(2, result.returncode)
        self.assertIn("printed none", result.stderr.decode())

    def test_write_needs_the_release_to_check_against(self):
        result = run("predicate", "--write", str(self.target), stdin=self.output)
        self.assertEqual(2, result.returncode)
        self.assertIn("--vendors", result.stderr.decode())


class ExtractCommandTest(unittest.TestCase):

    def test_reads_the_tar_from_stdin(self):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as archive:
            info = tarfile.TarInfo("opt/x/sbom/a.cdx.json")
            info.size = 2
            archive.addfile(info, io.BytesIO(b"{}"))
        with tempfile.TemporaryDirectory() as directory:
            result = run("extract", "--out", directory, stdin=buffer.getvalue())
            self.assertEqual(0, result.returncode, result.stderr.decode())
            self.assertEqual(["000-a.cdx.json"], [p.name for p in Path(directory).iterdir()])


if __name__ == "__main__":
    unittest.main()
