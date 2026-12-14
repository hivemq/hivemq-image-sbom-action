"""Counting the SBOM attestations a registry lists, as bin/image-sbom does before it attests, against a local server.

The server answers plain http on 127.0.0.1, so every test also runs the fallback from https to plain http; the
server rejects the https ping before any handler records it. crane is a stub that gives a pull token for the
repository and reads its manifests and blobs from files named by their digest.
"""

import base64
import http.server
import json
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

from tests.support import ROOT, environment_without_proxy

SUBJECT = "sha256:" + "a" * 64
INDEX_TYPE = "application/vnd.oci.image.index.v1+json"
EMPTY_INDEX = json.dumps({"schemaVersion": 2, "mediaType": INDEX_TYPE, "manifests": []}).encode()
REFERRERS = f"/v2/x/referrers/{SUBJECT}"
FALLBACK = f"/v2/x/manifests/sha256-{'a' * 64}"
BUNDLE_TYPE = "application/vnd.dev.sigstore.bundle.v0.3+json"
DSSE = "application/vnd.dsse.envelope.v1+json"
TOKEN = "Authorization: Bearer stub-token"
CRANE_STUB = f"""#!/usr/bin/env bash
case $1 in
  auth) [[ "$2 $3 $4" == "token -H $CRANE_REPOSITORY" ]] && echo "{TOKEN}" ;;
  manifest | blob) [[ "${{2%@*}}" == "$CRANE_REPOSITORY" ]] && cat "${{CRANE_FILES}}/${{2##*@}}" ;;
  *) exit 1 ;;
esac
"""


def digest(number: int) -> str:
    return f"sha256:{number:064d}"


def listing(*digests: str) -> bytes:
    """A referrers index listing these manifests."""
    return json.dumps({"mediaType": INDEX_TYPE, "manifests": [{"digest": d} for d in digests]}).encode()


def referrer(layer: str, media_type: str = BUNDLE_TYPE) -> bytes:
    """A referrer manifest with one layer."""
    return json.dumps({"layers": [{"mediaType": media_type, "digest": layer}]}).encode()


def bundle(predicate_type: str) -> bytes:
    """A Sigstore bundle whose DSSE envelope holds a statement of this predicate type."""
    statement = json.dumps({"predicateType": predicate_type}).encode()
    return json.dumps({"dsseEnvelope": {"payload": base64.b64encode(statement).decode()}}).encode()


class Registry(http.server.ThreadingHTTPServer):
    """Answers each path with its prepared responses in turn, the last one again and again, and records the paths."""

    def __init__(self, responses: dict[str, list[tuple[int, dict[str, str], bytes]]]):
        super().__init__(("127.0.0.1", 0), Handler)
        self.responses = responses
        self.requested: list[str] = []
        self.tokens: list[str | None] = []
        self.accepts: list[str | None] = []


class Handler(http.server.BaseHTTPRequestHandler):
    server: Registry

    # noinspection PyPep8Naming
    def do_GET(self):
        self.server.requested.append(self.path)
        self.server.tokens.append(self.headers.get("Authorization"))
        self.server.accepts.append(self.headers.get("Accept"))
        answers = self.server.responses.get(self.path, [(404, {}, b"")])
        status, headers, body = answers.pop(0) if len(answers) > 1 else answers[0]
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    # noinspection PyShadowingBuiltins
    def log_message(self, format: str, *args) -> None:
        pass


class AgainstServer(unittest.TestCase):
    """Runs a function of the script against a local registry server and a crane stub."""

    def run_function(self, responses: dict, files: dict[str, bytes] | None = None, function: str = "sbom_bundles"
              ) -> tuple[subprocess.CompletedProcess, list[str]]:
        """Runs one of the script's functions, sbom_bundles unless named, for SUBJECT in a repository of the server,
        with crane reading `files`."""
        registry = Registry(responses)
        thread = threading.Thread(target=registry.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as work:
                stub = Path(work) / "crane"
                stub.write_text(CRANE_STUB)
                stub.chmod(0o755)
                stored = Path(work) / "files"
                stored.mkdir()
                for name, content in (files or {}).items():
                    (stored / name).write_bytes(content)
                script = f'source "$1"; WORK_ROOT=$2 REPOSITORY=$3 CRANE=$4; {function} "$5"'
                repository = f"127.0.0.1:{registry.server_address[1]}/x"
                result = subprocess.run(
                    ["bash", "-c", script, "bash", str(ROOT / "bin" / "image-sbom"), work, repository, str(stub),
                     SUBJECT],
                    capture_output=True, timeout=60,
                    env=dict(environment_without_proxy(), CRANE_FILES=str(stored), CRANE_REPOSITORY=repository),
                )
        finally:
            registry.shutdown()
            registry.server_close()
        self.tokens = registry.tokens
        self.accepts = registry.accepts
        return result, registry.requested


class SbomBundlesTest(AgainstServer):

    def test_reads_the_referrers_api(self):
        result, requested = self.run_function({REFERRERS: [(200, {"Content-Type": INDEX_TYPE}, EMPTY_INDEX)]})
        self.assertEqual((0, b"0\n"), (result.returncode, result.stdout), result.stderr.decode())
        self.assertEqual([REFERRERS], requested)
        self.assertEqual([TOKEN.removeprefix("Authorization: ")], self.tokens)
        self.assertEqual([INDEX_TYPE], self.accepts)

    def test_counts_the_sbom_bundles_among_the_referrers(self):
        sbom, signature, other = digest(1), digest(2), digest(3)
        files = {
            sbom: referrer(digest(11)), digest(11): bundle("https://cyclonedx.org/bom"),
            signature: referrer(digest(12)), digest(12): bundle("https://sigstore.dev/cosign/sign/v1"),
            other: referrer(digest(13), "application/vnd.oci.empty.v1+json"),
        }
        listed = listing(sbom, signature, other)
        result, _ = self.run_function({REFERRERS: [(200, {"Content-Type": INDEX_TYPE}, listed)]}, files)
        self.assertEqual((0, b"1\n"), (result.returncode, result.stdout), result.stderr.decode())

    def test_fails_on_a_bundle_that_cannot_be_read(self):
        files = {digest(1): referrer(digest(11)), digest(11): b"not json"}
        result, _ = self.run_function({REFERRERS: [(200, {"Content-Type": INDEX_TYPE}, listing(digest(1)))]}, files)
        self.assertEqual(1, result.returncode)
        self.assertIn(b"cannot read the Sigstore bundle", result.stderr)

    def test_trims_the_content_type_as_go_does(self):
        result, requested = self.run_function({REFERRERS: [(200, {"Content-Type": f"  {INDEX_TYPE}  "}, EMPTY_INDEX)]})
        self.assertEqual(0, result.returncode, result.stderr.decode())
        self.assertEqual([REFERRERS], requested)

    def test_reads_the_last_response_of_a_retried_request(self):
        failed = (503, {"Content-Type": "application/json", "Link": "</next>; rel=next"}, b'{"errors": []}')
        result, requested = self.run_function({REFERRERS: [failed, (200, {"Content-Type": INDEX_TYPE}, EMPTY_INDEX)]})
        self.assertEqual((0, b"0\n"), (result.returncode, result.stdout), result.stderr.decode())
        self.assertEqual([REFERRERS, REFERRERS], requested)

    def test_takes_a_listing_of_another_type_as_a_registry_without_the_api(self):
        result, requested = self.run_function({REFERRERS: [(200, {"Content-Type": "application/json"}, b"{}")]})
        self.assertEqual((0, b"0\n"), (result.returncode, result.stdout), result.stderr.decode())
        self.assertEqual([REFERRERS, FALLBACK], requested)

    def test_reads_the_fallback_tag_of_a_registry_without_the_api(self):
        for status in (400, 404, 406):
            with self.subTest(status=status):
                result, requested = self.run_function({
                    REFERRERS: [(status, {}, b"")],
                    FALLBACK: [(200, {"Content-Type": INDEX_TYPE}, EMPTY_INDEX)],
                })
                self.assertEqual((0, b"0\n"), (result.returncode, result.stdout), result.stderr.decode())
                self.assertEqual([REFERRERS, FALLBACK], requested)

    def test_fails_on_another_answer_for_the_fallback_tag(self):
        result, _ = self.run_function({FALLBACK: [(403, {}, b"")]})
        self.assertEqual(1, result.returncode)
        self.assertIn(b"reading the referrers tag", result.stderr)

    def test_fails_on_a_listing_in_several_pages(self):
        headers = {"Content-Type": INDEX_TYPE, "Link": f"<{REFERRERS}?n=1>; rel=\"next\""}
        result, _ = self.run_function({REFERRERS: [(200, headers, EMPTY_INDEX)]})
        self.assertEqual(1, result.returncode)
        self.assertIn(b"several pages", result.stderr)

    def test_fails_on_another_answer(self):
        result, _ = self.run_function({REFERRERS: [(401, {}, b"")]})
        self.assertEqual(1, result.returncode)
        self.assertIn(b"answered HTTP 401", result.stderr)


class TagFormSbomsTest(AgainstServer):
    """tag_form_sboms of bin/image-sbom, which reads the older tag form next to the referrers' fallback tag."""

    def tag_form(self, *answer: tuple[int, dict[str, str], bytes]) -> tuple[subprocess.CompletedProcess, list[str]]:
        return self.run_function({f"{FALLBACK}.att": list(answer)}, function="tag_form_sboms")

    def test_counts_the_sbom_layers(self):
        layers = [
            {"mediaType": DSSE, "annotations": {"predicateType": "https://cyclonedx.org/bom"}},
            {"mediaType": DSSE, "annotations": {"predicateType": "https://slsa.dev/provenance/v1"}},
            {"mediaType": DSSE, "annotations": {"predicateType": "https://cyclonedx.org/bom"}},
        ]
        result, requested = self.tag_form((200, {}, json.dumps({"layers": layers}).encode()))
        self.assertEqual((0, b"2\n"), (result.returncode, result.stdout), result.stderr.decode())
        self.assertEqual([f"{FALLBACK}.att"], requested)
        self.assertEqual([TOKEN.removeprefix("Authorization: ")], self.tokens)
        # both manifest types, so that a registry that keeps the attestation as an OCI manifest returns it
        accepted = [part.strip() for part in (self.accepts[0] or "").split(",")]
        self.assertEqual(
            ["application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json"],
            accepted,
        )

    def test_none_on_any_404(self):
        # what the registry says with it does not matter, as for cosign: Docker Hub, Harbor, or no body
        for body in (b'{"errors":[{"code":"MANIFEST_UNKNOWN"}]}', b'{"errors":[{"code":"NOT_FOUND"}]}', b""):
            with self.subTest(body=body):
                result, _ = self.tag_form((404, {}, body))
                self.assertEqual((0, b"0\n"), (result.returncode, result.stdout), result.stderr.decode())

    def test_fails_on_another_answer(self):
        result, _ = self.tag_form((401, {}, b'{"errors":[{"code":"NOT_FOUND"}]}'))
        self.assertEqual(1, result.returncode)
        self.assertIn(b"tag-form attestations of", result.stderr)
        self.assertIn(b"answered HTTP 401", result.stderr)


if __name__ == "__main__":
    unittest.main()
