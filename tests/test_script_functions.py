"""Functions of bin/image-sbom that compare files and attestations, run with stubs for cosign and the registry."""

import base64
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from image_sbom.bom import serialize
from tests.support import DIGEST, ROOT

INDEX_DIGEST = "sha256:" + "c" * 64
FILE = "x-1-linux-amd64.cdx.json"
SBOM = {"bomFormat": "CycloneDX", "components": [{"purl": "pkg:deb/ubuntu/a@1?arch=all&distro=ubuntu-26.04"}]}


def protojson(predicate: dict, spaced: bool = False) -> str:
    """One line of verify-attestation output, the statement as cosign 3.0.6 and later write it: nothing escaped beyond
    JSON's needs, so `&` stays as it is, and in some builds a space after each comma."""
    separators = (", ", ":") if spaced else (",", ":")
    # the statement's fields in their proto order, the predicate's keys sorted
    body = json.dumps(predicate, sort_keys=True, ensure_ascii=False, separators=separators)
    text = f'{{"predicateType":"https://cyclonedx.org/bom"{separators[0]}"predicate":{body}}}'
    return json.dumps({"payload": base64.b64encode(text.encode()).decode()}) + "\n"


def run(script: str, work: Path) -> subprocess.CompletedProcess:
    """Sources the script for one platform image, x:1 on amd64, and runs `script` in the work folder."""
    prelude = f"""
source "{ROOT / "bin" / "image-sbom"}"
WORK_ROOT={work} REPOSITORY=x TAG=1 INDEX_DIGEST={INDEX_DIGEST}
PLATFORMS=("{DIGEST} amd64")
# cosign's output for a digest comes from the file named by the digest, the counts from files of their own
find_attestations() {{ cp "{work}/${{1##*@}}.jsonl" "$2"; }}
sbom_bundles() {{ cat "{work}/listed"; }}
tag_form_sboms() {{ cat "{work}/tagged"; }}
"""
    return subprocess.run(["bash", "-c", prelude + script], capture_output=True, timeout=60)


class ScriptFunctionsTest(unittest.TestCase):

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.work = Path(self.directory.name)
        (self.work / "files").mkdir()
        # the file as generate writes it, and the attestations as two cosign 3.1.6 builds write them, so no two of the
        # three have the same bytes
        (self.work / "files" / FILE).write_bytes(serialize(SBOM))
        (self.work / f"{DIGEST}.jsonl").write_text(protojson(SBOM))
        (self.work / f"{INDEX_DIGEST}.jsonl").write_text(protojson(SBOM, spaced=True))

    def tearDown(self):
        self.directory.cleanup()

    def test_carries_by_content_and_by_bytes(self):
        files, index = self.work / "files" / FILE, self.work / f"{INDEX_DIGEST}.jsonl"
        self.assertEqual(0, run(f'carries "{files}" "{index}" "{INDEX_DIGEST}" content', self.work).returncode)
        # 1 for no, as opposed to a failure, which exits 1 too
        result = run(f'carries "{files}" "{index}" "{INDEX_DIGEST}" || echo no', self.work)
        self.assertEqual((0, b"no\n"), (result.returncode, result.stdout), result.stderr.decode())

    def test_carries_names_the_digest_of_attestations_it_cannot_read(self):
        unreadable = self.work / "unreadable.jsonl"
        unreadable.write_text('{"payload": "not base64!"}\n')
        result = run(f'carries "{self.work}/files/{FILE}" "{unreadable}" "{INDEX_DIGEST}"', self.work)
        self.assertEqual(1, result.returncode)
        self.assertIn(f"cannot compare {FILE} with the attestations of {INDEX_DIGEST}".encode(), result.stderr)

    def test_verify_adopts_the_attested_bytes(self):
        result = run(f'verify "{self.work}/files" adopt && verify "{self.work}/files"', self.work)
        self.assertEqual(0, result.returncode, result.stderr.decode())
        written = (self.work / "files" / FILE).read_bytes()
        self.assertIn(b"&distro", written)
        self.assertNotEqual(serialize(SBOM), written)
        self.assertTrue((self.work / "files" / f"{FILE}.sha256").exists())

    def test_verify_adopt_without_an_attestation_of_the_same_content(self):
        (self.work / f"{DIGEST}.jsonl").write_text(protojson(dict(SBOM, bomFormat="other")))
        result = run(f'verify "{self.work}/files" adopt', self.work)
        self.assertEqual(1, result.returncode)
        self.assertIn(b"does not carry", result.stderr)

    def test_verify_adopt_on_attestations_it_cannot_compare(self):
        (self.work / "files" / FILE).write_text("not json")
        result = run(f'verify "{self.work}/files" adopt', self.work)
        self.assertEqual(1, result.returncode)
        self.assertIn(f"cannot compare {FILE} with the attestations".encode(), result.stderr)

    def test_verify_refuses_the_same_content_in_another_form(self):
        result = run(f'py sha256 "{self.work}/files/{FILE}" >"{self.work}/files/{FILE}.sha256"; '
                     f'verify "{self.work}/files"', self.work)
        self.assertEqual(1, result.returncode)
        self.assertIn(b"does not carry", result.stderr)

    def test_lacking_on_index_by_content(self):
        index = self.work / f"{INDEX_DIGEST}.jsonl"
        (self.work / FILE).write_bytes(serialize(SBOM))
        result = run(f'lacking_on_index "{index}"', self.work)
        self.assertEqual((0, b""), (result.returncode, result.stdout), result.stderr.decode())
        (self.work / FILE).write_bytes(serialize(dict(SBOM, bomFormat="other")))
        self.assertEqual(f"{FILE}\n".encode(), run(f'lacking_on_index "{index}"', self.work).stdout)
        index.write_text("")
        (self.work / FILE).write_bytes(serialize(SBOM))
        self.assertEqual(f"{FILE}\n".encode(), run(f'lacking_on_index "{index}"', self.work).stdout)

    def test_expect_bundles_against_the_listing(self):
        reasons = self.work / "reasons"
        reasons.write_text("cosign's reason\n")
        # (0, 1, 1) is a digest without bundles whose tag form cosign verified, which the tag-form message names
        cases = (
            (0, 0, 0, None), (1, 1, 0, None), (2, 1, 0, b"1 of them verified"), (0, 1, 0, b"the registry lists 0"),
            (0, 0, 1, b"older tag form"), (1, 1, 1, b"older tag form"), (0, 1, 1, b"older tag form"),
        )
        for listed, verified, tagged, message in cases:
            with self.subTest(listed=listed, verified=verified, tagged=tagged):
                (self.work / "listed").write_text(f"{listed}\n")
                (self.work / "tagged").write_text(f"{tagged}\n")
                result = run(f'expect_bundles "{DIGEST}" {verified} "{reasons}"', self.work)
                if message is None:
                    self.assertEqual(0, result.returncode, result.stderr.decode())
                else:
                    self.assertEqual(1, result.returncode)
                    self.assertIn(message, result.stderr)
                    # cosign's reasons go with the bundles that did not verify, and only with them
                    self.assertEqual(listed > verified and not tagged, b"cosign's reason" in result.stderr)


if __name__ == "__main__":
    unittest.main()
