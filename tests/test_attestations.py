"""Reading the SBOMs back out of cosign's verify-attestation output."""

import base64
import json
import unittest

from image_sbom.attestations import carries, predicates, same_json, with_content
from image_sbom.bom import SbomError, serialize

PREDICATE = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"name": "a", "purl": "pkg:x/a?b=1&c=2"}]}
STATEMENT = {
    "_type": "https://in-toto.io/Statement/v0.1",
    "predicateType": "https://cyclonedx.org/bom",
    "subject": [{"name": "index.docker.io/hivemq/x", "digest": {"sha256": "aaa"}}],
    "predicate": PREDICATE,
}


def envelope(statement: dict) -> str:
    """A DSSE envelope as cosign prints it, the statement in Go encoding/json's form, as cosign up to 3.0.5 writes
    it."""
    return envelope_of(serialize(statement).decode())


def envelope_of(text: str) -> str:
    """A DSSE envelope around a statement given as text, valid JSON or not."""
    payload = base64.b64encode(text.encode()).decode()
    return json.dumps({"payloadType": "application/vnd.in-toto+json", "payload": payload, "signatures": []})


class PredicatesTest(unittest.TestCase):

    def test_reads_dsse_envelopes(self):
        found = predicates([envelope(STATEMENT)])
        self.assertEqual([PREDICATE], [p.data for p in found])
        self.assertEqual(serialize(PREDICATE), found[0].raw)

    def test_reads_statements(self):
        self.assertEqual([PREDICATE], [p.data for p in predicates([json.dumps(STATEMENT)])])

    def test_keeps_the_predicate_bytes_as_written(self):
        text = '{"predicateType": "https://cyclonedx.org/bom",  "predicate" :  {"b": 1,  "a": [1, 2]}, "subject": []}'
        self.assertEqual(b'{"b": 1,  "a": [1, 2]}', predicates([text])[0].raw)

    def test_skips_blank_and_other_lines(self):
        lines = ["", "Verification for index.docker.io/hivemq/x --", envelope(STATEMENT), json.dumps({"other": 1})]
        self.assertEqual([PREDICATE], [p.data for p in predicates(lines)])

    def test_reads_every_attestation(self):
        other = dict(STATEMENT, predicate={"bomFormat": "CycloneDX"})
        self.assertEqual(2, len(predicates([envelope(STATEMENT), envelope(other)])))

    def test_fails_on_a_statement_that_is_not_valid_json(self):
        text = '{"predicateType": "https://cyclonedx.org/bom" "predicate": {"a": 1}}'
        with self.assertRaisesRegex(SbomError, "cannot be read"):
            predicates([envelope_of(text)])

    def test_fails_on_a_line_that_cannot_be_read(self):
        for line in ('{"payload": "not base64!"}', '{"payload": 5}'):
            with self.subTest(line=line), self.assertRaisesRegex(SbomError, "cannot be read"):
                predicates([line])


class CarriesTest(unittest.TestCase):

    def test_the_attested_bytes(self):
        self.assertTrue(carries(predicates([envelope(STATEMENT)]), serialize(PREDICATE)))

    def test_not_another_form_of_the_same_json(self):
        self.assertFalse(carries(predicates([envelope(STATEMENT)]), json.dumps(PREDICATE, indent=2).encode()))

    def test_not_another_content(self):
        self.assertFalse(carries(predicates([envelope(STATEMENT)]), serialize(dict(PREDICATE, specVersion="1.5"))))


class SameContentTest(unittest.TestCase):

    def test_the_same_json_in_another_form(self):
        # protojson, which cosign 3.0.6 and later write the statement with, leaves & unescaped and may add spaces
        for separators in ((",", ":"), (", ", ":")):
            with self.subTest(separators=separators):
                # the statement's fields in their proto order, the values with their keys sorted
                values = {
                    field: json.dumps(STATEMENT[field], sort_keys=True, ensure_ascii=False, separators=separators)
                    for field in ("_type", "subject", "predicateType", "predicate")
                }
                text = "{" + separators[0].join(f"{json.dumps(field)}:{value}" for field, value in values.items()) + "}"
                found = predicates([envelope_of(text)])
                self.assertEqual(found, with_content(found, serialize(PREDICATE)))
                self.assertFalse(carries(found, serialize(PREDICATE)))

    def test_true_is_not_one(self):
        found = predicates([envelope(dict(STATEMENT, predicate={"a": True}))])
        self.assertEqual([], with_content(found, serialize({"a": 1})))
        self.assertTrue(same_json({"a": [1, None, "x"]}, {"a": [1.0, None, "x"]}))
        self.assertFalse(same_json({"a": False}, {"a": 0}))

    def test_not_another_content(self):
        found = predicates([envelope(STATEMENT)])
        self.assertEqual([], with_content(found, serialize(dict(PREDICATE, specVersion="1.5"))))

    def test_fails_on_a_file_that_is_not_json(self):
        with self.assertRaisesRegex(SbomError, "cannot be read as JSON"):
            with_content(predicates([envelope(STATEMENT)]), b"not json")


if __name__ == "__main__":
    unittest.main()
