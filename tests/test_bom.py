"""The JSON form generate writes the files in, Go encoding/json's, so the same content gives the same bytes."""

import tempfile
import unittest
from pathlib import Path

from image_sbom.bom import SbomError, load, serialize


class SerializeTest(unittest.TestCase):

    def test_sorts_keys_and_writes_no_spaces(self):
        data = {"b": "c", "a": [1, {"y": None, "x": True}]}
        self.assertEqual(b'{"a":[1,{"x":true,"y":null}],"b":"c"}', serialize(data))

    def test_escapes_what_go_escapes(self):
        self.assertEqual(
            b'{"purl":"pkg:deb/x?arch=all\\u0026distro=u","text":"\\u003ca\\u003e \\u2028\\u2029"}',
            serialize({"purl": "pkg:deb/x?arch=all&distro=u", "text": "<a> \u2028\u2029"}),
        )

    def test_escapes_control_characters_as_go_does(self):
        expected = b'{"t":"\\b\\f\\n\\r\\t\\u0001\\u001f\x7f"}'
        self.assertEqual(expected, serialize({"t": "\b\f\n\r\t\u0001\u001f\u007f"}))

    def test_writes_other_characters_as_utf_8(self):
        self.assertEqual('{"name":"M\u00fcller"}'.encode(), serialize({"name": "M\u00fcller"}))


class SerializeRefusesTest(unittest.TestCase):

    def test_a_float(self):
        with self.assertRaisesRegex(SbomError, "1.0"):
            serialize({"version": 1.0})

    def test_an_integer_go_cannot_hold_exactly(self):
        with self.assertRaisesRegex(SbomError, str(2**53 + 1)):
            serialize({"n": 2**53 + 1})

    def test_a_lone_surrogate(self):
        with self.assertRaisesRegex(SbomError, "surrogate"):
            serialize({"text": "\ud800"})

    def test_booleans_and_exact_integers(self):
        self.assertEqual(b'{"a":true,"n":9007199254740992}', serialize({"a": True, "n": 2**53}))


class LoadTest(unittest.TestCase):

    def test_names_a_file_that_is_not_json(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "broken.cdx.json"
            path.write_text("{")
            with self.assertRaisesRegex(SbomError, "broken.cdx.json"):
                load(path)


if __name__ == "__main__":
    unittest.main()
