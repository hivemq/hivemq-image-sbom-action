"""The top-level component: release version, creator, product license and the platform image's purl."""

import unittest

from image_sbom.bom import SbomError
from image_sbom.image import describe_image, oci_purl, own_license
from tests.support import fixture

CREATOR = {"name": "HiveMQ GmbH", "contact": [{"email": "security@hivemq.com"}]}
TERMS = "https://www.hivemq.com/legal/subscription-agreement"


def describe(bom: dict, licenses: list[dict] | None = None) -> None:
    """Describes the fixture's image as mqtt-cli 4.58.0, with an Apache-2.0 license unless others are given."""
    describe_image(
        bom, repository="hivemq/mqtt-cli", tag="4.58.0", version="4.58.0", digest="sha256:bb2e", arch="amd64",
        licenses=licenses if licenses is not None else own_license("Apache-2.0", "https://example.com/l", None),
    )


class OciPurlTest(unittest.TestCase):

    def test_names_digest_architecture_repository_and_tag(self):
        self.assertEqual(
            "pkg:oci/hivemq4@sha256%3Aabc?arch=amd64&repository_url=docker.io%2Fhivemq%2Fhivemq4&tag=4.49.0",
            oci_purl("hivemq/hivemq4", "4.49.0", "sha256:abc", "amd64"),
        )

    def test_names_the_last_segment_in_lower_case(self):
        self.assertTrue(oci_purl("example/Some-Image", "1", "sha256:abc", "arm64").startswith("pkg:oci/some-image@"))


class OwnLicenseTest(unittest.TestCase):

    def test_spdx_id_declared_and_concluded(self):
        self.assertEqual(
            [
                {"license": {"id": "Apache-2.0", "url": "https://example.com/l", "acknowledgement": "declared"}},
                {"license": {"id": "Apache-2.0", "url": "https://example.com/l", "acknowledgement": "concluded"}},
            ],
            own_license("Apache-2.0", "https://example.com/l", None),
        )

    def test_license_ref_as_name_with_text(self):
        licenses = own_license("LicenseRef-HiveMQ-Subscription-Agreement", TERMS, "The terms")
        assert licenses is not None
        self.assertEqual(
            {
                "name": "LicenseRef-HiveMQ-Subscription-Agreement",
                "text": {"contentType": "text/plain", "content": "The terms"},
                "url": TERMS,
                "acknowledgement": "declared",
            },
            licenses[0]["license"],
        )
        self.assertEqual("concluded", licenses[1]["license"]["acknowledgement"])

    def test_none_without_any_part(self):
        self.assertIsNone(own_license(None, None, None))

    def test_fails_without_url(self):
        with self.assertRaisesRegex(SbomError, "URL of its terms"):
            own_license("Apache-2.0", None, None)

    def test_fails_with_text_only(self):
        with self.assertRaisesRegex(SbomError, "name"):
            own_license(None, None, "The terms")

    def test_fails_on_a_name_that_is_no_identifier(self):
        with self.assertRaisesRegex(SbomError, "neither an SPDX license id"):
            own_license("HiveMQ Subscription Agreement", TERMS, None)

    def test_fails_on_a_license_ref_with_other_characters(self):
        with self.assertRaisesRegex(SbomError, "neither an SPDX license id"):
            own_license("LicenseRef-HiveMQ_Subscription", TERMS, None)

    def test_fails_on_a_plus_the_plugin_does_not_take(self):
        with self.assertRaisesRegex(SbomError, "neither an SPDX license id"):
            own_license("GPL-2.0+", TERMS, None)

    def test_fails_on_a_url_that_is_not_http(self):
        with self.assertRaisesRegex(SbomError, "not an absolute http"):
            own_license("Apache-2.0", "ftp://example.com/l", None)

    def test_fails_on_a_blank_text(self):
        with self.assertRaisesRegex(SbomError, "blank"):
            own_license("Apache-2.0", TERMS, " ")


class DescribeImageTest(unittest.TestCase):

    def test_keeps_bom_ref_and_type(self):
        bom = fixture("temurin.cdx.json")
        before = dict(bom["metadata"]["component"])
        describe(bom)
        top = bom["metadata"]["component"]
        self.assertEqual(before["bom-ref"], top["bom-ref"])
        self.assertEqual("container", top["type"])

    def test_writes_name_version_and_purl(self):
        bom = fixture("temurin.cdx.json")
        describe(bom)
        top = bom["metadata"]["component"]
        self.assertEqual("hivemq/mqtt-cli", top["name"])
        self.assertEqual("4.58.0", top["version"])
        self.assertEqual(oci_purl("hivemq/mqtt-cli", "4.58.0", "sha256:bb2e", "amd64"), top["purl"])

    def test_writes_the_creator_on_metadata_and_top_level_component(self):
        bom = fixture("temurin.cdx.json")
        describe(bom)
        self.assertEqual(CREATOR, bom["metadata"]["manufacturer"])
        self.assertEqual(CREATOR, bom["metadata"]["component"]["manufacturer"])

    def test_writes_the_licenses(self):
        bom = fixture("temurin.cdx.json")
        describe(bom)
        expected = own_license("Apache-2.0", "https://example.com/l", None)
        self.assertEqual(expected, bom["metadata"]["component"]["licenses"])

    def test_writes_no_license_when_none_is_given(self):
        bom = fixture("temurin.cdx.json")
        describe_image(
            bom, repository="hivemq/mqtt-cli", tag="1", version="1", digest="sha256:bb2e", arch="amd64", licenses=None
        )
        self.assertNotIn("licenses", bom["metadata"]["component"])

    def test_fails_without_top_level_component(self):
        bom = fixture("temurin.cdx.json")
        del bom["metadata"]["component"]
        with self.assertRaisesRegex(SbomError, "top-level component"):
            describe(bom)


if __name__ == "__main__":
    unittest.main()
