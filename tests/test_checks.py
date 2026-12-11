"""The checks a release's SBOM must pass before it is attested and published."""

import unittest

from image_sbom.checks import check
from image_sbom.image import describe_image, own_license
from image_sbom.runtime import correct_own_packages, correct_runtime, jvm_release
from tests.support import DIGEST, component, fixture, vendors


def processed() -> dict:
    """The Temurin fixture as the post-processing leaves it."""
    bom = fixture("temurin.cdx.json")
    correct_runtime(bom, jvm_release(fixture("temurin.syft.json")), vendors())
    correct_own_packages(bom)
    describe_image(
        bom, repository="hivemq/mqtt-cli", tag="4.58.0", version="4.58.0", digest=DIGEST, arch="amd64",
        licenses=own_license("Apache-2.0", "https://www.apache.org/licenses/LICENSE-2.0", None),
    )
    return bom


def errors(
    bom: dict, *, unmatched: list[str] | None = None, base_image: bool = False, arch: str = "amd64",
    java_runtime: bool = True,
) -> list[str]:
    """The check's messages for the release the fixture describes."""
    return check(
        bom, vendors=vendors(), version="4.58.0", digest=DIGEST, arch=arch, unmatched=unmatched or [],
        base_image=base_image, java_runtime=java_runtime,
    )


class CheckTest(unittest.TestCase):

    def assert_one_error(self, found: list[str], text: str):
        self.assertEqual(1, len(found), found)
        self.assertIn(text, found[0])

    # --- Passing ---

    def test_a_processed_sbom_passes(self):
        self.assertEqual([], errors(processed()))

    def test_a_base_image_needs_no_license(self):
        bom = processed()
        del bom["metadata"]["component"]["licenses"]
        self.assertEqual([], errors(bom, base_image=True))

    # --- Document ---

    def test_spec_version(self):
        bom = processed()
        bom["specVersion"] = "1.7"
        self.assert_one_error(errors(bom), "specVersion")

    def test_ubuntu_packages_present(self):
        bom = processed()
        for c in bom["components"]:
            if c.get("purl", "").startswith("pkg:deb/ubuntu/"):
                c["purl"] = c["purl"].replace("pkg:deb/ubuntu/", "pkg:deb/hivemq/")
        self.assert_one_error(errors(bom), "Ubuntu")

    def test_operating_system_identified(self):
        bom = processed()
        bom["components"] = [c for c in bom["components"] if c.get("type") != "operating-system"]
        self.assert_one_error(errors(bom), "operating system")

    def test_an_image_declared_without_java_runtime_has_none(self):
        self.assert_one_error(errors(processed(), java_runtime=False), "declared without a Java runtime")

    def test_an_image_declared_without_java_runtime(self):
        bom = processed()
        bom["components"] = [c for c in bom["components"] if c.get("name") != "temurin"]
        self.assertEqual([], errors(bom, java_runtime=False))

    def test_no_file_entries(self):
        bom = processed()
        bom["components"].append({"bom-ref": "file-1", "type": "file", "name": "/etc/passwd"})
        self.assert_one_error(errors(bom), "file entries")

    def test_every_plugin_sbom_matched(self):
        self.assert_one_error(errors(processed(), unmatched=["hivemq-platform-operator"]), "hivemq-platform-operator")

    # --- Runtime ---

    def test_one_runtime(self):
        bom = processed()
        bom["components"].append(dict(component(bom, "temurin"), **{"bom-ref": "second"}))
        self.assert_one_error(errors(bom), "found 2")

    def test_runtime_supplier_in_the_table(self):
        bom = processed()
        component(bom, "temurin")["supplier"] = {"name": "Oracle"}
        self.assert_one_error(errors(bom), "supplier")

    def test_runtime_cpe(self):
        bom = processed()
        component(bom, "temurin")["cpe"] = "cpe:2.3:a:eclipse:temurin:25.0.5.1:*:*:*:*:*:*:*"
        self.assert_one_error(errors(bom), "cpe")

    def test_runtime_cpe_version(self):
        bom = processed()
        component(bom, "temurin")["cpe"] = "cpe:2.3:a:oracle:openjdk:21.0.1:*:*:*:*:*:*:*"
        self.assert_one_error(errors(bom), "cpe")

    def test_runtime_cpe_version_in_full(self):
        bom = processed()
        component(bom, "temurin")["cpe"] = "cpe:2.3:a:oracle:openjdk:25.0.5:*:*:*:*:*:*:*"
        self.assert_one_error(errors(bom), "cpe")

    def test_runtime_cpe_version_of_a_legacy_version(self):
        bom = processed()
        runtime = component(bom, "temurin")
        runtime["version"] = "1.8.0_392-b08"
        runtime["cpe"] = "cpe:2.3:a:oracle:openjdk:1.8.0:update392:*:*:*:*:*:*"
        self.assertEqual([], errors(bom))

    def test_runtime_cpe_version_of_a_version_with_two_underscores(self):
        bom = processed()
        runtime = component(bom, "temurin")
        runtime["version"] = "1.8.0_392_b08"
        runtime["cpe"] = "cpe:2.3:a:oracle:openjdk:1.8.0_392_b08:*:*:*:*:*:*:*"
        self.assertEqual([], errors(bom))

    def test_runtime_type_properties(self):
        bom = processed()
        runtime = component(bom, "temurin")
        runtime["properties"] = [p for p in runtime["properties"] if p["name"] != "syft:package:type"]
        self.assert_one_error(errors(bom), "syft:package:type")

    # --- Top-level component ---

    def test_purl_names_the_digest(self):
        bom = processed()
        bom["metadata"]["component"]["purl"] = "pkg:oci/mqtt-cli@sha256%3Aother?arch=amd64"
        self.assert_one_error(errors(bom), "purl")

    def test_purl_names_the_architecture(self):
        self.assert_one_error(errors(processed(), arch="arm64"), "purl")

    def test_purl_names_the_whole_architecture(self):
        self.assert_one_error(errors(processed(), arch="amd6"), "purl")

    def test_purl_is_an_oci_purl(self):
        bom = processed()
        top = bom["metadata"]["component"]
        top["purl"] = top["purl"].replace("pkg:oci/", "pkg:docker/")
        self.assert_one_error(errors(bom), "purl")

    def test_creator_on_metadata(self):
        bom = processed()
        del bom["metadata"]["manufacturer"]
        self.assert_one_error(errors(bom), "creator")

    def test_creator_on_top_level_component(self):
        bom = processed()
        del bom["metadata"]["component"]["manufacturer"]
        self.assert_one_error(errors(bom), "creator")

    def test_version(self):
        bom = processed()
        bom["metadata"]["component"]["version"] = DIGEST
        self.assert_one_error(errors(bom), "version")

    def test_license(self):
        bom = processed()
        del bom["metadata"]["component"]["licenses"]
        self.assert_one_error(errors(bom), "license")

    def test_license_declared_and_concluded(self):
        bom = processed()
        top = bom["metadata"]["component"]
        top["licenses"] = top["licenses"][:1]
        self.assert_one_error(errors(bom), "declared and concluded")


if __name__ == "__main__":
    unittest.main()
