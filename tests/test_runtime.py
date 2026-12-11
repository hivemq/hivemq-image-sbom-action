"""The Java runtime entry and the deb packages HiveMQ builds."""

import unittest

from image_sbom.bom import SbomError
from image_sbom.runtime import correct_own_packages, correct_runtime, jvm_release
from tests.support import component, fixture, property_values, vendors

OPENJDK_CPE = "cpe:2.3:a:oracle:openjdk:25.0.5.1:*:*:*:*:*:*:*"


class CorrectRuntimeTest(unittest.TestCase):

    # --- Temurin ---

    def test_temurin_keeps_bom_ref_and_version(self):
        bom = fixture("temurin.cdx.json")
        before = dict(component(bom, "openjdk"))
        correct_runtime(bom, jvm_release(fixture("temurin.syft.json")), vendors())
        runtime = component(bom, "temurin")
        self.assertEqual(before["bom-ref"], runtime["bom-ref"])
        self.assertEqual("25.0.5.1+2-LTS", runtime["version"])

    def test_temurin_keeps_the_properties_grype_reads(self):
        bom = fixture("temurin.cdx.json")
        correct_runtime(bom, jvm_release(fixture("temurin.syft.json")), vendors())
        runtime = component(bom, "temurin")
        self.assertEqual(["binary"], property_values(runtime, "syft:package:type"))
        self.assertEqual(["java-jvm-installation"], property_values(runtime, "syft:package:metadataType"))

    def test_temurin_names_the_vendor(self):
        bom = fixture("temurin.cdx.json")
        correct_runtime(bom, jvm_release(fixture("temurin.syft.json")), vendors())
        runtime = component(bom, "temurin")
        self.assertEqual({"name": "Eclipse Adoptium"}, runtime["supplier"])
        self.assertEqual(
            "pkg:generic/adoptium/temurin@25.0.5.1%2B2-LTS"
            "?repository_url=https%3A%2F%2Fgithub.com%2Fadoptium%2Fjdk25u.git",
            runtime["purl"],
        )
        self.assertEqual(["Temurin-25.0.5.1+2"], property_values(runtime, "hivemq:java:implementorVersion"))

    def test_temurin_writes_the_openjdk_cpe(self):
        bom = fixture("temurin.cdx.json")
        correct_runtime(bom, jvm_release(fixture("temurin.syft.json")), vendors())
        runtime = component(bom, "temurin")
        self.assertEqual(OPENJDK_CPE, runtime["cpe"])
        self.assertEqual([], property_values(runtime, "syft:cpe23"))

    # --- Zulu ---

    def test_zulu_moves_the_openjdk_cpe_into_the_cpe_field(self):
        bom = fixture("zulu.cdx.json")
        correct_runtime(bom, jvm_release(fixture("zulu.syft.json")), vendors())
        runtime = component(bom, "zulu")
        self.assertEqual(OPENJDK_CPE, runtime["cpe"])
        self.assertEqual(["cpe:2.3:a:azul:zulu:25.0.5.1:*:*:*:*:*:*:*"], property_values(runtime, "syft:cpe23"))

    def test_zulu_names_the_vendor(self):
        bom = fixture("zulu.cdx.json")
        correct_runtime(bom, jvm_release(fixture("zulu.syft.json")), vendors())
        runtime = component(bom, "zulu")
        self.assertEqual({"name": "Azul Systems, Inc."}, runtime["supplier"])
        self.assertEqual("pkg:generic/azul/zulu@25.0.5.1%2B2-LTS", runtime["purl"])
        self.assertEqual(["Zulu25.38+201-CA"], property_values(runtime, "hivemq:java:implementorVersion"))

    # --- Other vendors and the source repository ---

    def test_corretto(self):
        bom = fixture("temurin.cdx.json")
        release = dict(jvm_release(fixture("temurin.syft.json")), implementor="Amazon.com Inc.")
        correct_runtime(bom, release, vendors())
        runtime = component(bom, "corretto")
        self.assertEqual({"name": "Amazon.com Inc."}, runtime["supplier"])
        self.assertTrue(runtime["purl"].startswith("pkg:generic/amazon/corretto@"))

    def test_sapmachine(self):
        bom = fixture("temurin.cdx.json")
        release = dict(jvm_release(fixture("temurin.syft.json")), implementor="SAP SE")
        correct_runtime(bom, release, vendors())
        runtime = component(bom, "sapmachine")
        self.assertEqual({"name": "SAP SE"}, runtime["supplier"])
        self.assertTrue(runtime["purl"].startswith("pkg:generic/sap/sapmachine@"))

    def test_falls_back_to_the_build_source_repository(self):
        bom = fixture("temurin.cdx.json")
        release = jvm_release(fixture("temurin.syft.json"))
        del release["sourceRepo"]
        correct_runtime(bom, release, vendors())
        build_repository = "https%3A%2F%2Fgithub.com%2Fadoptium%2Ftemurin-build.git"
        self.assertTrue(component(bom, "temurin")["purl"].endswith(f"?repository_url={build_repository}"))

    # --- Failures ---

    def test_fails_on_a_vendor_outside_the_table(self):
        bom = fixture("temurin.cdx.json")
        release = dict(jvm_release(fixture("temurin.syft.json")), implementor="Example Runtime Corp.")
        with self.assertRaisesRegex(SbomError, "Example Runtime Corp."):
            correct_runtime(bom, release, vendors())

    def test_fails_without_an_openjdk_cpe(self):
        bom = fixture("temurin.cdx.json")
        component(bom, "openjdk")["cpe"] = "cpe:2.3:a:example:runtime:25:*:*:*:*:*:*:*"
        with self.assertRaisesRegex(SbomError, "OpenJDK CPE"):
            correct_runtime(bom, jvm_release(fixture("temurin.syft.json")), vendors())

    def test_fails_on_two_runtimes_in_the_scan(self):
        syft = fixture("temurin.syft.json")
        syft["artifacts"].append(syft["artifacts"][0])
        with self.assertRaisesRegex(SbomError, "found 2"):
            jvm_release(syft)

    def test_fails_on_two_runtime_entries(self):
        bom = fixture("temurin.cdx.json")
        bom["components"].append(dict(component(bom, "openjdk"), **{"bom-ref": "second"}))
        with self.assertRaisesRegex(SbomError, "found 2"):
            correct_runtime(bom, jvm_release(fixture("temurin.syft.json")), vendors())


class CorrectOwnPackagesTest(unittest.TestCase):

    def test_moves_a_package_hivemq_maintains_out_of_the_ubuntu_namespace(self):
        bom = fixture("zulu.cdx.json")
        correct_own_packages(bom)
        self.assertTrue(component(bom, "hivemq-zulu25-jre")["purl"].startswith("pkg:deb/hivemq/hivemq-zulu25-jre@"))

    def test_recognizes_a_package_by_its_name_too(self):
        bom = fixture("zulu.cdx.json")
        component(bom, "hivemq-zulu25-jre")["publisher"] = "Release Engineering <releases@example.com>"
        correct_own_packages(bom)
        self.assertTrue(component(bom, "hivemq-zulu25-jre")["purl"].startswith("pkg:deb/hivemq/"))

    def test_keeps_ubuntu_packages(self):
        bom = fixture("zulu.cdx.json")
        correct_own_packages(bom)
        self.assertTrue(component(bom, "adduser")["purl"].startswith("pkg:deb/ubuntu/adduser@"))


if __name__ == "__main__":
    unittest.main()
