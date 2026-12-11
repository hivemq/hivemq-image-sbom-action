"""The jar entries taken from the license plugin's SBOMs that an image ships."""

import json
import tempfile
import unittest
from pathlib import Path

from image_sbom.bom import SbomError
from image_sbom.plugin import load_plugin_sboms, merge, outermost
from tests.support import FIXTURES, fixture

OPERATOR_JAR = "/opt/hivemq-platform-operator/bin/hivemq-platform-operator.jar"


def located_in(bom: dict, path: str) -> list[dict]:
    """The components syft found in the file at that path."""
    return [
        c for c in bom["components"]
        if any(p["name"] == "syft:location:0:path" and p["value"] == path for p in c.get("properties", []))
    ]


def names(bom: dict) -> list[str]:
    """The sorted component names."""
    return sorted(c["name"] for c in bom["components"])


def copy(data: dict) -> dict:
    """A deep copy."""
    return json.loads(json.dumps(data))


def product_sbom(part: dict) -> dict:
    """A product-level SBOM in the shape of the plugin's MergeSbomsTask: the parts are application components."""
    part_top = dict(part["metadata"]["component"], type="application")
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": {"bom-ref": "hivemq-platform@1", "type": "application", "name": "hivemq-platform"}},
        "components": [part_top, *part["components"]],
        "dependencies": [{"ref": "hivemq-platform@1", "dependsOn": [part_top["bom-ref"]]}, *part["dependencies"]],
        "compositions": [{"aggregate": "incomplete", "assemblies": ["hivemq-platform@1"]}],
    }


def other_jar(plugin: dict) -> dict:
    """The plugin SBOM as if it described another jar, other.jar, sharing the same libraries."""
    other = copy(plugin)
    other["metadata"]["component"]["bom-ref"] = "other-jar"
    other["metadata"]["component"]["name"] = "other"
    for p in other["metadata"]["component"]["properties"]:
        if p["name"] == "bsi:component:filename":
            p["value"] = "other.jar"
    return other


class MergeTest(unittest.TestCase):

    def setUp(self):
        self.bom = fixture("operator.cdx.json")
        self.plugin = fixture("plugin/hivemq-platform-operator.cdx.json")
        self.image_ref = self.bom["metadata"]["component"]["bom-ref"]
        self.removed_refs = {c["bom-ref"] for c in located_in(self.bom, OPERATOR_JAR)}

    def test_removes_what_syft_found_in_a_jar_the_plugin_describes(self):
        merge(self.bom, [self.plugin])
        self.assertEqual([], located_in(self.bom, OPERATOR_JAR))
        self.assertFalse(any("HiveMQPlatformOperatorMain" in c.get("purl", "") for c in self.bom["components"]))

    def test_adds_the_plugin_components_and_its_top_level_component(self):
        merge(self.bom, [self.plugin])
        refs = {c["bom-ref"] for c in self.bom["components"]}
        self.assertIn(self.plugin["metadata"]["component"]["bom-ref"], refs)
        for c in self.plugin["components"]:
            self.assertIn(c["bom-ref"], refs)

    def test_keeps_jars_without_a_plugin_sbom_and_the_runtime(self):
        merge(self.bom, [self.plugin])
        present = names(self.bom)
        for name in ("gethostname4j", "hivemq-platform-operator-init-app", "jrt-fs", "openjdk", "adduser"):
            self.assertIn(name, present)

    def test_drops_removed_components_from_the_dependencies(self):
        removed = sorted(self.removed_refs)
        self.bom["dependencies"].append({"ref": self.image_ref, "dependsOn": removed})
        self.bom["dependencies"].append({"ref": removed[0], "dependsOn": [removed[1]]})
        merge(self.bom, [self.plugin])
        for entry in self.bom["dependencies"]:
            self.assertNotIn(entry["ref"], self.removed_refs)
            self.assertFalse(self.removed_refs & set(entry.get("dependsOn", [])))

    def test_the_image_depends_on_the_plugin_top_level_component(self):
        merge(self.bom, [self.plugin])
        entry = next(d for d in self.bom["dependencies"] if d["ref"] == self.image_ref)
        self.assertIn(self.plugin["metadata"]["component"]["bom-ref"], entry["dependsOn"])

    def test_carries_the_plugin_dependencies(self):
        merge(self.bom, [self.plugin])
        refs = {d["ref"] for d in self.bom["dependencies"]}
        for entry in self.plugin["dependencies"]:
            self.assertIn(entry["ref"], refs)

    def test_reports_an_sbom_whose_jars_syft_found_nowhere(self):
        result = merge(self.bom, [self.plugin, other_jar(self.plugin)])
        self.assertEqual(["other.jar"], result.unmatched)

    def test_keeps_a_shared_component_once_and_warns_when_the_two_differ(self):
        other = other_jar(self.plugin)
        other["components"][0]["description"] = "changed"
        result = merge(self.bom, [self.plugin, other])
        shared = other["components"][0]["bom-ref"]
        self.assertEqual(1, sum(1 for c in self.bom["components"] if c["bom-ref"] == shared))
        self.assertEqual(1, len(result.warnings))
        self.assertIn(shared, result.warnings[0])

    def test_unites_dependency_lists_of_a_shared_component(self):
        other = other_jar(self.plugin)
        shared = other["components"][0]["bom-ref"]
        other["dependencies"].append({"ref": shared, "dependsOn": ["extra"]})
        merge(self.bom, [self.plugin, other])
        entries = [d for d in self.bom["dependencies"] if d["ref"] == shared]
        self.assertEqual(1, len(entries))
        self.assertIn("extra", entries[0]["dependsOn"])

    def test_a_product_sbom_takes_the_place_of_its_parts(self):
        product = product_sbom(self.plugin)
        merge(self.bom, [self.plugin, product])
        part_ref = self.plugin["metadata"]["component"]["bom-ref"]
        parts = [c for c in self.bom["components"] if c["bom-ref"] == part_ref]
        self.assertEqual(1, len(parts))
        self.assertEqual("application", parts[0]["type"])
        entry = next(d for d in self.bom["dependencies"] if d["ref"] == self.image_ref)
        self.assertEqual(["hivemq-platform@1"], entry["dependsOn"])
        self.assertEqual([], located_in(self.bom, OPERATOR_JAR))

    def test_reports_a_part_of_a_product_that_the_image_lacks(self):
        product = product_sbom(self.plugin)
        missing = json.loads(json.dumps(product["components"][0]))
        missing["bom-ref"] = "pkg:maven/com.hivemq/missing@1"
        for p in missing["properties"]:
            if p["name"] == "bsi:component:filename":
                p["value"] = "missing.jar"
        product["components"].append(missing)
        product["dependencies"][0]["dependsOn"].append(missing["bom-ref"])
        self.assertEqual(["missing.jar"], merge(self.bom, [product]).unmatched)

    def test_does_not_require_the_shaded_libraries_of_a_jar(self):
        self.assertEqual([], merge(self.bom, [self.plugin]).unmatched)

    def test_fails_on_a_dependency_entry_without_ref(self):
        self.plugin["dependencies"].append({"dependsOn": ["x"]})
        with self.assertRaisesRegex(SbomError, "no ref"):
            merge(self.bom, [self.plugin])

    def test_fails_on_a_plugin_sbom_without_top_level_bom_ref(self):
        del self.plugin["metadata"]["component"]["bom-ref"]
        with self.assertRaisesRegex(SbomError, "no bom-ref"):
            merge(self.bom, [self.plugin])

    def test_carries_the_compositions(self):
        merge(self.bom, [product_sbom(self.plugin)])
        self.assertEqual([{"aggregate": "incomplete", "assemblies": ["hivemq-platform@1"]}], self.bom["compositions"])

    def test_changes_nothing_without_plugin_sboms(self):
        before = copy(self.bom)
        self.assertEqual(([], []), tuple(merge(self.bom, [])))
        self.assertEqual(before, self.bom)


class OutermostTest(unittest.TestCase):

    def test_a_product_sbom_replaces_the_sboms_of_its_parts(self):
        part = fixture("plugin/hivemq-platform-operator.cdx.json")
        product = product_sbom(part)
        self.assertEqual([product], outermost([part, product]))

    def test_keeps_unrelated_sboms(self):
        part = fixture("plugin/hivemq-platform-operator.cdx.json")
        other = other_jar(part)
        self.assertEqual([part, other], outermost([part, other]))

    def test_keeps_an_sbom_without_top_level_bom_ref_next_to_components_without_one(self):
        part = fixture("plugin/hivemq-platform-operator.cdx.json")
        del part["metadata"]["component"]["bom-ref"]
        part["components"].append({"type": "library", "name": "no-ref"})
        self.assertEqual([part], outermost([part]))


class LoadPluginSbomsTest(unittest.TestCase):

    def test_reads_only_cyclonedx_files_of_the_license_plugin(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "000-hivemq-platform-operator.cdx.json").write_text(
                (FIXTURES / "plugin" / "hivemq-platform-operator.cdx.json").read_text()
            )
            (root / "001-other.cdx.json").write_text(json.dumps({"bomFormat": "CycloneDX", "components": []}))
            (root / "002-not-cyclonedx.cdx.json").write_text(json.dumps({"hello": "world"}))
            (root / "003-list.cdx.json").write_text(json.dumps([1, 2]))
            (root / "bom.json").write_text((FIXTURES / "plugin" / "hivemq-platform-operator.cdx.json").read_text())
            sboms = load_plugin_sboms(root)
        self.assertEqual(1, len(sboms))
        self.assertEqual("hivemq-platform-operator", sboms[0]["metadata"]["component"]["name"])

    def test_fails_on_a_file_that_is_not_json(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "000-broken.cdx.json").write_text("{")
            with self.assertRaisesRegex(SbomError, "000-broken.cdx.json"):
                load_plugin_sboms(Path(directory))


if __name__ == "__main__":
    unittest.main()
