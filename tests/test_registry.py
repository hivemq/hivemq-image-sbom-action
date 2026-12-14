"""Image references, registries and the platform images of an image index."""

import base64
import json
import unittest

from image_sbom.bom import SbomError
from image_sbom.registry import (
    bundle_layer, file_name, is_sbom_bundle, may_use_plain_http, platforms, qualified_repository, referrer_digests,
    registry_and_path, registry_host, registry_urls, split_image, tag_form_sboms,
)

CYCLONEDX = "https://cyclonedx.org/bom"

AMD64 = "sha256:" + "a" * 64
ARM64 = "sha256:" + "b" * 64
ATTESTATIONS = {"digest": "sha256:" + "c" * 64, "platform": {"architecture": "unknown", "os": "unknown"}}
INDEX = {
    "mediaType": "application/vnd.oci.image.index.v1+json",
    "manifests": [
        {"digest": AMD64, "platform": {"architecture": "amd64", "os": "linux"}},
        {"digest": ARM64, "platform": {"architecture": "arm64", "os": "linux", "variant": "v8"}},
        ATTESTATIONS,
    ],
}


def index_with(*manifests: dict) -> dict:
    """The test index with other manifests."""
    return dict(INDEX, manifests=list(manifests))


class SplitImageTest(unittest.TestCase):

    def test_repository_and_tag(self):
        self.assertEqual(("hivemq/hivemq4", "4.49.0"), split_image("hivemq/hivemq4:4.49.0"))

    def test_registry_with_port(self):
        self.assertEqual(("localhost:5000/x", "1"), split_image("localhost:5000/x:1"))

    def test_fails_without_tag(self):
        for image in ("localhost:5000/x", "127.0.0.1:5000/hivemq/x", "x:", "hivemq/hivemq4:4.49.0/x", "x"):
            with self.subTest(image=image), self.assertRaisesRegex(SbomError, "The image '.*' has no tag"):
                split_image(image)

    def test_fails_on_a_digest(self):
        with self.assertRaisesRegex(SbomError, "The image '.*' names a digest"):
            split_image(f"hivemq/hivemq4@{AMD64}")

    def test_fails_without_repository(self):
        with self.assertRaisesRegex(SbomError, "The image ':1' has no repository"):
            split_image(":1")

    def test_fails_on_a_repository_outside_the_oci_grammar(self):
        for image in ("-x/y:1", " -x/y:1", "x /y:1", "Hivemq/x:1", "x//y:1", "x/:1"):
            with self.subTest(image=image), self.assertRaisesRegex(SbomError, "The repository '"):
                split_image(image)

    def test_names_the_path_after_a_registry(self):
        with self.assertRaisesRegex(SbomError, "The path 'X' after the registry 'localhost:5000'"):
            split_image("localhost:5000/X:1")

    def test_fails_on_a_registry_without_repository(self):
        for image in ("localhost:1", "foo.bar:1", "localhost:5000:1"):
            with self.subTest(image=image), self.assertRaisesRegex(SbomError, "The image '.*' names the registry"):
                split_image(image)

    def test_fails_on_a_registry_host_that_is_not_one(self):
        for image in (
            "-registry.example/x:1", "registry .example/x:1", "a.b?c/x:1", "a.b:abc/x:1", "a.b%zz/x:1", "a..b/x:1",
            "a.b./x:1", "a.b-/x:1", "[1.2.3.4]/x:1", "[:]/x:1", "[127.0.0.1]:5999/x:1",
        ):
            with self.subTest(image=image), self.assertRaisesRegex(SbomError, "The registry '"):
                split_image(image)

    def test_takes_repositories_of_the_oci_grammar(self):
        for repository in (
            "ubuntu", "hivemq/hivemq-platform-operator", "public.ecr.aws/hivemq/library/eclipse-temurin",
            "127.0.0.1:5000/hivemq/x", "[::1]:5000/x", "[2001:db8::1]:5000/x", "[::ffff:127.0.0.1]/x",
            "localhost/a__b/c.d",
            "registry_1:5000/x", "123456789012.dkr.ecr.eu-central-1.amazonaws.com/hivemq/x",
            "registry.hmqc.dev/hivemq/x", "Registry.Example.com/x",
        ):
            with self.subTest(repository=repository):
                self.assertEqual((repository, "1"), split_image(f"{repository}:1"))

    def test_fails_on_a_tag_outside_the_oci_grammar(self):
        for image in ("x: ", "x:1.0 ", "x:1.0\n", "x:-1", "x:.1", "x:a b", "x:1.0\nx", f"x:{'a' * 129}"):
            with self.subTest(image=image), self.assertRaisesRegex(SbomError, "The tag '"):
                split_image(image)

    def test_takes_tags_of_the_oci_grammar(self):
        for tag in ("4.49.0", "4.49.0-RC1", "21-jre-noble", "_x", "a" * 128):
            with self.subTest(tag=tag):
                self.assertEqual(("x", tag), split_image(f"x:{tag}"))


class QualifiedRepositoryTest(unittest.TestCase):

    def test_adds_docker_hub_to_a_repository_without_registry(self):
        self.assertEqual("docker.io/hivemq/hivemq4", qualified_repository("hivemq/hivemq4"))

    def test_keeps_a_registry_host(self):
        repository = "public.ecr.aws/hivemq/hivemq-coffee"
        self.assertEqual(repository, qualified_repository(repository))

    def test_keeps_a_registry_with_port(self):
        self.assertEqual("localhost:5000/x", qualified_repository("localhost:5000/x"))

    def test_keeps_localhost(self):
        self.assertEqual("localhost/x", qualified_repository("localhost/x"))


class RegistryAndPathTest(unittest.TestCase):

    def test_a_first_part_with_a_dot_a_colon_or_localhost_is_the_registry(self):
        for repository, expected in (
            ("public.ecr.aws/hivemq/x", ("public.ecr.aws", "hivemq/x")),
            ("localhost:5000/x", ("localhost:5000", "x")),
            ("localhost/x", ("localhost", "x")),
            ("hivemq/hivemq4", (None, "hivemq/hivemq4")),
            ("ubuntu", (None, "ubuntu")),
            ("foo.bar", ("foo.bar", "")),
        ):
            with self.subTest(repository=repository):
                self.assertEqual(expected, registry_and_path(repository))


class RegistryHostTest(unittest.TestCase):

    def test_docker_hub(self):
        self.assertEqual("docker.io", registry_host("hivemq/hivemq4"))

    def test_named_registry(self):
        self.assertEqual("public.ecr.aws", registry_host("public.ecr.aws/hivemq/hivemq-coffee"))


class ReferrersTest(unittest.TestCase):

    def test_urls_on_docker_hub(self):
        base = "https://registry-1.docker.io/v2/hivemq/hivemq4"
        self.assertEqual(
            (f"{base}/referrers/{AMD64}", f"{base}/manifests/sha256-{'a' * 64}"), registry_urls("hivemq/hivemq4", AMD64)
        )

    def test_url_of_a_docker_hub_library_image(self):
        for repository in ("ubuntu", "index.docker.io/ubuntu"):
            expected = f"https://registry-1.docker.io/v2/library/ubuntu/referrers/{AMD64}"
            self.assertEqual(expected, registry_urls(repository, AMD64)[0])

    def test_url_on_a_named_registry(self):
        expected = f"https://public.ecr.aws/v2/hivemq/hivemq-coffee/referrers/{AMD64}"
        self.assertEqual(expected, registry_urls("public.ecr.aws/hivemq/hivemq-coffee", AMD64)[0])

    def test_https_addresses_for_every_registry(self):
        for host in ("127.0.0.1:5000", "public.ecr.aws"):
            self.assertTrue(registry_urls(f"{host}/x", AMD64)[0].startswith("https://"), host)

    def test_plain_http_where_go_containerregistry_0_22_1_falls_back_to_it(self):
        for host in (
            "127.0.0.1:5000", "localhost:5000", "foo.localhost:5000", "[::1]:5000", "10.0.0.5:5000", "172.16.0.1",
            "172.31.255.255:5000", "192.168.1.2",
        ):
            self.assertTrue(may_use_plain_http(f"{host}/x"), host)
        for host in (
            "public.ecr.aws", "8.8.8.8:5000", "172.15.255.255", "172.32.0.1", "docker.io", "registry.local",
            "registry.local:5000", "x127.0.0.1:5000", "127.0.0.10:5000",
        ):
            self.assertFalse(may_use_plain_http(f"{host}/x"), host)
        self.assertFalse(may_use_plain_http("hivemq/hivemq4"))

    def test_referrer_digests(self):
        index = {"manifests": [{"digest": AMD64, "artifactType": "application/vnd.oci.empty.v1+json"}, {"digest": "x"}]}
        self.assertEqual([AMD64], referrer_digests(index))

    def test_bundle_layer(self):
        manifest = {"layers": [{"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json", "digest": ARM64}]}
        self.assertEqual(ARM64, bundle_layer(manifest))

    def test_no_bundle_layer_with_a_malformed_digest(self):
        manifest = {"layers": [{"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json", "digest": "x"}]}
        self.assertIsNone(bundle_layer(manifest))

    def test_no_bundle_layer(self):
        manifest = {"layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": ARM64}]}
        self.assertIsNone(bundle_layer(manifest))


def bundle(predicate_type: str) -> dict:
    """A Sigstore bundle whose DSSE envelope holds a statement of this predicate type."""
    statement = {"_type": "https://in-toto.io/Statement/v1", "predicateType": predicate_type, "predicate": {}}
    return {"dsseEnvelope": {"payload": base64.b64encode(json.dumps(statement).encode()).decode()}}


class TagFormSbomsTest(unittest.TestCase):

    def test_counts_the_layers_annotated_as_sbom(self):
        layers = [
            {"mediaType": "application/vnd.dsse.envelope.v1+json", "annotations": {"predicateType": CYCLONEDX}},
            {"mediaType": "application/vnd.dsse.envelope.v1+json", "annotations": {"predicateType": "https://x/y"}},
            {"mediaType": "application/vnd.dsse.envelope.v1+json", "annotations": {"predicateType": CYCLONEDX}},
        ]
        self.assertEqual(2, tag_form_sboms({"layers": layers}))

    def test_counts_a_dsse_layer_without_annotation(self):
        # cosign 1 wrote no predicate type, so such a layer could be an SBOM
        for annotations in (None, {}, "x"):
            with self.subTest(annotations=annotations):
                layer = {"mediaType": "application/vnd.dsse.envelope.v1+json", "annotations": annotations}
                self.assertEqual(1, tag_form_sboms({"layers": [layer]}))

    def test_none_without_layers_or_with_other_layers(self):
        for manifest in ({}, {"layers": None}, {"layers": ["x", {"mediaType": "application/octet-stream"}]}):
            with self.subTest(manifest=manifest):
                self.assertEqual(0, tag_form_sboms(manifest))


class IsSbomBundleTest(unittest.TestCase):

    def test_an_sbom_attestation(self):
        self.assertTrue(is_sbom_bundle(bundle("https://cyclonedx.org/bom")))

    def test_another_attestation(self):
        self.assertFalse(is_sbom_bundle(bundle("https://slsa.dev/provenance/v1")))

    def test_a_message_signature(self):
        for name in ("messageSignature", "message_signature"):
            with self.subTest(name=name):
                self.assertFalse(is_sbom_bundle({name: {"signature": "abc"}}))

    def test_an_envelope_under_its_proto_name(self):
        self.assertTrue(is_sbom_bundle({"dsse_envelope": bundle("https://cyclonedx.org/bom")["dsseEnvelope"]}))

    def test_fails_on_a_bundle_with_neither_envelope_nor_signature(self):
        with self.assertRaisesRegex(SbomError, "neither a DSSE envelope nor a message signature"):
            is_sbom_bundle({"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json"})

    def test_fails_on_an_envelope_that_is_not_an_object(self):
        with self.assertRaisesRegex(SbomError, "not an object"):
            is_sbom_bundle({"dsseEnvelope": "x"})

    def test_fails_on_a_payload_that_is_not_a_string(self):
        for payload in (None, 5, ["a"]):
            with self.subTest(payload=payload), self.assertRaisesRegex(SbomError, "not a string"):
                is_sbom_bundle({"dsseEnvelope": {"payload": payload}})

    def test_fails_on_a_payload_that_cannot_be_read(self):
        for payload in ("not base64!", "\u00e9t\u00e9"):
            with self.subTest(payload=payload), self.assertRaisesRegex(SbomError, "cannot be read"):
                is_sbom_bundle({"dsseEnvelope": {"payload": payload}})

    def test_reads_a_payload_as_protojson_does(self):
        statement = json.dumps({"predicateType": "https://cyclonedx.org/bom", "x": "\u00ff\u00fe?>!"}).encode()
        # padding to restore, and the characters in which the two alphabets differ
        self.assertTrue(base64.b64encode(statement).decode().endswith("="))
        self.assertRegex(base64.b64encode(statement).decode(), "[+/]")
        for payload in (
            base64.b64encode(statement).decode().rstrip("="),
            base64.urlsafe_b64encode(statement).decode(),
            base64.urlsafe_b64encode(statement).decode().rstrip("="),
        ):
            with self.subTest(payload=payload):
                self.assertTrue(is_sbom_bundle({"dsseEnvelope": {"payload": payload}}))


class PlatformsTest(unittest.TestCase):

    def test_linux_platform_images_only(self):
        self.assertEqual([(AMD64, "amd64"), (ARM64, "arm64")], platforms(INDEX))

    def test_docker_manifest_list(self):
        index = dict(INDEX, mediaType="application/vnd.docker.distribution.manifest.list.v2+json")
        self.assertEqual(2, len(platforms(index)))

    def test_fails_on_a_single_image(self):
        with self.assertRaisesRegex(SbomError, "index"):
            platforms({"mediaType": "application/vnd.oci.image.manifest.v1+json", "layers": []})

    def test_fails_on_an_index_without_linux_images(self):
        with self.assertRaisesRegex(SbomError, "linux"):
            platforms(index_with(ATTESTATIONS))

    def test_fails_on_an_architecture_that_is_no_plain_name(self):
        with self.assertRaisesRegex(SbomError, "architecture"):
            platforms(index_with({"digest": AMD64, "platform": {"architecture": "../../home", "os": "linux"}}))

    def test_fails_on_a_digest_that_is_no_sha256(self):
        with self.assertRaisesRegex(SbomError, "digest"):
            platforms(index_with({"digest": "sha256:abc", "platform": {"architecture": "amd64", "os": "linux"}}))

    def test_fails_on_a_manifest_without_digest(self):
        with self.assertRaisesRegex(SbomError, "digest"):
            platforms(index_with({"platform": {"architecture": "amd64", "os": "linux"}}))

    def test_fails_on_one_digest_listed_twice(self):
        amd64 = {"digest": AMD64, "platform": {"architecture": "amd64", "os": "linux"}}
        arm64 = {"digest": AMD64, "platform": {"architecture": "arm64", "os": "linux"}}
        with self.assertRaisesRegex(SbomError, "twice"):
            platforms(index_with(amd64, arm64))

    def test_fails_on_two_images_of_one_architecture(self):
        arm_v7 = {"digest": ARM64, "platform": {"architecture": "arm", "os": "linux", "variant": "v7"}}
        arm_v6 = {"digest": AMD64, "platform": {"architecture": "arm", "os": "linux", "variant": "v6"}}
        with self.assertRaisesRegex(SbomError, "two linux images for arm"):
            platforms(index_with(arm_v7, arm_v6))


class FileNameTest(unittest.TestCase):

    def test_names_repository_tag_and_architecture(self):
        self.assertEqual("hivemq4-4.49.0-linux-amd64.cdx.json", file_name("hivemq/hivemq4", "4.49.0", "amd64"))

    def test_dns_variant(self):
        self.assertEqual(
            "hivemq4-dns-4.49.0-linux-arm64.cdx.json", file_name("docker.io/hivemq/hivemq4", "dns-4.49.0", "arm64")
        )


if __name__ == "__main__":
    unittest.main()
