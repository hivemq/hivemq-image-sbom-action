"""Image references and registries, the platform images of an image index, referrer listings, Sigstore bundles and
the names of the SBOM files."""

import base64
import ipaddress
import json
import re

from .bom import SbomError

INDEX_MEDIA_TYPES = {
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
}
# the architecture becomes part of a file name and a directory name
ARCHITECTURE = re.compile(r"[a-z0-9]+")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
# the tag and repository name grammars of the OCI distribution specification; the tag becomes part of a file name, and
# neither part may read as an option of crane and the Python commands or break the two lines split-image prints
TAG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
NAME = re.compile(r"[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*)*")
# a registry host name of dot-separated labels or an IPv6 address in brackets, with an optional port; deliberately
# stricter than crane, which also takes a trailing dot, a leading '_' or an unbracketed IPv6 address
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9_-]*[A-Za-z0-9])?"
HOST = re.compile(rf"(?:{_LABEL}(?:\.{_LABEL})*|\[(?P<ipv6>[0-9A-Fa-f:.]+)])(?::[0-9]{{1,5}})?")
CYCLONEDX_PREDICATE = "https://cyclonedx.org/bom"
DSSE = "application/vnd.dsse.envelope.v1+json"
# go-containerregistry 0.22.1's names for this machine, which take plain http
LOCALHOST = re.compile(r".*\.localhost(?::[0-9]{1,5})?")
LOOPBACK = re.compile(r"127\.0\.0\.1(?::[0-9]{1,5})?|::1|\[::1](?::[0-9]{1,5})?")


def registry_and_path(repository: str) -> tuple[str | None, str]:
    """The registry a repository names and the path in it: a first part with a dot or a colon, or localhost, is the
    registry, as crane and cosign do when a / follows the first part. A bare name that looks like a registry comes
    back as a registry without a path, which split_image refuses, where crane would read it as a Docker Hub library
    image."""
    first, _, rest = repository.partition("/")
    if "." in first or ":" in first or first == "localhost":
        return first, rest
    return None, repository


def qualified_repository(repository: str) -> str:
    """The repository with its registry host, Docker Hub's for a repository named without one."""
    registry, _ = registry_and_path(repository)
    return repository if registry is not None else f"docker.io/{repository}"


def split_image(image: str) -> tuple[str, str]:
    """`<repository>:<tag>` into its parts; a release is named by its tag, the digests come from the registry."""
    if "@" in image:
        raise SbomError(f"The image {image!r} names a digest; give <repository>:<tag>")
    repository, separator, tag = image.rpartition(":")
    # a / after the last colon means that colon is not the tag's (a registry port, or a malformed name)
    if not separator or not tag or "/" in tag:
        raise SbomError(f"The image {image!r} has no tag; give <repository>:<tag>")
    if not repository:
        raise SbomError(f"The image {image!r} has no repository; give <repository>:<tag>")
    if not TAG.fullmatch(tag):
        raise SbomError(
            f"The tag {tag!r} is not 1 to 128 letters, digits, '_', '.' or '-', starting with a letter, digit or '_'"
        )
    registry, path = registry_and_path(repository)
    if registry is not None:
        host = HOST.fullmatch(registry)
        if not host or (host["ipv6"] is not None and not _is_ipv6(host["ipv6"])):
            raise SbomError(
                f"The registry {registry!r} is not a host name or an IPv6 address in brackets, with an optional port"
            )
        if not path:
            raise SbomError(
                f"The image {image!r} names the registry {registry!r} but no path in it; give <repository>:<tag>"
            )
    if not NAME.fullmatch(path):
        part = f"The repository {path!r}" if registry is None else f"The path {path!r} after the registry {registry!r}"
        raise SbomError(
            f"{part} is not lowercase letters and digits in parts joined by '/', '.', '_', '__' or one or more '-'"
        )
    return repository, tag


def _is_ipv6(address: str) -> bool:
    try:
        ipaddress.IPv6Address(address)
    except ValueError:
        return False
    return True


def registry_host(repository: str) -> str:
    """The registry a repository lives in, Docker Hub's for a repository named without one."""
    return qualified_repository(repository).split("/", 1)[0]


def registry_urls(repository: str, digest: str) -> tuple[str, str]:
    """The https addresses of a digest's referrers: the referrers API and the fallback tag that the OCI distribution
    specification names for a registry without that API."""
    host, path = qualified_repository(repository).split("/", 1)
    if host in ("docker.io", "index.docker.io", "registry-1.docker.io"):
        host = "registry-1.docker.io"
        path = path if "/" in path else f"library/{path}"
    base = f"https://{host}/v2/{path}"
    return f"{base}/referrers/{digest}", f"{base}/manifests/sha256-{digest.removeprefix('sha256:')}"


def may_use_plain_http(repository: str) -> bool:
    """Whether go-containerregistry 0.22.1, which both cosign 3.1.6 and crane 0.22.1 vendor, falls back to plain http
    for the repository's registry when https gets no answer: this machine or a private address. A cosign or crane
    upgrade that brings another version of the library calls for a new look at it."""
    host = registry_host(repository)
    if host.startswith("localhost:") or LOCALHOST.fullmatch(host) or LOOPBACK.fullmatch(host):
        return True
    try:
        address = ipaddress.ip_address(host.split(":", 1)[0])
    except ValueError:
        return False
    return any(address in ipaddress.ip_network(block) for block in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def referrer_digests(index: dict) -> list[str]:
    """The manifest digests a referrers index lists; a registry's fallback tag gives them without artifact types."""
    return [m["digest"] for m in index.get("manifests", []) if DIGEST.fullmatch(m.get("digest", ""))]


def tag_form_sboms(manifest: dict) -> int:
    """How many SBOM attestations the older tag form (`sha256-<hex>.att`) of a digest holds, whatever key signed them.

    cosign 2.0 and later annotate each layer there with its predicate type; a DSSE layer without that annotation, as
    cosign 1 wrote it, counts too, since it cannot be told apart from an SBOM.
    """
    count = 0
    for layer in manifest.get("layers") or []:
        if not isinstance(layer, dict):
            continue
        annotations = layer.get("annotations")
        predicate_type = annotations.get("predicateType") if isinstance(annotations, dict) else None
        if predicate_type == CYCLONEDX_PREDICATE or (predicate_type is None and layer.get("mediaType") == DSSE):
            count += 1
    return count


def bundle_layer(manifest: dict) -> str | None:
    """The digest of a referrer's Sigstore bundle layer, None for a referrer that holds none."""
    for layer in manifest.get("layers", []):
        if layer.get("mediaType", "").startswith("application/vnd.dev.sigstore.bundle") and DIGEST.fullmatch(
            layer.get("digest", "")
        ):
            return layer["digest"]
    return None


def is_sbom_bundle(bundle: dict) -> bool:
    """Whether a Sigstore bundle holds an SBOM attestation, read from the statement inside its DSSE envelope.

    cosign's annotation of the referrer is no guide: cosign 3.0, and cosign 2.6 with a signing config, annotate the
    referrer of an attestation with an image signature's predicate type. A bundle with neither a DSSE envelope nor a
    message signature, which cosign skips, stops publish on purpose: it cannot be told apart from an SBOM.
    """
    # sigstore-go reads the bundle with protojson, which takes a field under its JSON name and its proto name
    envelope = bundle.get("dsseEnvelope", bundle.get("dsse_envelope"))
    if envelope is None:
        if "messageSignature" in bundle or "message_signature" in bundle:
            return False
        raise SbomError("A Sigstore bundle holds neither a DSSE envelope nor a message signature")
    if not isinstance(envelope, dict):
        raise SbomError("A Sigstore bundle holds a DSSE envelope that is not an object")
    payload = envelope.get("payload", "")
    if not isinstance(payload, str):
        raise SbomError("A Sigstore bundle holds a payload that is not a string")
    try:
        statement = json.loads(_protojson_bytes(payload))
    # binascii.Error, JSONDecodeError and UnicodeDecodeError are all ValueErrors
    except ValueError as error:
        raise SbomError(f"A Sigstore bundle holds a payload that cannot be read: {error}") from error
    return isinstance(statement, dict) and statement.get("predicateType") == CYCLONEDX_PREDICATE


def _protojson_bytes(text: str) -> bytes:
    # the standard and URL-safe alphabets, padded or not, as protojson reads the bundle for cosign; a payload protojson
    # reads differently stops publish either way, since cosign skips a bundle it cannot read and this check counts it
    text = text.translate(str.maketrans("-_", "+/"))
    return base64.b64decode(text + "=" * (-len(text) % 4), validate=True)


def platforms(index: dict) -> list[tuple[str, str]]:
    """The digest and architecture of each linux platform image, without attestation manifests."""
    if index.get("mediaType") not in INDEX_MEDIA_TYPES:
        raise SbomError(f"Expected an image index, got a manifest of type {index.get('mediaType')}")
    found: list[tuple[str, str]] = []
    for manifest in index.get("manifests", []):
        platform = manifest.get("platform", {})
        if platform.get("os") != "linux":
            continue
        digest, arch = manifest.get("digest", ""), platform.get("architecture", "")
        if not DIGEST.fullmatch(digest) or not ARCHITECTURE.fullmatch(arch):
            raise SbomError(f"The image index lists a linux image with digest {digest!r} and architecture {arch!r}")
        if any(arch == known for _, known in found):
            raise SbomError(f"The image index lists two linux images for {arch}, whose SBOM files would share a name")
        if any(digest == known for known, _ in found):
            raise SbomError(f"The image index lists {digest} twice, which would be attested twice")
        found.append((digest, arch))
    if not found:
        raise SbomError("The image index lists no linux platform image")
    return found


def file_name(repository: str, tag: str, arch: str) -> str:
    """The name of a download file: the repository's last segment, the tag, `linux` and the architecture."""
    return f"{repository.rsplit('/', 1)[-1]}-{tag}-linux-{arch}.cdx.json"
