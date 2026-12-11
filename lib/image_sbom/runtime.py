"""Corrects the Java runtime entry syft writes, from the runtime's own release file and the vendor table.

syft names every OpenJDK build it cannot attribute as Oracle's OpenJDK, on purpose: NVD files OpenJDK vulnerabilities
under `cpe:2.3:a:oracle:openjdk`. The entry therefore gets the real vendor as name, supplier and purl, and keeps that
CPE as its `cpe`, which is what makes vulnerability matches right.
"""

from urllib.parse import quote

from .bom import SbomError, first_property, property_values

JVM_METADATA_TYPE = "java-jvm-installation"
OPENJDK_CPE_PREFIX = "cpe:2.3:a:oracle:openjdk:"
IMPLEMENTOR_VERSION = "hivemq:java:implementorVersion"
SYFT_CPE = "syft:cpe23"
UBUNTU_DEB_PREFIX = "pkg:deb/ubuntu/"


def runtime_components(bom: dict) -> list[dict]:
    """The components syft found from a runtime's release file; grype recognizes a runtime by this metadata type."""
    return [
        c for c in bom.get("components", [])
        if first_property(c, "syft:package:metadataType") == JVM_METADATA_TYPE
    ]


def jvm_release(syft_json: dict) -> dict:
    """The parsed release file of the image's one Java runtime, from syft's own JSON output."""
    releases = [
        a.get("metadata", {}).get("release", {})
        for a in syft_json.get("artifacts", [])
        if a.get("metadataType") == JVM_METADATA_TYPE
    ]
    if not releases:
        raise SbomError("Expected one Java runtime in the image, found 0; an image without one needs --no-java-runtime")
    if len(releases) != 1:
        raise SbomError(f"Expected one Java runtime in the image, found {len(releases)}")
    return releases[0]


def correct_runtime(bom: dict, release: dict, vendors: list[dict]) -> None:
    """Names the runtime's vendor, keeps the bom-ref, version and syft's type properties, and writes the OpenJDK CPE."""
    runtimes = runtime_components(bom)
    if len(runtimes) != 1:
        raise SbomError(f"Expected one Java runtime entry in the SBOM, found {len(runtimes)}")
    runtime = runtimes[0]

    implementor = release.get("implementor", "")
    vendor = next((v for v in vendors if v["implementor"] == implementor), None)
    if vendor is None:
        raise SbomError(
            f"The Java runtime's vendor '{implementor}' is not in vendors.json; add it there after a review, "
            "so that the runtime entry names the right vendor"
        )

    cpes: list[str] = []
    for candidate in [runtime.get("cpe"), *property_values(runtime, SYFT_CPE)]:
        if isinstance(candidate, str) and candidate:
            cpes.append(candidate)
    openjdk_cpe = next((c for c in cpes if c.startswith(OPENJDK_CPE_PREFIX)), None)
    if openjdk_cpe is None:
        raise SbomError(f"syft wrote no OpenJDK CPE for the Java runtime, only {cpes}")

    runtime["name"] = vendor["name"]
    runtime["supplier"] = {"name": vendor["supplier"]}
    runtime["cpe"] = openjdk_cpe
    # syft's own fallback: a release file without SOURCE_REPO may still name the build's repository
    source_repo = release.get("sourceRepo") or release.get("buildSourceRepo")
    runtime["purl"] = _runtime_purl(vendor, runtime["version"], source_repo)

    properties = [p for p in runtime.get("properties", []) if p.get("name") not in (SYFT_CPE, IMPLEMENTOR_VERSION)]
    properties += [{"name": SYFT_CPE, "value": c} for c in cpes if c != openjdk_cpe]
    if release.get("implementorVersion"):
        properties.append({"name": IMPLEMENTOR_VERSION, "value": release["implementorVersion"]})
    runtime["properties"] = properties


def correct_own_packages(bom: dict) -> None:
    """Moves deb packages HiveMQ built, such as a base image's runtime marker package, out of Ubuntu's namespace.

    Such a package is recognized by its maintainer or by its name; Ubuntu ships no package named `hivemq-`.
    """
    for component in bom.get("components", []):
        purl = component.get("purl", "")
        ours = component.get("publisher", "").startswith("HiveMQ") or component.get("name", "").startswith("hivemq-")
        if purl.startswith(UBUNTU_DEB_PREFIX) and ours:
            component["purl"] = "pkg:deb/hivemq/" + purl[len(UBUNTU_DEB_PREFIX):]


def _runtime_purl(vendor: dict, version: str, source_repo: str | None) -> str:
    purl = f"pkg:generic/{vendor['purlNamespace']}/{vendor['name']}@{quote(version, safe='')}"
    if source_repo:
        purl += "?repository_url=" + quote(source_repo, safe="")
    return purl
