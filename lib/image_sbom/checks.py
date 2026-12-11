"""The checks a release's SBOM must pass before it is attested and published."""

from urllib.parse import parse_qsl, quote

from .bom import first_property
from .runtime import JVM_METADATA_TYPE, OPENJDK_CPE_PREFIX, runtime_components


def check(
    bom: dict, *, vendors: list[dict], version: str, digest: str, arch: str, unmatched: list[str], base_image: bool,
    java_runtime: bool = True,
) -> list[str]:
    """One message per failed check.

    A base image, scanned only to catch a vendor change early, needs no license; an image declared without a Java
    runtime must have none.
    """
    errors = []
    if bom.get("specVersion") != "1.6":
        errors.append(f"The SBOM declares specVersion {bom.get('specVersion')}, not 1.6")
    if java_runtime:
        errors += _runtime_errors(bom, vendors)
    elif runtime_components(bom):
        errors.append("The image is declared without a Java runtime, but the scan found one")
    errors += _top_level_errors(bom, version=version, digest=digest, arch=arch, base_image=base_image)

    components = bom.get("components", [])
    systems = [c.get("name") for c in components if c.get("type") == "operating-system"]
    if not systems:
        errors.append("syft did not identify the image's operating system")
    if "ubuntu" in systems and not any(c.get("purl", "").startswith("pkg:deb/ubuntu/") for c in components):
        errors.append("The SBOM lists no Ubuntu package although the image is Ubuntu-based")
    if any(c.get("type") == "file" for c in components):
        errors.append("The SBOM lists file entries; syft was run without SYFT_FILE_METADATA_SELECTION=none")
    for name in unmatched:
        errors.append(f"The license plugin's SBOMs describe {name}, which syft found nowhere in the image")
    return errors


def _runtime_errors(bom: dict, vendors: list[dict]) -> list[str]:
    runtimes = runtime_components(bom)
    if len(runtimes) != 1:
        return [f"Expected one Java runtime entry, found {len(runtimes)}"]
    runtime = runtimes[0]
    errors = []
    supplier = runtime.get("supplier", {}).get("name")
    if supplier not in {v["supplier"] for v in vendors}:
        errors.append(f"The Java runtime's supplier {supplier!r} is not in vendors.json")
    cpe: str = runtime.get("cpe") or ""
    version: str = runtime.get("version") or ""
    cpe_version = cpe.split(":")[5] if cpe.count(":") >= 5 else ""
    if not cpe.startswith(OPENJDK_CPE_PREFIX) or cpe_version != _cpe_version(version):
        errors.append(f"The Java runtime's cpe {cpe!r} is not the OpenJDK CPE of version {version!r}")
    if first_property(runtime, "syft:package:type") != "binary" or (
        first_property(runtime, "syft:package:metadataType") != JVM_METADATA_TYPE
    ):
        errors.append(
            "The Java runtime lost syft:package:type or syft:package:metadataType, which grype needs to treat it as a "
            "Java runtime"
        )
    return errors


def _cpe_version(version: str) -> str:
    # syft's rule: 1.8.0 for the legacy 1.8.0_392-b08, 25.0.5.1 for 25.0.5.1+2-LTS, the version itself otherwise
    if "_" in version:
        fields = version.split("_")
        return fields[0] if len(fields) == 2 else version
    return version.split("+", 1)[0]


def _top_level_errors(bom: dict, *, version: str, digest: str, arch: str, base_image: bool) -> list[str]:
    errors = []
    metadata = bom.get("metadata", {})
    top = metadata.get("component", {})
    purl = top.get("purl", "")
    path, _, query = purl.partition("?")
    qualifiers = dict(parse_qsl(query))
    if not path.startswith("pkg:oci/") or not path.endswith(f"@{quote(digest, safe='')}") or (
        qualifiers.get("arch") != arch
    ):
        errors.append(f"The top-level purl {purl!r} does not name the scanned digest {digest} and architecture {arch}")
    if not metadata.get("manufacturer") or not top.get("manufacturer"):
        errors.append("The creator is missing on the SBOM or on its top-level component")
    if top.get("version") != version:
        errors.append(
            f"The top-level component has version {top.get('version')!r}, not the release version {version!r}"
        )
    acknowledgements = {entry.get("license", {}).get("acknowledgement") for entry in top.get("licenses", [])}
    if not base_image and not {"declared", "concluded"} <= acknowledgements:
        errors.append("The top-level component lacks the product license, declared and concluded")
    return errors
