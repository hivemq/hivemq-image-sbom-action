"""The SBOM's top-level component: the image as released, its creator and its license."""

import re
from urllib.parse import quote, urlsplit

from .bom import SbomError
from .registry import qualified_repository

CREATOR_NAME = "HiveMQ GmbH"
CREATOR_EMAIL = "security@hivemq.com"
LICENSE_REF = re.compile(r"LicenseRef-[A-Za-z0-9.\-]+")
SPDX_ID = re.compile(r"[A-Za-z0-9.\-]+")


def oci_purl(repository: str, tag: str, digest: str, arch: str) -> str:
    """The purl of one platform image, which names the scanned manifest by its digest."""
    name = repository.rsplit("/", 1)[-1].lower()
    # encoded like the purls syft writes
    return (
        f"pkg:oci/{name}@{quote(digest, safe='')}"
        f"?arch={quote(arch, safe='')}"
        f"&repository_url={quote(qualified_repository(repository), safe='')}"
        f"&tag={quote(tag, safe='')}"
    )


def own_license(name: str | None, url: str | None, text: str | None) -> list[dict] | None:
    """The product license as the license plugin writes it on a product's top-level component; None without one.

    Two objects with the same content, tagged `declared` and `concluded`: BSI TR-03183-2 maps its original license to
    `declared` and its distribution license to `concluded`, and a product we create and license has one license for
    both. An SPDX id goes into `id`, a `LicenseRef-` into `name`, as CycloneDX takes only SPDX ids as `id`; the URL of
    the terms is required and the text of the terms optional. Unlike the plugin, which checks an SPDX id against the
    SPDX lists, this takes the id as given: the schema validation rejects an id that is not on the list, but not an
    SPDX exception id or a deprecated id.
    """
    if name is None and url is None and text is None:
        return None
    if not name or not url:
        raise SbomError("The product license needs a name, an SPDX id or a LicenseRef-, and the URL of its terms")
    reference = name.startswith("LicenseRef-")
    if (reference and not LICENSE_REF.fullmatch(name)) or (not reference and not SPDX_ID.fullmatch(name)):
        raise SbomError(
            f"The product license '{name}' is neither an SPDX license id nor LicenseRef- followed by letters, "
            "digits, '.' and '-'"
        )
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise SbomError(f"The product license URL '{url}' is not an absolute http or https URL")
    if text is not None and not text.strip():
        raise SbomError("The product license text is blank")
    licenses = []
    for acknowledgement in ("declared", "concluded"):
        license_object: dict = {"name": name} if reference else {"id": name}
        if text is not None:
            license_object["text"] = {"contentType": "text/plain", "content": text}
        license_object["url"] = url
        license_object["acknowledgement"] = acknowledgement
        licenses.append({"license": license_object})
    return licenses


def describe_image(
    bom: dict, *, repository: str, tag: str, version: str, digest: str, arch: str, licenses: list[dict] | None
) -> None:
    """Fills the top-level component syft writes as `container <repository>` with the manifest digest as version."""
    metadata = bom.setdefault("metadata", {})
    component = metadata.get("component")
    if not component:
        raise SbomError("syft wrote no top-level component for the image")
    component["name"] = repository
    component["version"] = version
    component["purl"] = oci_purl(repository, tag, digest, arch)
    component["manufacturer"] = _creator()
    if licenses is not None:
        component["licenses"] = licenses
    metadata["manufacturer"] = _creator()


def _creator() -> dict:
    # the shape of the license plugin's creator; BSI TR-03183-2 asks for an email address
    return {"name": CREATOR_NAME, "contact": [{"email": CREATOR_EMAIL}]}
