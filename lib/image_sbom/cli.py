"""The commands `bin/image-sbom` calls.

Exit codes: 0 for success or yes, 1 for an SBOM that fails a check, 2 for a problem (its message on stderr), 3 for no
(an attestation that does not carry a file, a bundle that holds no SBOM, an image that is not <repository>:<tag>,
license options that are not valid).
"""

import argparse
import hashlib
import json
import sys
import traceback
from datetime import datetime, timezone
from pathlib import Path

from .attestations import Predicate, carries, predicates, same_json, with_content
from .bom import SbomError, load, write
from .checks import check
from .extract import extract_sboms
from .image import describe_image, own_license
from .plugin import load_plugin_sboms, merge
from .registry import (
    bundle_layer, file_name, is_sbom_bundle, may_use_plain_http, platforms, referrer_digests, registry_host,
    registry_urls, split_image, tag_form_sboms,
)
from .runtime import correct_own_packages, correct_runtime, jvm_release

NO = 3


def main(argv: list[str] | None = None) -> int:
    """Runs one command with the exit codes the module names; no failure ends with exit code 1 or 3 by accident."""
    args = _parser().parse_args(argv)
    # noinspection PyBroadException
    try:
        return args.command(args)
    except SbomError as error:
        print(f"image-sbom: {error}", file=sys.stderr)
        return 2
    # any other failure is a problem too, never a check that failed or a no
    except Exception:
        traceback.print_exc()
        return 2


def _postprocess(args: argparse.Namespace) -> int:
    licenses = own_license(args.license, args.license_url, args.license_text)
    vendors = _vendors(args.vendors)
    bom = load(args.scan_cdx)
    if not args.no_java_runtime:
        correct_runtime(bom, jvm_release(load(args.scan_syft)), vendors)
    correct_own_packages(bom)
    result = merge(bom, load_plugin_sboms(args.plugin_dir) if args.plugin_dir else [])
    describe_image(
        bom, repository=args.repository, tag=args.tag, version=args.version, digest=args.digest, arch=args.arch,
        licenses=licenses,
    )
    for warning in result.warnings:
        print(f"image-sbom: warning: {warning}", file=sys.stderr)
    errors = check(
        bom, vendors=vendors, version=args.version, digest=args.digest, arch=args.arch, unmatched=result.unmatched,
        base_image=args.base_image, java_runtime=not args.no_java_runtime,
    )
    if not errors:
        write(args.out, bom)
        return 0
    return _report(errors)


def _predicate(args: argparse.Namespace) -> int:
    found = predicates(sys.stdin)
    if not found:
        raise SbomError("cosign verified SBOM attestations but printed none that could be read")
    if args.count:
        print(len(found))
        return 0
    if args.match:
        return 0 if carries(found, args.match.read_bytes()) else NO
    if args.match_content:
        return 0 if with_content(found, args.match_content.read_bytes()) else NO
    if args.adopt:
        return _adopt(found, args.adopt)
    if None in (args.vendors, args.version, args.digest, args.arch):
        raise SbomError("predicate --write needs --vendors, --version, --digest and --arch to check the SBOM")
    # the registry lists referrers in no fixed order; with several, the oldest SBOM is the one published first, and one
    # the index already carries comes before the others, so that the index does not get a second SBOM of the platform
    on_index = predicates(args.index.read_text().splitlines()) if args.index is not None else []
    preferred = [p for p in found if any(same_json(p.data, q.data) for q in on_index)]
    # the raw bytes break a tie between attestations of the same SBOM, as _adopt does
    chosen = min(preferred or found, key=lambda p: (_age(p), p.raw))
    if len(found) > 1:
        which = "the oldest one the index carries" if preferred else "the oldest one"
        print(f"image-sbom: warning: {len(found)} SBOM attestations, {which} is used", file=sys.stderr)
    # an SBOM attested by an earlier run is published only when it still passes the checks for this release
    errors = check(
        chosen.data, vendors=_vendors(args.vendors), version=args.version, digest=args.digest, arch=args.arch,
        unmatched=[], base_image=False, java_runtime=not args.no_java_runtime,
    )
    expected = own_license(args.license, args.license_url, args.license_text)
    if expected is not None and chosen.data.get("metadata", {}).get("component", {}).get("licenses") != expected:
        errors.append("The SBOM attested earlier names another product license than this run")
    if errors:
        return _report(errors)
    # the attested bytes themselves, so that the download file is the attestation's SBOM byte for byte
    args.write.write_bytes(chosen.raw)
    return 0


def _adopt(found: list[Predicate], path: Path) -> int:
    # cosign may write the predicate in another form than the file, so the file takes the attested bytes, and the
    # download file stays the attestation's SBOM byte for byte; among several such attestations, the same pick each time
    content = path.read_bytes()
    matching = with_content(found, content)
    if not matching:
        return NO
    exact = [p for p in matching if p.raw == content]
    path.write_bytes((exact[0] if exact else min(matching, key=lambda p: p.raw)).raw)
    return 0


def _age(predicate: Predicate) -> tuple[datetime, str]:
    # syft writes the local time with its offset, so the timestamps compare as instants, not as text
    try:
        moment = datetime.fromisoformat(predicate.data.get("metadata", {}).get("timestamp", ""))
    except (TypeError, ValueError):
        moment = datetime.max.replace(tzinfo=timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment, str(predicate.data.get("serialNumber", ""))


def _report(errors: list[str]) -> int:
    for error in errors:
        print(f"image-sbom: {error}", file=sys.stderr)
    return 1


def _vendors(path: Path) -> list[dict]:
    vendors = load(path)
    if not isinstance(vendors, dict) or not isinstance(vendors.get("vendors"), list):
        raise SbomError(f"{path} has no list named vendors")
    return vendors["vendors"]


def _platforms(_: argparse.Namespace) -> int:
    for digest, arch in platforms(_json_from_stdin("an image index")):
        print(digest, arch)
    return 0


def _json_from_stdin(what: str) -> dict:
    try:
        document = json.load(sys.stdin)
    except json.JSONDecodeError as error:
        raise SbomError(f"Expected {what} as JSON: {error}") from error
    if not isinstance(document, dict):
        raise SbomError(f"Expected {what} as a JSON object")
    return document


def _registry_urls(args: argparse.Namespace) -> int:
    for url in registry_urls(args.repository, args.digest):
        print(url)
    print("plain-http" if may_use_plain_http(args.repository) else "https-only")
    return 0


def _referrer_digests(_: argparse.Namespace) -> int:
    for digest in referrer_digests(_json_from_stdin("a referrers index")):
        print(digest)
    return 0


def _tag_form_sboms(_: argparse.Namespace) -> int:
    print(tag_form_sboms(_json_from_stdin("a tag-form attestation manifest")))
    return 0


def _bundle_layer(_: argparse.Namespace) -> int:
    print(bundle_layer(_json_from_stdin("a referrer manifest")) or "")
    return 0


def _sbom_bundle(_: argparse.Namespace) -> int:
    return 0 if is_sbom_bundle(_json_from_stdin("a Sigstore bundle")) else NO


def _split_image(args: argparse.Namespace) -> int:
    try:
        repository, tag = split_image(args.image)
    except SbomError as error:
        print(f"image-sbom: {error}", file=sys.stderr)
        return NO
    print(repository)
    print(tag)
    return 0


def _check_license(args: argparse.Namespace) -> int:
    try:
        own_license(args.license, args.license_url, args.license_text)
    except SbomError as error:
        print(f"image-sbom: {error}", file=sys.stderr)
        return NO
    return 0


def _registry_host(args: argparse.Namespace) -> int:
    print(registry_host(args.repository))
    return 0


def _file_name(args: argparse.Namespace) -> int:
    print(file_name(args.repository, args.tag, args.arch))
    return 0


def _extract(args: argparse.Namespace) -> int:
    extract_sboms(sys.stdin.buffer, args.out)
    return 0


def _sha256(args: argparse.Namespace) -> int:
    # no newline, the form of the .sha256 files next to the release ZIPs
    sys.stdout.write(hashlib.sha256(args.file.read_bytes()).hexdigest())
    return 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m image_sbom")
    commands = parser.add_subparsers(required=True)

    postprocess = commands.add_parser("postprocess", help="correct, merge and check one platform image's scan")
    postprocess.set_defaults(command=_postprocess)
    postprocess.add_argument("--scan-cdx", type=Path, required=True, help="syft's CycloneDX JSON")
    postprocess.add_argument("--scan-syft", type=Path, required=True, help="syft's own JSON of the same scan")
    postprocess.add_argument("--plugin-dir", type=Path, help="the image's sbom/*.cdx.json files")
    postprocess.add_argument("--vendors", type=Path, required=True)
    _release_arguments(postprocess)
    postprocess.add_argument("--license", help="SPDX id or LicenseRef- of the product license")
    postprocess.add_argument("--license-url", help="URL of the product license terms")
    postprocess.add_argument("--license-text", help="text of the product license terms, or a statement of them")
    postprocess.add_argument("--base-image", action="store_true", help="a base image, scanned without a license")
    postprocess.add_argument("--no-java-runtime", action="store_true", help="an image that ships no Java runtime")
    postprocess.add_argument("--out", type=Path, required=True)

    predicate = commands.add_parser("predicate", help="read cosign verify-attestation output on stdin")
    predicate.set_defaults(command=_predicate)
    action = predicate.add_mutually_exclusive_group(required=True)
    action.add_argument("--match", type=Path, help="exit 0 when an attestation carries exactly this file")
    action.add_argument(
        "--match-content", type=Path, help="exit 0 when an attestation carries the JSON of this file, in any form"
    )
    action.add_argument(
        "--adopt", type=Path, help="replace this file with the attested bytes of the same JSON; exit 3 without them"
    )
    action.add_argument("--write", type=Path, help="check the attested SBOM and write it to this file")
    action.add_argument("--count", action="store_true", help="print how many SBOMs the attestations carry")
    predicate.add_argument("--vendors", type=Path)
    predicate.add_argument("--version")
    predicate.add_argument("--digest", help="the platform image's manifest digest")
    predicate.add_argument("--index", type=Path, help="cosign's output for the index, whose SBOMs --write prefers")
    predicate.add_argument("--arch")
    predicate.add_argument("--license", help="the product license this run writes, compared with the attested one")
    predicate.add_argument("--license-url")
    predicate.add_argument("--license-text")
    predicate.add_argument("--no-java-runtime", action="store_true", help="an image that ships no Java runtime")

    commands.add_parser("platforms", help="index manifest on stdin to '<digest> <arch>' lines").set_defaults(
        command=_platforms
    )

    license_check = commands.add_parser(
        "check-license", help="exit 0 when the license options are valid, 3 with the reason when not"
    )
    license_check.set_defaults(command=_check_license)
    license_check.add_argument("--license", required=True)
    license_check.add_argument("--license-url")
    license_check.add_argument("--license-text")

    split = commands.add_parser("split-image", help="print repository and tag")
    split.set_defaults(command=_split_image)
    split.add_argument("image")

    referrers = commands.add_parser(
        "registry-urls", help="print the referrers API and fallback tag addresses, then whether plain http may answer"
    )
    referrers.set_defaults(command=_registry_urls)
    referrers.add_argument("--repository", required=True)
    referrers.add_argument("--digest", required=True)

    commands.add_parser("referrer-digests", help="print the digests a referrers index on stdin lists").set_defaults(
        command=_referrer_digests
    )
    commands.add_parser(
        "tag-form-sboms", help="print how many SBOM attestations the tag-form attestation manifest on stdin holds"
    ).set_defaults(command=_tag_form_sboms)
    commands.add_parser("bundle-layer", help="print the bundle layer of a referrer manifest on stdin").set_defaults(
        command=_bundle_layer
    )
    commands.add_parser("sbom-bundle", help="exit 0 when the bundle on stdin holds an SBOM attestation").set_defaults(
        command=_sbom_bundle
    )

    host = commands.add_parser("registry-host", help="print the registry of a repository")
    host.set_defaults(command=_registry_host)
    host.add_argument("--repository", required=True)

    name = commands.add_parser("file-name", help="print the download file name")
    name.set_defaults(command=_file_name)
    name.add_argument("--repository", required=True)
    name.add_argument("--tag", required=True)
    name.add_argument("--arch", required=True)

    extract = commands.add_parser("extract", help="copy sbom/*.cdx.json out of an image filesystem tar on stdin")
    extract.set_defaults(command=_extract)
    extract.add_argument("--out", type=Path, required=True)

    sha256 = commands.add_parser("sha256", help="print a file's SHA-256")
    sha256.set_defaults(command=_sha256)
    sha256.add_argument("file", type=Path)
    return parser


def _release_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--repository", required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--digest", required=True, help="the platform image's manifest digest")
    parser.add_argument("--arch", required=True)
