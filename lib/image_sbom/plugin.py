"""Takes the image SBOM's jar entries from the license plugin's SBOMs that the image ships in its `sbom/` folders.

syft finds a jar's dependencies only through embedded Maven metadata, so it misses what a shadow jar carries without
it and misnames our own jars; the plugin's SBOMs list every dependency with hashes, licenses and the graph.
"""

from pathlib import Path, PurePosixPath
from typing import NamedTuple

from .bom import SbomError, first_property, load

FILENAME = "bsi:component:filename"
SYFT_PATH = "syft:location:0:path"


class Merge(NamedTuple):
    """What a merge reports besides the changed SBOM."""

    warnings: list[str]
    """One sentence per component the plugin's SBOMs describe differently."""
    unmatched: list[str]
    """The jar files the plugin's SBOMs describe as shipped that syft found nowhere in the image."""


def load_plugin_sboms(directory: Path) -> list[dict]:
    """Every `*.cdx.json` below `directory` that the license plugin wrote, recognized by its file name property."""
    sboms = []
    for path in sorted(directory.rglob("*.cdx.json")):
        bom = load(path)
        if isinstance(bom, dict) and bom.get("bomFormat") == "CycloneDX" and _filenames(bom):
            sboms.append(bom)
    return sboms


def outermost(sboms: list[dict]) -> list[dict]:
    """Drops each SBOM whose top-level component another one lists, so a product-level SBOM replaces its parts'."""
    listed = {c["bom-ref"] for bom in sboms for c in bom.get("components", []) if c.get("bom-ref")}
    return [bom for bom in sboms if _top(bom).get("bom-ref") not in listed]


def merge(bom: dict, sboms: list[dict]) -> Merge:
    """Replaces what syft found in the jars the plugin's SBOMs describe with the components of those SBOMs."""
    sboms = outermost(sboms)
    if not sboms:
        return Merge([], [])

    # a library's own file name counts too, for a deliverable that ships its dependencies as separate jars
    jar_names = set().union(*(_filenames(s) for s in sboms))
    located = {_jar_name(first_property(c, SYFT_PATH)) for c in bom.get("components", [])}
    unmatched = sorted({jar for s in sboms for jar in _deliverable_jars(s) if jar not in located})
    removed = {
        c.get("bom-ref") for c in bom.get("components", [])
        if _jar_name(first_property(c, SYFT_PATH)) in jar_names
    }
    bom["components"] = [c for c in bom.get("components", []) if c.get("bom-ref") not in removed]
    dependencies: dict[str, dict] = {}
    for entry in bom.get("dependencies", []):
        ref = _ref(entry, "syft's scan")
        if ref not in removed:
            _add_dependency(dependencies, ref, [r for r in entry.get("dependsOn", []) if r not in removed])

    warnings = []
    by_ref = {c.get("bom-ref"): c for c in bom["components"]}
    for sbom in sboms:
        for component in [_top(sbom), *sbom.get("components", [])]:
            ref = component.get("bom-ref")
            if ref in by_ref:
                if by_ref[ref] != component:
                    warnings.append(f"The license plugin's SBOMs describe {ref} differently; the first one is kept")
                continue
            by_ref[ref] = component
            bom["components"].append(component)
        source = f"the SBOM of {_top(sbom).get('name')}"
        for entry in sbom.get("dependencies", []):
            _add_dependency(dependencies, _ref(entry, source), entry.get("dependsOn", []))
        # the plugin records there that a dependency graph is incomplete, such as a bundled frontend's
        for composition in sbom.get("compositions", []):
            if composition not in bom.setdefault("compositions", []):
                bom["compositions"].append(composition)

    _add_dependency(dependencies, _top_ref(bom, "syft's scan"), [_top_ref(s, "a license plugin SBOM") for s in sboms])
    bom["dependencies"] = [
        {"ref": ref, "dependsOn": list(on)} if on else {"ref": ref} for ref, on in dependencies.items()
    ]
    return Merge(warnings, unmatched)


def _top(bom: dict) -> dict:
    return bom.get("metadata", {}).get("component", {})


def _top_ref(bom: dict, source: str) -> str:
    ref = _top(bom).get("bom-ref")
    if not isinstance(ref, str) or not ref:
        raise SbomError(f"The top-level component of {source} has no bom-ref")
    return ref


def _filenames(bom: dict) -> set[str]:
    return _file_names([_top(bom), *bom.get("components", [])], jars_only=False)


def _file_names(components: list[dict], jars_only: bool) -> set[str]:
    names: set[str] = set()
    for component in components:
        name = first_property(component, FILENAME)
        if name and (name.endswith(".jar") or not jars_only):
            names.add(name)
    return names


def _deliverable_jars(bom: dict) -> set[str]:
    """The jar files an SBOM describes as shipped: its own for a jar's SBOM, the parts' for a product's.

    A product-level SBOM's top-level component depends on its parts; the libraries of a jar may be shaded into it, so
    their file names need not exist in the image.
    """
    top = _top(bom)
    own = first_property(top, FILENAME)
    if own and own.endswith(".jar"):
        return {own}
    entries = [e for e in bom.get("dependencies", []) if isinstance(e, dict) and e.get("ref") == top.get("bom-ref")]
    parts = entries[0].get("dependsOn", []) if entries else []
    by_ref = {c.get("bom-ref"): c for c in bom.get("components", [])}
    return _file_names([by_ref[ref] for ref in parts if ref in by_ref], jars_only=True)


def _ref(entry: dict, source: str) -> str:
    if not isinstance(entry, dict) or not isinstance(entry.get("ref"), str):
        raise SbomError(f"A dependency entry of {source} has no ref: {entry!r}")
    return entry["ref"]


def _jar_name(path: str | None) -> str | None:
    # syft records what it found inside a jar, a shaded library included, at the path of the jar file
    return PurePosixPath(path).name if path else None


def _add_dependency(dependencies: dict[str, dict], ref: str, depends_on: list[str]) -> None:
    # a dict keeps the order of first appearance and drops repeated targets
    targets = dependencies.setdefault(ref, {})
    for target in depends_on:
        targets[target] = None
