"""Shared helpers of the tests: the fixtures, the repository's vendor table and the environment of a script run."""

import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).resolve().parent / "fixtures"
# the platform image the trimmed scans in the fixtures stand for
DIGEST = "sha256:bb2eae01a452a6c99945ecb609388d789515802cd1825b9384681df9efcbf33a"


def fixture(name: str) -> dict:
    """A fresh copy of a fixture, so a test can change it freely."""
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def vendors() -> list[dict]:
    """The repository's vendor table."""
    return json.loads((ROOT / "vendors.json").read_text(encoding="utf-8"))["vendors"]


def component(bom: dict, name: str) -> dict:
    """The one component of that name; fails the test when there is not exactly one."""
    matches = [c for c in bom["components"] if c.get("name") == name]
    if len(matches) != 1:
        raise AssertionError(f"expected one component named {name}, found {len(matches)}")
    return matches[0]


def property_values(entry: dict, name: str) -> list[str]:
    """Every value of the named property of a component."""
    return [p["value"] for p in entry.get("properties", []) if p.get("name") == name]


def environment_without_proxy() -> dict[str, str]:
    """The environment for a run of bin/image-sbom against a local server; curl, unlike Go, proxies 127.0.0.1 too."""
    return {name: value for name, value in os.environ.items() if not name.lower().endswith("_proxy")}
