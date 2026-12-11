"""Reading and writing the CycloneDX JSON, and the property lookups every step needs."""

import json
from pathlib import Path
from typing import Any

# Go's encoding/json escapes these even inside strings, and cosign writes the predicate with it
_GO_ESCAPES = {"<": "\\u003c", ">": "\\u003e", "&": "\\u0026", "\u2028": "\\u2028", "\u2029": "\\u2029"}


class SbomError(Exception):
    """A problem that must stop the SBOM from being published; the message says what to fix."""


def load(path: Path) -> Any:
    """The JSON content of a file; a file that cannot be read as JSON is an SbomError naming it."""
    try:
        with path.open(encoding="utf-8") as file:
            return json.load(file)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise SbomError(f"Cannot read {path} as JSON: {error}") from error


def serialize(data: Any) -> bytes:
    """The bytes cosign gives a predicate.

    cosign parses the predicate file and writes it again with Go's encoding/json, which sorts the keys, writes no
    spaces and escapes `<`, `>`, `&`, U+2028 and U+2029. A file in this form has the bytes of the attestation's
    predicate, so the first run and a rerun write the same download file.
    """
    _check_go_compatible(data)
    text = json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    for character, escape in _GO_ESCAPES.items():
        text = text.replace(character, escape)
    return text.encode("utf-8")


def _check_go_compatible(data: Any) -> None:
    # Go reads every number as a float64 and writes floats in its own way, so only exact integers survive unchanged
    if isinstance(data, dict):
        for key, value in data.items():
            _check_go_compatible(key)
            _check_go_compatible(value)
    elif isinstance(data, list):
        for value in data:
            _check_go_compatible(value)
    elif isinstance(data, float) or (isinstance(data, int) and not isinstance(data, bool) and abs(data) > 2**53):
        raise SbomError(f"The SBOM holds the number {data!r}, which cosign would write differently")
    elif isinstance(data, str) and any("\ud800" <= character <= "\udfff" for character in data):
        raise SbomError("The SBOM holds a string with a lone surrogate, which cosign would write differently")


def write(path: Path, data: Any) -> None:
    """Writes `data` in the form `serialize` gives."""
    path.write_bytes(serialize(data))


def property_values(component: dict, name: str) -> list[str]:
    """Every value of the named property of a component, in document order."""
    return [p.get("value", "") for p in component.get("properties", []) if p.get("name") == name]


def first_property(component: dict, name: str) -> str | None:
    """The first value of the named property of a component, or None."""
    values = property_values(component, name)
    return values[0] if values else None
