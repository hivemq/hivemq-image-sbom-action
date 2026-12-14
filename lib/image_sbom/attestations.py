"""Reads the SBOMs back out of `cosign verify-attestation`, which prints one verified attestation per line."""

import base64
import json
from collections.abc import Iterable
from typing import NamedTuple

from .bom import SbomError


class Predicate(NamedTuple):
    """An attested SBOM, parsed and as the bytes the attestation holds."""

    data: dict
    """The SBOM, for the checks."""
    raw: bytes
    """The SBOM's bytes inside the attested statement, which the download file must equal."""


def predicates(lines: Iterable[str]) -> list[Predicate]:
    """The predicate of each line that holds a DSSE envelope or an in-toto statement; other lines are skipped."""
    found = []
    for line in lines:
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            document = json.loads(line)
            statement = line
            if isinstance(document, dict) and "payload" in document:
                statement = base64.b64decode(document["payload"], validate=True).decode("utf-8")
            raw = _raw_member(statement, "predicate")
            data = json.loads(raw) if raw is not None else None
        # binascii.Error, JSONDecodeError and UnicodeDecodeError are all ValueErrors; a payload that is not a string
        # raises TypeError
        except (TypeError, ValueError) as error:
            raise SbomError(f"cosign printed an attestation that cannot be read: {error}") from error
        if isinstance(data, dict) and raw is not None:
            found.append(Predicate(data, raw.encode("utf-8")))
    return found


def carries(found: list[Predicate], content: bytes) -> bool:
    """Whether one of the attested SBOMs has exactly these bytes."""
    return any(predicate.raw == content for predicate in found)


def with_content(found: list[Predicate], content: bytes) -> list[Predicate]:
    """The attested SBOMs that hold the JSON of these bytes in any form; cosign 3.0.6 and later write a predicate with
    protojson, which leaves `<`, `>`, `&`, U+2028 and U+2029 unescaped and, in some builds, adds a space after each
    comma."""
    try:
        target = json.loads(content)
    except (TypeError, ValueError) as error:
        raise SbomError(f"An SBOM file cannot be read as JSON: {error}") from error
    return [predicate for predicate in found if same_json(predicate.data, target)]


def same_json(a: object, b: object) -> bool:
    """Whether two parsed JSON values are the same; unlike Python's `==`, `true` is not `1`."""
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    if isinstance(a, dict):
        return isinstance(b, dict) and a.keys() == b.keys() and all(same_json(a[key], b[key]) for key in a)
    if isinstance(a, list):
        return isinstance(b, list) and len(a) == len(b) and all(map(same_json, a, b))
    return a == b


def _raw_member(text: str, key: str) -> str | None:
    """The text of a top-level member of a JSON object, exactly as written, or None without one."""
    # the walk below trusts the structure, so the whole text must be valid JSON first
    json.loads(text)
    decoder = json.JSONDecoder()
    index = _skip_space(text, 0)
    if text[index:index + 1] != "{":
        raise ValueError("the statement is not a JSON object")
    index = _skip_space(text, index + 1)
    while text[index:index + 1] != "}":
        if text[index:index + 1] != '"':
            raise ValueError(f"expected a member name at position {index} of the statement")
        name, index = decoder.raw_decode(text, index)
        index = _skip_space(text, _expect(text, _skip_space(text, index), ":"))
        _, end = decoder.raw_decode(text, index)
        if name == key:
            return text[index:end]
        index = _skip_space(text, end)
        if text[index:index + 1] == ",":
            index = _skip_space(text, index + 1)
    return None


def _skip_space(text: str, index: int) -> int:
    while index < len(text) and text[index] in " \t\n\r":
        index += 1
    return index


def _expect(text: str, index: int, character: str) -> int:
    if text[index:index + 1] != character:
        raise ValueError(f"expected {character!r} at position {index} of the statement")
    return index + 1
