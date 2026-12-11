"""Copies the license plugin's SBOM files out of an image's filesystem, as `crane export` streams it."""

import tarfile
from pathlib import Path, PurePosixPath
from typing import BinaryIO

from .bom import SbomError

# far above any SBOM; the files come from an image, so their size is not trusted either
MAX_SIZE = 64 * 1024 * 1024


def extract_sboms(stream: BinaryIO, out: Path, max_size: int = MAX_SIZE) -> list[Path]:
    """Writes each regular `*.cdx.json` file directly below a folder named `sbom` into `out`, under a numbered name."""
    try:
        return _extract(stream, out, max_size)
    except tarfile.TarError as error:
        raise SbomError(f"The image filesystem from crane export cannot be read as tar: {error}") from error


def _extract(stream: BinaryIO, out: Path, max_size: int) -> list[Path]:
    written = []
    with tarfile.open(fileobj=stream, mode="r|") as archive:
        for member in archive:
            path = PurePosixPath(member.name)
            if not member.isfile() or path.parent.name != "sbom" or not path.name.endswith(".cdx.json"):
                continue
            if member.size > max_size:
                raise SbomError(f"The image's {member.name} has {member.size} bytes, more than an SBOM file may have")
            source = archive.extractfile(member)
            if source is None:
                continue
            # never the archive's own path: names in an image are not trusted to stay inside `out`
            target = out / f"{len(written):03d}-{path.name}"
            target.write_bytes(source.read())
            written.append(target)
    return written
