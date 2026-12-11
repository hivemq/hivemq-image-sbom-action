"""Copying the license plugin's SBOM files out of an image's filesystem tar."""

import io
import os
import tarfile
import tempfile
import unittest
from pathlib import Path

from image_sbom.bom import SbomError
from image_sbom.extract import extract_sboms


def tar_with(files: dict[str, bytes], symlinks: dict[str, str]) -> io.BytesIO:
    """An image filesystem tar with these regular files and symlinks."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive, tempfile.TemporaryDirectory() as links:
        for name, content in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            archive.addfile(info, io.BytesIO(content))
        # a real symlink, which the archive stores as a link without following it
        for number, (name, target) in enumerate(symlinks.items()):
            link = Path(links) / str(number)
            os.symlink(target, link)
            archive.add(link, arcname=name)
    buffer.seek(0)
    return buffer


class ExtractSbomsTest(unittest.TestCase):

    def test_copies_only_cdx_files_in_sbom_folders(self):
        stream = tar_with(
            {
                "opt/x/sbom/a.cdx.json": b'{"a": 1}',
                "opt/x/sbom/bom.json": b"{}",
                "etc/b.cdx.json": b"{}",
                "opt/x/sbom/nested/c.cdx.json": b"{}",
            },
            {"opt/y/sbom/d.cdx.json": "/etc/passwd"},
        )
        with tempfile.TemporaryDirectory() as directory:
            written = extract_sboms(stream, Path(directory))
            self.assertEqual(["000-a.cdx.json"], [p.name for p in written])
            self.assertEqual(b'{"a": 1}', written[0].read_bytes())
            self.assertEqual(["000-a.cdx.json"], sorted(p.name for p in Path(directory).iterdir()))

    def test_keeps_two_files_of_the_same_name(self):
        stream = tar_with({"opt/x/sbom/a.cdx.json": b"1", "opt/y/sbom/a.cdx.json": b"2"}, {})
        with tempfile.TemporaryDirectory() as directory:
            written = extract_sboms(stream, Path(directory))
            self.assertEqual([b"1", b"2"], [p.read_bytes() for p in written])

    def test_never_writes_at_the_archive_path(self):
        stream = tar_with({"../../sbom/evil.cdx.json": b"{}"}, {})
        with tempfile.TemporaryDirectory() as directory:
            written = extract_sboms(stream, Path(directory))
            self.assertEqual(Path(directory), written[0].parent)

    def test_fails_on_a_stream_that_is_no_tar(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(SbomError, "cannot be read as tar"):
                extract_sboms(io.BytesIO(b""), Path(directory))

    def test_fails_on_a_stream_cut_inside_a_file(self):
        content = tar_with({"opt/x/sbom/a.cdx.json": b"x" * 2048}, {}).getvalue()
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(SbomError, "cannot be read as tar"):
                extract_sboms(io.BytesIO(content[:1024]), Path(directory))

    def test_fails_on_a_file_above_the_size_limit(self):
        stream = tar_with({"opt/x/sbom/a.cdx.json": b"0123456789"}, {})
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(SbomError, "10 bytes"):
                extract_sboms(stream, Path(directory), max_size=9)


if __name__ == "__main__":
    unittest.main()
