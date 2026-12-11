"""Runs a command of the package, as `python -m image_sbom <command>`."""

from .cli import main

raise SystemExit(main())
