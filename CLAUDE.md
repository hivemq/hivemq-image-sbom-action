# CLAUDE.md

## Project Overview

Writes, attests (cosign, OCI referrers) and checks the CycloneDX SBOM of each platform image of a pushed HiveMQ image.
The release pipelines call it after the push, signed image or not. README.md describes the behavior; read it first.

## Tech Stack

- bash (`bin/image-sbom`, `lib/tools.sh`) drives syft, crane, cosign and the CycloneDX CLI
- Python 3.11+, standard library only (`lib/image_sbom`), unittest for the tests
- The tools are pinned in `tools.env` with the SHA-256 of each release asset

## Key Files

- `bin/image-sbom`, the commands `generate`, `publish`, `verify` and `check`; sourcing it defines the functions without running
  `main`, which `tests/referrers.sh`, `tests/test_sbom_bundles.py` and `tests/test_script_functions.py` use
- `lib/tools.sh`, downloads the pinned tools and checks them against `tools.env`
- `lib/image_sbom/cli.py`, the Python commands the script calls, with their exit codes in the module docstring
- `lib/image_sbom/bom.py`, reads the SBOM and writes it in Go encoding/json's form, so the same content gives the same
  bytes
- `lib/image_sbom/runtime.py`, corrects syft's Java runtime entry from the runtime's `release` file and `vendors.json`
- `lib/image_sbom/plugin.py`, replaces syft's jar entries with the license plugin's SBOMs found in the image
- `lib/image_sbom/image.py`, the top-level component (version, creator, product license, `pkg:oci` purl)
- `lib/image_sbom/checks.py`, what an SBOM must pass before anything is written or attested
- `lib/image_sbom/registry.py`, image references, platform listings, referrer listings, Sigstore bundles and the
  older tag-form attestations
- `lib/image_sbom/attestations.py`, reads the SBOMs out of `cosign verify-attestation` as the attested bytes, and
  compares them with a file byte for byte or as JSON content
- `lib/image_sbom/extract.py`, copies `sbom/*.cdx.json` files out of an image's filesystem tar
- `vendors.json`, the reviewed Java runtime vendors; an unknown vendor fails the step on purpose
- `tools.env`, `scripts/update-checksums.sh`, `renovate.json5`, the tool pins and how they move
- `action.yml`, the composite GitHub Action around the script

## Conventions

- Python stays standard library only, so the script runs on any agent with Python 3.11 and needs no install step
- `generate` writes an SBOM file with `bom.write` (Go's encoding/json form: sorted keys, compact, `<>&` and
  U+2028/U+2029 escaped). `publish` gives every file the attested bytes of its platform attestation (`predicate
  --adopt`, `attestations.Predicate.raw`), since cosign writes the predicate in its own form (protojson from cosign
  3.0.6, which leaves `<`, `>`, `&`, U+2028 and U+2029 unescaped and, in some builds, adds a space after each comma). A
  file is compared with its platform attestation as raw bytes and with the index's copy as JSON content
- Python commands exit with 0 (success or yes), 1 (a failed check), 2 (a problem), 3 (no); the script branches on 3
- A digest is never attested twice: cosign adds a new referrer on each attest and ignores `--replace` for the bundle
  format, so `publish` checks every platform image before it attests anything
- A new tool version changes `tools.env` and its checksums together (`scripts/update-checksums.sh`); a cosign or crane
  version with another go-containerregistry calls for a look at `registry.may_use_plain_http`
- Tests are organized by class per behavior, with fixtures from trimmed real scans in `tests/fixtures`

## Build & Test

```shell
PYTHONPATH=lib python3 -m unittest discover -s tests -t .   # unit tests
shellcheck -x bin/image-sbom lib/tools.sh tests/*.sh scripts/*.sh
IMAGE_SBOM_USE_PATH=1 tests/e2e.sh                         # local registry, throwaway keys, a few minutes
IMAGE_SBOM_USE_PATH=1 tests/referrers.sh                   # what publish reads on Docker Hub, read-only
```

`tests/test_command_line.py`, `tests/test_generate.py` (stub tools on `PATH`), `tests/test_sbom_bundles.py` and
`tests/test_script_functions.py` run `bin/image-sbom` with the `bash` on `PATH`, which must be 4.4 or later (macOS ships
3.2 as `/bin/bash`); `tests/test_sbom_bundles.py` also needs curl.
`tests/grype.sh` downloads grype for Linux and runs in CI only. On macOS, `IMAGE_SBOM_USE_PATH=1` takes the tools from
`PATH`, since the pinned downloads are Linux binaries.

Tests never attest or push to a public registry and never upload to the public Rekor transparency log: `tests/e2e.sh`
uses a `crane registry serve` instance on localhost and either a dead Rekor address (cosign 2) or a signing config
without a log (cosign 3); its tag-form attestations go without a signing config, with `--tlog-upload=false` and a dead
Rekor address. Keep it that way for any new test.
