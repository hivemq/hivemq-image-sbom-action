# hivemq-image-sbom-action

Writes, attests and checks the CycloneDX SBOM of a pushed HiveMQ image: one SBOM per platform image (linux/amd64,
linux/arm64), describing the image as customers run it, with its operating system packages, its Java runtime and our
jars. The release pipelines of the HiveMQ images call it right after they push.

## What the SBOM contains

- **One document per platform image**, CycloneDX JSON 1.6, from a [syft](https://github.com/anchore/syft) scan of the
  pushed image by digest. The two platform images differ (architecture-qualified package URLs, binaries built
  separately), so one document for the whole image index would be wrong for both. syft's file entries are switched
  off; scanners match packages, not files.
- **The Java runtime under its real vendor.** syft names every OpenJDK build it cannot attribute as Oracle's OpenJDK
  (`pkg:generic/oracle/openjdk`), and for Zulu it writes a CPE that matches no vulnerability. The runtime entry gets the
  vendor read from the runtime's own `release` file, through [vendors.json](vendors.json), as name, supplier and purl,
  and `cpe:2.3:a:oracle:openjdk:<version>` as its CPE, because that is where NVD records OpenJDK vulnerabilities. The
  entry keeps syft's `syft:package:type` and `syft:package:metadataType` properties, which grype needs to treat it as
  a Java runtime. A deb package HiveMQ built, such as a base image's runtime marker package, leaves the
  `pkg:deb/ubuntu/` namespace for `pkg:deb/hivemq/`.
- **Our jars from the license plugin's SBOMs.** Where the image ships `sbom/*.cdx.json` files written by the HiveMQ
  license Gradle plugin, the jar entries come from them: syft finds a jar's dependencies only through embedded Maven
  metadata, so it misses what a shadow jar carries without it and misnames our own jars. The components syft found in
  a jar such an SBOM names, by its file name or the file name of one of its libraries, are replaced by the SBOM's
  components, unchanged, with hashes, declared and concluded licenses, the dependency graph and the statements of an
  incomplete graph. A product-level SBOM replaces the SBOMs of its parts. Jars without such an SBOM keep syft's
  entries, and an SBOM whose jars syft found nowhere fails the step.
- **The image as released** on the top-level component: the release version, the creator (HiveMQ GmbH,
  security@hivemq.com) on the document and on the component, the product license in the form the license plugin
  writes it on a product (two license objects, `declared` and `concluded`, with the URL of the terms), and a `pkg:oci`
  purl naming the platform image's digest and architecture.
- **syft's timestamp and serial number.** Each platform image is scanned once, and that one SBOM is both the attestation
  and the download file. cosign writes the predicate again in its own form (cosign 3.0.6 and later with protojson, which
  leaves `<`, `>`, `&`, U+2028 and U+2029 unescaped and, in some builds, adds a space after each comma), so `publish`
  reads the attested SBOM back and writes the download file from its bytes; a rerun takes the same bytes from the
  existing attestation.

## Commands

```
bin/image-sbom generate --image <repository>:<tag> --version <version> --out <dir> <license> [--no-java-runtime]
bin/image-sbom generate --image <repository>:<tag> --version <version> --out <dir> --base-image
bin/image-sbom publish  --image <repository>:<tag> --version <version> --out <dir> <license>
                        --key <cosign key> --public-key <cosign public key> [--no-java-runtime]
bin/image-sbom verify   --image <repository>:<tag> --out <dir> --public-key <cosign public key>
bin/image-sbom check    --key <cosign key> --public-key <cosign public key> [<license>]
```

`<license>` is `--license <SPDX id or LicenseRef->` with `--license-url <url of the terms>`, and optionally
`--license-text <text of the terms or a statement of them>`. An option given an empty value counts as absent, as an
empty pipeline parameter means the option was not given. The license plugin checks an SPDX id against the SPDX
lists; here the schema validation rejects an id that is not on the list, but takes an SPDX exception id or a
deprecated id as given.

- `generate` writes `<out>/<name>-<tag>-linux-<arch>.cdx.json`, `<name>` being the last part of the repository, and its
  `.sha256` (the hex digest only, as next to the release ZIPs) for each platform image. Nothing reaches `<out>` unless
  every platform image's SBOM is valid CycloneDX 1.6 and passes the checks: one runtime entry with a vendor from the
  table and the OpenJDK CPE of its version, the creator, the release version and the product license on the top-level
  component, an operating system syft identified (and for an Ubuntu-based image its packages), no file entries, every
  license plugin SBOM matched. Before any download or registry call, `generate` and `publish` delete this release's
  `<out>/<name>-<tag>-linux-<arch>.cdx.json` files (`<arch>` being lowercase letters and digits) and their `.sha256`
  from an earlier run, so that a run failing at any later step leaves no SBOM file of this release in `<out>`; then they
  stop on any other file there whose name ends in `.cdx.json` or `.cdx.json.sha256`, hidden ones included (subfolders
  are not looked at), so that a run never succeeds next to the files of another image or release; a pipeline that
  uploads `<out>` after a failed step still uploads those.
- `publish` first checks that `--key` belongs to `--public-key`. It then looks at each platform image: one that already
  carries a verified SBOM attestation is not scanned again, its attested SBOM is checked against this release and
  becomes the download file; the others are scanned. Only when every platform image has a checked SBOM does it attest
  the new ones on their platform image and every SBOM the index lacks on the index (`cosign attest --type cyclonedx
  --new-bundle-format=true`) and run `verify`; the files reach `<out>` only after that, so a pipeline that uploads
  `<out>` whatever the outcome never ships an SBOM without a verified attestation. A rerun therefore completes what is
  missing: cosign stores each attestation as a new referrer and ignores `--replace` for that format, so attesting a
  digest again would leave two SBOMs on it. A failure of cosign other than "no attestation" stops the step, and so does
  a digest that carries an SBOM attestation which does not verify, found by reading the bundles the registry lists for
  it (the referrers API, or the fallback tag `sha256-<hex>` of a registry without it, over https, or plain http for a
  local or private registry that gives https no answer it accepts, 200 or 401 on `/v2/`, as cosign does). A listing in
  several pages stops the step too, since a bundle on a later page would go unseen. So does a listing with fewer SBOM
  bundles than cosign verified, since the step could not tell what it misses. A reused SBOM must carry the product
  license of this run. An SBOM attestation in the older tag form (`sha256-<hex>.att`), which cosign 3 still reads when a
  digest carries no bundle, stops the step as well, since the step attests referrers and would leave two SBOMs.
- `verify` checks that each platform image and the index carry the files of `<out>` as verified attestations: each
  file must equal, byte for byte, the SBOM of its platform image's attestation, the index must carry the same JSON,
  which cosign may have written in another form, and each `.sha256` must match its file.
- `check` checks what `publish` needs before an image is pushed, so that a release pipeline can run it before a push it
  cannot undo: Python 3.11 or later, the pinned tools, `--public-key`, a `--key` that `COSIGN_PASSWORD` unlocks and
  that belongs to `--public-key`, the license options when given, and no `COSIGN_REPOSITORY`. It takes no image and
  touches no registry; the action runs it with `command: check`, the keys and the license inputs.
- `--no-java-runtime` is for an image that ships no Java runtime, such as the operator's init image; it skips the
  vendor correction of the runtime entry, and a runtime syft finds fails the step.
- `--base-image` scans a base image to check its runtime entry early; it takes no license options and no
  `--no-java-runtime`, and only `generate` takes it. CI runs it nightly on the current base images.

Environment:

- `REGISTRY_USERNAME` and `REGISTRY_PASSWORD` log crane, syft and cosign in to the image's registry through a Docker
  configuration of the run, which keeps the password off every command line. Without them, pulls are anonymous unless
  a Docker login exists.
- `COSIGN_PASSWORD` unlocks an encrypted key; unset, it counts as empty, so cosign never waits at a prompt.
- `COSIGN_REPOSITORY` must not be set for `publish` and `verify`: the step attests in the image's own repository,
  where its guards look.
- `IMAGE_SBOM_TOOLS_DIR` names the cache of the pinned tools, `~/.cache/hivemq-image-sbom` unless set.
- `IMAGE_SBOM_USE_PATH=1` takes syft, crane, cosign and the CycloneDX CLI from `PATH` instead of the pinned downloads,
  for local development. Each command takes only the tools it runs: `generate` needs no cosign, `verify` neither syft
  nor the CycloneDX CLI, and `check` installs those of `publish`.
- `IMAGE_SBOM_ATTEST_FLAGS` and `IMAGE_SBOM_VERIFY_FLAGS` add cosign flags, split at spaces with no quoting, for tests
  against a local registry only; the script warns when they are set.

`--public-key` is a file or an https URL, read once per run; a plain http URL is refused, a redirect to one too. The
script exits with 0 when done, 2 on a command line it cannot run (a command, option or value missing, unknown, blank,
not UTF-8 or not for the command, an `--image` that is not `<repository>:<tag>`, license options that are not valid, an
http `--public-key`), and 1 on any other failure, after naming what stopped it. It needs bash 4.4 or later, Python 3.11
or later, curl and `sha256sum`; GitHub's ubuntu-24.04 and later runners have them, while ubuntu-22.04 ships Python 3.10.

## In a release pipeline

The step runs after the push, as its own entry point that also accepts an existing release tag (a `workflow_dispatch`
input, a Jenkins parameter), because a rerun of a whole release skips a tag that already exists. Two runs for one tag
at the same time could both find no attestation and both attest, so the calling workflow runs one at a time per image
and tag (a `concurrency` group in GitHub Actions, `disableConcurrentBuilds` in Jenkins). The step needs no image
signature and does not sign. A pipeline that signs its images signs them before the step: on a registry without the
referrers API cosign keeps signatures and attestations in one fallback tag (`sha256-<hex>`), where two writers at once
can lose one, and a signing step after it that first checks `cosign verify` would find the step's attestation and skip
signing with an older cosign (see Known limits). The pipeline then uploads the files of `<out>`, which must hold no
SBOM file of another run, next to the release's other downloads. cosign loads Sigstore's public signing config
through its TUF mirror (`tuf-repo-cdn.sigstore.dev`) and takes the transparency log and a timestamp authority from it,
currently `rekor.sigstore.dev` and `timestamp.sigstore.dev`, so the release job needs to reach those three.

GitHub Actions, MQTT CLI as the example, after the push:

```yaml
      - name: SBOM of the MQTT CLI image
        uses: hivemq/hivemq-image-sbom-action@<commit> # <version>
        env:
          COSIGN_PRIVATE_KEY: ${{ secrets.COSIGN_PRIVATE_KEY_DOCKER_HUB }}
          COSIGN_PASSWORD: ${{ secrets.COSIGN_PASSWORD_DOCKER_HUB }}
          REGISTRY_USERNAME: ${{ secrets.DOCKER_USERNAME }}
          REGISTRY_PASSWORD: ${{ secrets.DOCKER_TOKEN }}
        with:
          image: hivemq/mqtt-cli:${{ env.version }}
          version: ${{ env.version }}
          license: Apache-2.0
          license-url: https://www.apache.org/licenses/LICENSE-2.0
```

The action runs `publish` unless `command` says otherwise and writes the files to `image-sbom` unless `out` names
another folder; a job that runs it for several images gives each its own `out`, since a run stops on another image's
SBOM files there. Its `key` defaults to `env://COSIGN_PRIVATE_KEY` and `public-key` to
`https://www.hivemq.com/cosign.pub`; `no-java-runtime: true` passes `--no-java-runtime`.

Jenkins, the platform image as the example, with the license values of the platform's product-level SBOM:

```groovy
dir('hivemq-image-sbom-action') {
    checkout scmGit(branches: [[name: '<commit>']], userRemoteConfigs: [[
            url: 'https://github.com/hivemq/hivemq-image-sbom-action.git', credentialsId: 'hivemq-jenkins']])
}
withCredentials([file(credentialsId: '<cosign key>', variable: 'COSIGN_KEY_FILE'), /* password, registry */]) {
    sh '''hivemq-image-sbom-action/bin/image-sbom publish --image "hivemq/hivemq4:${VERSION}" --version "${VERSION}" \
          --out build/artifacts/release/image-sbom \
          --license LicenseRef-HiveMQ-Subscription-Agreement \
          --license-url https://www.hivemq.com/legal/subscription-agreement \
          --license-text "HiveMQ Subscription Agreement, unless you have a signed agreement with HiveMQ" \
          --key "$COSIGN_KEY_FILE" --public-key https://www.hivemq.com/cosign.pub'''
}
```

## Checking an SBOM as a customer

```
cosign verify-attestation --type cyclonedx --key https://www.hivemq.com/cosign.pub docker.io/hivemq/<image>:<tag>
```

returns the SBOMs of both platform images; the purl of each document's top-level component names its platform image.

## The vendor table

[vendors.json](vendors.json) maps a runtime's `IMPLEMENTOR` to the entry's name, supplier and purl namespace. A runtime
whose vendor is not in the table fails the step, so a change of the base images' Java runtime vendor is reviewed here
before an image with it ships; the security team is told when the vendor changes. Changes go through normal review.

## Pinned tools

[tools.env](tools.env) pins syft, crane, cosign, the CycloneDX CLI and grype (tests only) with the SHA-256 of each
release asset, as GitHub reports it for the asset. The script downloads them into `~/.cache/hivemq-image-sbom` (or
`IMAGE_SBOM_TOOLS_DIR`), checks each download against that value and a cached executable again on every run. Renovate
proposes new versions; on the Renovate branch, `scripts/update-checksums.sh` rewrites the checksums from GitHub.
GitHub's asset digest shows that an asset is unchanged since it was uploaded, not who uploaded it, so a new version is
trusted when its checksum is first taken.

## Known limits

- Only Docker Hub gets the attestations; Harbor and the central ECR follow once the key that attests on those
  registries is decided.
- cosign 3 releases before 3.1.6 take an SBOM attestation for an image signature (sigstore/cosign#5253), and so does
  cosign 2.6.6, the latest cosign 2, which lacks the fix; `cosign verify --key` with such a client passes on an
  unsigned image once this step attested it.
- The tests never upload to the public transparency log, so the first upload of a full-size SBOM attestation happens
  in a release.
- The referrer listing that guards against a second attestation takes a pull token from `crane auth token`, which only a
  registry with bearer token authentication gives. A registry with Basic authentication that refuses anonymous pulls
  answers the tag-form read and the listing with HTTP 401, and `publish` stops. A private ECR registry announces Basic
  authentication, so it needs this solved first; `public.ecr.aws` announces bearer tokens.
- In a BusyBox image such as the operator's init image, syft lists the BusyBox binary but not the glibc libraries the
  image ships (`libc.so.6` and its companions, from Debian), because they come without a package database.

## Development

```
PYTHONPATH=lib python3 -m unittest discover -s tests -t .   # unit tests; bash 4.4+ and curl on PATH
IMAGE_SBOM_USE_PATH=1 tests/e2e.sh                         # publish, verify and reruns against a local registry
tests/grype.sh                                             # grype matches the runtime entry (Linux, CI)
IMAGE_SBOM_USE_PATH=1 tests/referrers.sh                   # what publish reads on Docker Hub, read-only
```

`tests/e2e.sh` copies `hivemq/hivemq-platform-operator:2.4.0` into a `crane registry serve` instance, adds the license
plugin's SBOM of the operator jar to it and signs with throwaway keys; no attestation reaches the public transparency
log. It covers:

- a wrong key, and `verify` on an image without attestations;
- a publish on an unsigned image after an interrupted run that attested one platform image only, with no bundle on
  the index and the other platform image, and a rerun that attests nothing, before and after the image is signed;
- a changed file, a file with the attested SBOM in another form than the attested bytes, and files of another run in
  `<out>`;
- an SBOM attestation signed with another key on a platform image or on the index, which stops `publish` before it
  attests anything;
- a publish whose attestation fails after reusing both platform SBOMs, which leaves `<out>` empty;
- a rerun on an image signed before it, after an interrupted run that attested one platform image and the index,
  which reuses that SBOM and scans and attests the other platform image next to the signatures;
- an SBOM attestation in the older tag form, on an unsigned and on a signed image.

`tests/referrers.sh` covers what the local registry cannot: Docker Hub's referrers API, its pull token, its answer
for a missing tag-form attestation, and cosign's answer from Docker Hub for a digest without any bundle, as every
digest of an unsigned image is before its first publish. It needs crane and cosign.
