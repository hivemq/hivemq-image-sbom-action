#!/usr/bin/env bash
# Reads, on Docker Hub, what publish reads before it attests, read-only: the SBOM attestations of a public image, and
# cosign's answer for a digest without any bundle. Docker Hub answers the referrers API itself and wants a pull token,
# which the local registry of e2e.sh does not.
# The operator image carries a cosign signature bundle on each digest, so every referrer is read and skipped. A
# referrer manifest of it carries no bundle of its own, so cosign falls back to the older tag form there, as on every
# digest of an unsigned image, and Docker Hub's answer must read as no attestation.
set -Eeuo pipefail
shopt -s inherit_errexit

IMAGE=${REFERRERS_IMAGE:-docker.io/hivemq/hivemq-platform-operator:2.4.0}

# shellcheck source=bin/image-sbom
source "$(dirname -- "${BASH_SOURCE[0]}")/../bin/image-sbom"

# a caller's COSIGN_REPOSITORY would make cosign look for attestations in another repository than Docker Hub's
unset COSIGN_REPOSITORY
WORK_ROOT=$(mktemp -d)
trap 'rm -rf "$WORK_ROOT"' EXIT
check_python
# a bad REFERRERS_IMAGE is reported as a bad --image, the option read_image checks for the script
read_image "$IMAGE"
install_tools crane cosign
resolve_platforms

referrer_listing "$INDEX_DIGEST" "${WORK_ROOT}/listing.json"
[[ "$REFERRERS_VIA" == api ]] ||
  fail "Docker Hub gave the referrers through '${REFERRERS_VIA}', not its API, so this test no longer covers the API"
refs=$(py referrer-digests <"${WORK_ROOT}/listing.json")
[[ -n "$refs" ]] || fail "${REPOSITORY}@${INDEX_DIGEST} lists no referrers, so this test no longer reads any"

for digest in "$INDEX_DIGEST" "${PLATFORMS[@]% *}"; do
  count=$(sbom_bundles "$digest")
  [[ "$count" =~ ^[0-9]+$ ]] || fail "counted '${count}' SBOM attestations on ${REPOSITORY}@${digest}"
  # Docker Hub's answer for a digest without the older tag form, which the guard of publish reads too
  tagged=$(tag_form_sboms "$digest")
  [[ "$tagged" == 0 ]] || fail "${REPOSITORY}@${digest} carries ${tagged} SBOM attestations in the older tag form"
  log "${REPOSITORY}@${digest} carries ${count} SBOM attestations, none in the older tag form"
done

bare=${refs%%$'\n'*}
referrer_listing "$bare" "${WORK_ROOT}/bare.json"
bare_refs=$(py referrer-digests <"${WORK_ROOT}/bare.json")
[[ -z "$bare_refs" ]] ||
  fail "${REPOSITORY}@${bare} lists referrers, so this test no longer reads a digest without any"
bare_tagged=$(tag_form_sboms "$bare")
[[ "$bare_tagged" == 0 ]] ||
  fail "${REPOSITORY}@${bare} carries ${bare_tagged} SBOM attestations in the older tag form"
# no attestation can verify on a digest without bundles, so a throwaway key serves as well as the release key
COSIGN_PASSWORD='' "$COSIGN" generate-key-pair --output-key-prefix "${WORK_ROOT}/throwaway" >/dev/null 2>&1 ||
  fail "cosign cannot create a throwaway key pair"
# shellcheck disable=SC2034 # find_attestations reads it
PUBLIC_KEY="${WORK_ROOT}/throwaway.pub"
if find_attestations "${REPOSITORY}@${bare}" "${WORK_ROOT}/attestations"; then
  fail "cosign verified an SBOM attestation on ${REPOSITORY}@${bare}, which carries no bundle"
fi
log "${REPOSITORY}@${bare} carries no bundle, and cosign reports no attestation"
