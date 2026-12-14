#!/usr/bin/env bash
# Counts the SBOM attestations of a public image on Docker Hub the way publish does before it attests, read-only.
# Docker Hub answers the referrers API itself and wants a pull token, which the local registry of e2e.sh does not.
# The operator image carries a cosign signature bundle on each digest, so every referrer is read and skipped.
set -Eeuo pipefail
shopt -s inherit_errexit

IMAGE=${REFERRERS_IMAGE:-docker.io/hivemq/hivemq-platform-operator:2.4.0}

# shellcheck source=bin/image-sbom
source "$(dirname -- "${BASH_SOURCE[0]}")/../bin/image-sbom"

WORK_ROOT=$(mktemp -d)
trap 'rm -rf "$WORK_ROOT"' EXIT
check_python
# a bad REFERRERS_IMAGE is reported as a bad --image, the option read_image checks for the script
read_image "$IMAGE"
install_tools crane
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
