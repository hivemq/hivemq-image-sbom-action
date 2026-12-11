#!/usr/bin/env bash
# Rewrites the SHA-256 values in tools.env from the asset digests GitHub reports for the pinned versions.
set -euo pipefail
shopt -s inherit_errexit

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT
# shellcheck source=tools.env
source "${ROOT}/tools.env"

fail() {
  echo "update-checksums: $*" >&2
  exit 1
}

asset_digest() {
  local repository=$1 tag=$2 asset=$3 digest
  local query=".assets[] | select(.name == \"${asset}\") | .digest"
  digest=$(gh api "repos/${repository}/releases/tags/${tag}" --jq "$query") ||
    fail "cannot look up ${asset} of ${repository} ${tag}"
  [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || fail "GitHub reports no SHA-256 for ${asset} of ${repository} ${tag}"
  printf '%s' "${digest#sha256:}"
}

set_value() {
  local key=$1 value=$2
  sed -i.bak "s|^${key}=.*|${key}=${value}|" "${ROOT}/tools.env"
  rm "${ROOT}/tools.env.bak"
}

# pin <key> <repository> <tag> <asset> collects a checksum; tools.env changes only once every lookup has succeeded
PINS=()
pin() {
  local digest
  grep -q "^${1}=" "${ROOT}/tools.env" || fail "tools.env has no ${1}"
  digest=$(asset_digest "$2" "$3" "$4")
  PINS+=("$1" "$digest")
}

for arch in amd64 arm64; do
  case $arch in
    amd64) crane_arch=x86_64 cyclonedx_arch=x64 ;;
    arm64) crane_arch=arm64 cyclonedx_arch=arm64 ;;
  esac
  pin "SYFT_SHA256_linux_${arch}" anchore/syft "v${SYFT_VERSION}" "syft_${SYFT_VERSION}_linux_${arch}.tar.gz"
  pin "CRANE_SHA256_linux_${arch}" google/go-containerregistry "v${CRANE_VERSION}" \
    "go-containerregistry_Linux_${crane_arch}.tar.gz"
  pin "COSIGN_SHA256_linux_${arch}" sigstore/cosign "v${COSIGN_VERSION}" "cosign-linux-${arch}"
  pin "CYCLONEDX_SHA256_linux_${arch}" CycloneDX/cyclonedx-cli "v${CYCLONEDX_VERSION}" \
    "cyclonedx-linux-${cyclonedx_arch}"
done
pin GRYPE_SHA256_linux_amd64 anchore/grype "v${GRYPE_VERSION}" "grype_${GRYPE_VERSION}_linux_amd64.tar.gz"
for ((i = 0; i < ${#PINS[@]}; i += 2)); do
  set_value "${PINS[i]}" "${PINS[i + 1]}"
done
echo "update-checksums: tools.env now pins the checksums of the versions it names" >&2
