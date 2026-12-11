# Installs the tools pinned in tools.env into a cache directory and sets SYFT, CRANE, COSIGN and CYCLONEDX to the ones
# a command needs, and GRYPE for the tests.
# Sourced by bin/image-sbom and the tests; expects ROOT and a fail function.
# shellcheck shell=bash disable=SC2034 # the tool variables are for the sourcing script

# shellcheck source=tools.env
source "${ROOT}/tools.env"

# install_tools <tool>... installs the named tools: syft, crane, cosign or cyclonedx
install_tools() {
  local tool
  if [[ "${IMAGE_SBOM_USE_PATH:-}" == 1 ]]; then
    for tool in "$@"; do
      case $tool in
        syft) SYFT=$(tool_on_path syft "$SYFT_VERSION") ;;
        crane) CRANE=$(tool_on_path crane "$CRANE_VERSION") ;;
        cosign) COSIGN=$(tool_on_path cosign "$COSIGN_VERSION") ;;
        cyclonedx) CYCLONEDX=$(tool_on_path cyclonedx "$CYCLONEDX_VERSION") ;;
        *) fail "no pinned tool is named ${tool}" ;;
      esac
    done
    return
  fi
  resolve_platform
  for tool in "$@"; do
    case $tool in
      syft) SYFT=$(install_archive syft "$SYFT_VERSION" syft \
        "$(release_url anchore/syft "$SYFT_VERSION" "syft_${SYFT_VERSION}_linux_${ARCH}.tar.gz")") ;;
      crane) CRANE=$(install_archive crane "$CRANE_VERSION" crane "$(release_url google/go-containerregistry \
        "$CRANE_VERSION" "go-containerregistry_Linux_${CRANE_ARCH}.tar.gz")") ;;
      cosign) COSIGN=$(install_binary cosign "$COSIGN_VERSION" \
        "$(release_url sigstore/cosign "$COSIGN_VERSION" "cosign-linux-${ARCH}")") ;;
      cyclonedx) CYCLONEDX=$(install_binary cyclonedx "$CYCLONEDX_VERSION" \
        "$(release_url CycloneDX/cyclonedx-cli "$CYCLONEDX_VERSION" "cyclonedx-linux-${CYCLONEDX_ARCH}")") ;;
      *) fail "no pinned tool is named ${tool}" ;;
    esac
  done
}

install_grype() {
  resolve_platform
  GRYPE=$(install_archive grype "$GRYPE_VERSION" grype \
    "$(release_url anchore/grype "$GRYPE_VERSION" "grype_${GRYPE_VERSION}_linux_${ARCH}.tar.gz")")
}

release_url() {
  printf 'https://github.com/%s/releases/download/v%s/%s' "$1" "$2" "$3"
}

resolve_platform() {
  [[ "$(uname -s)" == Linux ]] ||
    fail "the pinned tools exist for Linux only; set IMAGE_SBOM_USE_PATH=1 to use the tools on PATH"
  case "$(uname -m)" in
    x86_64 | amd64) ARCH=amd64 CRANE_ARCH=x86_64 CYCLONEDX_ARCH=x64 ;;
    aarch64 | arm64) ARCH=arm64 CRANE_ARCH=arm64 CYCLONEDX_ARCH=arm64 ;;
    *) fail "no pinned tools for the architecture $(uname -m)" ;;
  esac
  TOOLS_DIR="${IMAGE_SBOM_TOOLS_DIR:-${HOME}/.cache/hivemq-image-sbom}/linux_${ARCH}"
  mkdir -p "$TOOLS_DIR" || fail "cannot create ${TOOLS_DIR}"
}

# prints the path of a tool on PATH, warning when its version is not the pinned one
tool_on_path() {
  local path output
  path=$(command -v "$1") || fail "$1 is not on PATH"
  output=$("$path" version 2>&1 || "$path" --version 2>&1 || true)
  # the version as a whole, with or without a leading v, as in cosign's "GitVersion:    v2.6.6"
  if ! grep -qE -- "(^|[^0-9.])v?${2//./\\.}([^0-9.]|$)" <<<"$output"; then
    echo "image-sbom: warning: $1 on PATH is not version $2, the one tools.env pins" >&2
  fi
  printf '%s' "$path"
}

# installs one executable from a release asset and prints its path; a cached one is checked again on every run
install_binary() {
  local tool=$1 version=$2 url=$3 checksum target
  checksum=$(pinned_checksum "$tool") || exit 1
  target="${TOOLS_DIR}/${tool}-${version}"
  if ! has_checksum "$target" "$checksum"; then
    download "$url" "$checksum" "$target" +x
  fi
  printf '%s' "$target"
}

# installs one executable out of a .tar.gz release asset and prints its path; the executable is unpacked from the
# cached archive, checked against the pinned checksum, on every run
install_archive() {
  local tool=$1 version=$2 member=$3 url=$4 checksum archive target unpacked
  checksum=$(pinned_checksum "$tool") || exit 1
  archive="${TOOLS_DIR}/${tool}-${version}.tar.gz"
  target="${TOOLS_DIR}/${tool}-${version}"
  if ! has_checksum "$archive" "$checksum"; then
    download "$url" "$checksum" "$archive"
  fi
  unpacked=$(mktemp -d "${TOOLS_DIR}/.${tool}.XXXXXX") || fail "cannot create a directory in ${TOOLS_DIR}"
  # the function runs in a command substitution, so the trap cleans up after this subshell only
  trap 'rm -rf "$unpacked"' EXIT
  tar -xzf "$archive" -C "$unpacked" "$member" || fail "cannot unpack ${member} from ${archive}"
  mv -f "${unpacked}/${member}" "$target" || fail "cannot move ${member} to ${target}"
  rm -rf "$unpacked"
  trap - EXIT
  printf '%s' "$target"
}

# downloads to a file of its own and renames it into place once checked, so that jobs sharing the cache never see
# each other's half-written files
download() {
  local url=$1 checksum=$2 target=$3 mode=${4:-} part
  part=$(mktemp "${TOOLS_DIR}/.download.XXXXXX") || fail "cannot create a file in ${TOOLS_DIR}"
  trap 'rm -f "$part"' EXIT
  curl -q -fsSL --connect-timeout 10 --max-time 300 --retry 3 -o "$part" "$url" || fail "could not download $url"
  has_checksum "$part" "$checksum" ||
    fail "$url does not have the SHA-256 that tools.env pins; after a version change, run scripts/update-checksums.sh"
  if [[ -n "$mode" ]]; then
    chmod "$mode" "$part" || fail "cannot make ${part} executable"
  fi
  mv -f "$part" "$target" || fail "cannot move ${part} to ${target}"
  trap - EXIT
}

has_checksum() {
  local actual
  [[ -f "$1" ]] || return 1
  # from stdin, since sha256sum escapes an unusual file name in front of the digest
  actual=$(sha256sum <"$1") || return 1
  [[ "${actual%% *}" == "$2" ]]
}

pinned_checksum() {
  local name
  name="$(printf '%s' "$1" | tr '[:lower:]' '[:upper:]')_SHA256_linux_${ARCH}"
  [[ "${!name:-}" =~ ^[0-9a-f]{64}$ ]] || fail "tools.env pins no SHA-256 as $name"
  printf '%s' "${!name}"
}
