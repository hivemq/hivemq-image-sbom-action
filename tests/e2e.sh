#!/usr/bin/env bash
# Runs publish, verify and reruns against a local registry, with throwaway keys and no transparency log upload.
# The image is operator 2.4.0 with the license plugin's SBOM of the operator jar added, so the merge runs too.
set -Eeuo pipefail
shopt -s inherit_errexit

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT
SOURCE_IMAGE=${E2E_SOURCE_IMAGE:-docker.io/hivemq/hivemq-platform-operator:2.4.0}
PLUGIN_SBOM="${ROOT}/tests/fixtures/plugin/hivemq-platform-operator.cdx.json"
AMD64_FILE=hivemq-platform-operator-2.4.0-linux-amd64.cdx.json
ARM64_FILE=hivemq-platform-operator-2.4.0-linux-arm64.cdx.json

fail() {
  echo "e2e: FAILED: $*" >&2
  exit 1
}

log() {
  echo "e2e: $*" >&2
}

trap '((BASH_SUBSHELL == 0)) && log "FAILED at line ${LINENO}: ${BASH_COMMAND}"' ERR

# shellcheck source=lib/tools.sh
source "${ROOT}/lib/tools.sh"

py() {
  PYTHONSAFEPATH=1 PYTHONPATH="${ROOT}/lib" python3 -m image_sbom "$@"
}

WORK=$(mktemp -d)
REGISTRY_PID=''
cleanup() {
  if [[ -n "$REGISTRY_PID" ]]; then
    kill "$REGISTRY_PID" 2>/dev/null || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

# runs a command whose output only matters when it fails
quietly() {
  local output="${WORK}/quiet.log"
  "$@" >"$output" 2>&1 || {
    cat "$output" >&2
    fail "$*"
  }
}

install_tools crane cosign

port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
mkdir "${WORK}/registry"
"$CRANE" registry serve --address "127.0.0.1:${port}" --disk "${WORK}/registry" 2>"${WORK}/registry.log" &
REGISTRY_PID=$!
python3 - "$port" <<'EOF' || fail "the local registry did not start"
import socket, sys, time
for _ in range(100):
    try:
        socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=1).close()
        sys.exit(0)
    except OSError:
        time.sleep(0.1)
sys.exit(1)
EOF

target="127.0.0.1:${port}/hivemq/hivemq-platform-operator"
log "copying ${SOURCE_IMAGE} to ${target}"
quietly "$CRANE" copy "$SOURCE_IMAGE" "${target}:source"

log "adding the license plugin's SBOM of the operator jar to each platform image"
python3 - "$PLUGIN_SBOM" "${WORK}/layer.tar" <<'EOF'
import io, sys, tarfile
content = open(sys.argv[1], "rb").read()
with tarfile.open(sys.argv[2], "w") as archive:
    info = tarfile.TarInfo("opt/hivemq-platform-operator/sbom/hivemq-platform-operator.cdx.json")
    info.size = len(content)
    archive.addfile(info, io.BytesIO(content))
EOF
source_platforms=$("$CRANE" manifest "${target}:source" | py platforms)
manifests=()
while read -r digest arch; do
  quietly "$CRANE" append -b "${target}@${digest}" -f "${WORK}/layer.tar" -t "${target}:${arch}"
  manifests+=(-m "${target}:${arch}")
done <<<"$source_platforms"
quietly "$CRANE" index append "${manifests[@]}" -t "${target}:2.4.0"
index_digest=$("$CRANE" digest "${target}:2.4.0")
platforms=$("$CRANE" manifest "${target}@${index_digest}" | py platforms)
amd64_digest=$(awk '$2 == "amd64" {print $1}' <<<"$platforms")
arm64_digest=$(awk '$2 == "arm64" {print $1}' <<<"$platforms")

export COSIGN_PASSWORD=e2e
# a caller's COSIGN_REPOSITORY would send the throwaway attestations of this test to that repository
unset COSIGN_REPOSITORY
# Go sends no request for 127.0.0.1 through a proxy, curl does unless told
export no_proxy="127.0.0.1,localhost${no_proxy:+,${no_proxy}}" NO_PROXY="127.0.0.1,localhost${NO_PROXY:+,${NO_PROXY}}"
(cd "$WORK" && quietly "$COSIGN" generate-key-pair --output-key-prefix e2e)
(cd "$WORK" && quietly "$COSIGN" generate-key-pair --output-key-prefix other)
attest_flags="--allow-insecure-registry --allow-http-registry"
cosign_version=$("$COSIGN" version 2>&1)
if [[ "$cosign_version" =~ GitVersion:[[:space:]]+v2\. ]]; then
  # a dead Rekor address makes any attempted upload fail instead of reaching the public log
  attest_flags+=" --tlog-upload=false --rekor-url=http://127.0.0.1:9"
elif [[ "$cosign_version" =~ GitVersion:[[:space:]]+v3\. ]]; then
  # cosign 3 takes its service addresses from a signing config only; one without a log uploads nowhere
  cat >"${WORK}/signing-config.json" <<'EOF'
{"mediaType": "application/vnd.dev.sigstore.signingconfig.v0.2+json", "caUrls": [], "oidcUrls": [],
 "rekorTlogUrls": [], "tsaUrls": [], "rekorTlogConfig": {"selector": "ANY"}, "tsaConfig": {"selector": "ANY"}}
EOF
  attest_flags+=" --signing-config=${WORK}/signing-config.json"
else
  fail "cosign is neither version 2 nor 3: ${cosign_version}"
fi
export IMAGE_SBOM_ATTEST_FLAGS="$attest_flags"
export IMAGE_SBOM_VERIFY_FLAGS="--insecure-ignore-tlog=true --allow-insecure-registry --allow-http-registry"
export SYFT_REGISTRY_INSECURE_USE_HTTP=true
read -r -a attest_flag_list <<<"$attest_flags"
license=(--license LicenseRef-HiveMQ-Subscription-Agreement
  --license-url https://www.hivemq.com/legal/subscription-agreement
  --license-text "HiveMQ Subscription Agreement, unless you have a signed agreement with HiveMQ")

image_sbom() {
  "${ROOT}/bin/image-sbom" "$@"
}

# publish <out> [<key>] [<repository>]
publish() {
  image_sbom publish --image "${3:-${target}}:2.4.0" --version 2.4.0 --out "$1" "${license[@]}" \
    --key "${WORK}/${2:-e2e}.key" --public-key "${WORK}/e2e.pub"
}

# attest_tag_form <file> <image> writes an SBOM attestation in the older tag form, which cosign takes only without a
# signing config, and with no transparency log upload
attest_tag_form() {
  quietly "$COSIGN" attest --yes --type cyclonedx --predicate "$1" --key "${WORK}/e2e.key" --new-bundle-format=false \
    --use-signing-config=false --tlog-upload=false --rekor-url=http://127.0.0.1:9 --allow-insecure-registry \
    --allow-http-registry "$2"
}

# attest_with <key> <file> <image>, as a run of this tool or of another pipeline would
attest_with() {
  quietly "$COSIGN" attest --yes --type cyclonedx --predicate "$2" --key "${WORK}/${1}.key" \
    --new-bundle-format=true "${attest_flag_list[@]}" "$3"
}

# sign_image <image> signs an image index and its platform images with the throwaway key, as attest_with attests
sign_image() {
  quietly "$COSIGN" sign --yes --recursive --key "${WORK}/e2e.key" --new-bundle-format=true "${attest_flag_list[@]}" \
    "$1"
}

# the number of SBOM attestations of a digest in a repository; crane's registry has no referrers API, so cosign keeps
# the referrers in the fallback tag sha256-<hex>, as the OCI distribution specification describes
referrers() {
  local repository=$1 digest=$2 listing refs ref layer answer count=0
  if ! listing=$("$CRANE" manifest "${repository}:sha256-${digest#sha256:}" 2>"${WORK}/referrers.log"); then
    grep -q MANIFEST_UNKNOWN "${WORK}/referrers.log" ||
      fail "cannot read the referrers of ${repository}@${digest}: $(cat "${WORK}/referrers.log")"
    listing='{}'
  fi
  refs=$(py referrer-digests <<<"$listing")
  for ref in $refs; do
    layer=$("$CRANE" manifest "${repository}@${ref}" | py bundle-layer)
    [[ -n "$layer" ]] || continue
    answer=0
    "$CRANE" blob "${repository}@${layer}" | py sbom-bundle || answer=$?
    case $answer in
      0) count=$((count + 1)) ;;
      3) ;;
      *) fail "cannot read the bundle ${layer} of ${repository}@${digest}" ;;
    esac
  done
  echo "$count"
}

# expect_counts <expected> <message> [<repository>]: fails unless the SBOM attestations of the index and the platform
# images number as expected, written as index=<n> amd64=<n> arm64=<n>
expect_counts() {
  local repository=${3:-${target}} index amd64 arm64 actual
  index=$(referrers "$repository" "$index_digest")
  amd64=$(referrers "$repository" "$amd64_digest")
  arm64=$(referrers "$repository" "$arm64_digest")
  actual="index=${index} amd64=${amd64} arm64=${arm64}"
  [[ "$actual" == "$1" ]] || fail "$2: ${actual}"
}

log "a wrong key fails before anything is attested"
if publish "${WORK}/wrong" other 2>"${WORK}/wrong.log"; then
  fail "publish attested with a key that does not belong to the public key"
fi
grep -q "does not belong" "${WORK}/wrong.log" ||
  fail "the wrong key failed for another reason: $(cat "${WORK}/wrong.log")"
expect_counts "index=0 amd64=0 arm64=0" "the wrong key attested"

log "check passes the key pair a pipeline attests with, and refuses a key of another pair"
image_sbom check --key "${WORK}/e2e.key" --public-key "${WORK}/e2e.pub" 2>"${WORK}/check.log" ||
  fail "check refused the key pair: $(cat "${WORK}/check.log")"
if image_sbom check --key "${WORK}/other.key" --public-key "${WORK}/e2e.pub" 2>"${WORK}/check-other.log"; then
  fail "check passed a key of another pair"
fi
grep -q "does not belong" "${WORK}/check-other.log" ||
  fail "check failed for another reason: $(cat "${WORK}/check-other.log")"

log "verify fails on an image without any attestation"
if image_sbom verify --image "${target}:2.4.0" --out "${WORK}/none" --public-key "${WORK}/e2e.pub" \
  2>"${WORK}/none.log"; then
  fail "verify passed on an image without attestations"
fi
grep -q "carries no verified SBOM attestation" "${WORK}/none.log" ||
  fail "verify failed for another reason: $(cat "${WORK}/none.log")"

log "an earlier, interrupted run attested the amd64 SBOM on the amd64 image only"
quietly image_sbom generate --image "${target}:2.4.0" --version 2.4.0 --out "${WORK}/earlier" "${license[@]}"
attest_with e2e "${WORK}/earlier/${AMD64_FILE}" "${target}@${amd64_digest}"
expect_counts "index=0 amd64=1 arm64=0" "the earlier run"

log "publish on the unsigned image completes what is missing, on an index and an arm64 image without any bundle"
publish "${WORK}/first" || fail "the first publish"
expect_counts "index=2 amd64=1 arm64=1" "after the first publish"
# the same SBOM as the earlier run's file, in the form cosign gave it when it attested it
python3 - "${WORK}/earlier/${AMD64_FILE}" "${WORK}/first/${AMD64_FILE}" <<'EOF' ||
import json, sys
# sorted dumps tell true from 1, which == does not
forms = {json.dumps(json.load(open(name)), sort_keys=True) for name in sys.argv[1:]}
sys.exit(len(forms) - 1)
EOF
  fail "the amd64 file is not the SBOM the earlier run attested"
python3 - "${WORK}/first" <<'EOF' || fail "the content of the first publish"
import json, pathlib, sys
files = sorted(pathlib.Path(sys.argv[1]).glob("*.cdx.json"))
assert [f.name for f in files] == [
    "hivemq-platform-operator-2.4.0-linux-amd64.cdx.json", "hivemq-platform-operator-2.4.0-linux-arm64.cdx.json"
], files
for f in files:
    bom = json.loads(f.read_text())
    names = [c["name"] for c in bom["components"]]
    runtime = next(c for c in bom["components"] if c["name"] == "temurin")
    assert runtime["cpe"].startswith("cpe:2.3:a:oracle:openjdk:"), runtime["cpe"]
    # the libraries inside the operator jar that only the license plugin's SBOM names
    for library in ("caffeine", "jspecify", "micrometer-commons", "micrometer-core", "micrometer-observation"):
        assert library in names, (f, library)
    assert not any("HiveMQPlatformOperatorMain" in c.get("purl", "") for c in bom["components"]), f
    licenses = bom["metadata"]["component"]["licenses"]
    assert [l["license"]["acknowledgement"] for l in licenses] == ["declared", "concluded"], licenses
EOF

log "verify passes on the files of the first publish"
image_sbom verify --image "${target}:2.4.0" --out "${WORK}/first" --public-key "${WORK}/e2e.pub" \
  2>"${WORK}/verify.log" || fail "verify failed on the files of the first publish: $(cat "${WORK}/verify.log")"

log "a rerun on the unsigned image, whose digests carry SBOM bundles only, attests nothing"
publish "${WORK}/unsigned-rerun" || fail "the rerun on the unsigned image"
expect_counts "index=2 amd64=1 arm64=1" "the rerun on the unsigned image attested again"
for file in "$AMD64_FILE" "$ARM64_FILE"; do
  cmp -s "${WORK}/first/${file}" "${WORK}/unsigned-rerun/${file}" ||
    fail "the rerun on the unsigned image wrote another ${file}"
done

log "the image is signed now; the second publish must tell the signature bundles from the SBOM bundles"
sign_image "${target}@${index_digest}"

log "a second publish, logged in to the registry, attests nothing and writes the same bytes"
REGISTRY_USERNAME=e2e REGISTRY_PASSWORD=e2e publish "${WORK}/second" || fail "the second publish"
expect_counts "index=2 amd64=1 arm64=1" "the second publish attested again"
for file in "$AMD64_FILE" "$ARM64_FILE"; do
  cmp -s "${WORK}/first/${file}" "${WORK}/second/${file}" || fail "the second publish wrote another ${file}"
  cmp -s "${WORK}/first/${file}.sha256" "${WORK}/second/${file}.sha256" || fail "another ${file}.sha256"
done

log "verify detects a changed file"
python3 - "${WORK}/second/${AMD64_FILE}" <<'EOF'
import json, sys
bom = json.load(open(sys.argv[1]))
bom["metadata"]["component"]["version"] = "tampered"
json.dump(bom, open(sys.argv[1], "w"))
EOF
py sha256 "${WORK}/second/${AMD64_FILE}" >"${WORK}/second/${AMD64_FILE}.sha256"
if image_sbom verify --image "${target}:2.4.0" --out "${WORK}/second" --public-key "${WORK}/e2e.pub" \
  2>"${WORK}/tampered.log"; then
  fail "verify accepted a changed file"
fi
grep -q "does not carry" "${WORK}/tampered.log" ||
  fail "verify failed for another reason: $(cat "${WORK}/tampered.log")"

log "verify refuses a file with the same SBOM in another form than the attested bytes"
mkdir "${WORK}/reformed"
cp "${WORK}/first/"* "${WORK}/reformed/"
python3 - "${WORK}/reformed/${AMD64_FILE}" <<'EOF'
import json, sys
bom = json.load(open(sys.argv[1]))
json.dump(bom, open(sys.argv[1], "w"), indent=1)
EOF
py sha256 "${WORK}/reformed/${AMD64_FILE}" >"${WORK}/reformed/${AMD64_FILE}.sha256"
if image_sbom verify --image "${target}:2.4.0" --out "${WORK}/reformed" --public-key "${WORK}/e2e.pub" \
  2>"${WORK}/reformed.log"; then
  fail "verify accepted a file that is not the attested bytes"
fi
grep -q "does not carry" "${WORK}/reformed.log" ||
  fail "verify failed for another reason: $(cat "${WORK}/reformed.log")"

log "files of another run in <out> stop generate"
mkdir "${WORK}/stale"
for leftover in other-1-linux-amd64.cdx.json "${AMD64_FILE%.cdx.json}-old.cdx.json.sha256"; do
  touch "${WORK}/stale/${leftover}"
  if image_sbom generate --image "${target}:2.4.0" --version 2.4.0 --out "${WORK}/stale" "${license[@]}" \
    2>"${WORK}/stale.log"; then
    fail "generate wrote next to ${leftover}"
  fi
  grep -q "which this run does not write" "${WORK}/stale.log" ||
    fail "generate failed for another reason: $(cat "${WORK}/stale.log")"
  rm "${WORK}/stale/${leftover}"
done

log "an SBOM attestation that does not verify stops publish before anything is attested, even a scanned platform"
guarded="127.0.0.1:${port}/hivemq/guarded"
quietly "$CRANE" copy "${target}@${index_digest}" "${guarded}:2.4.0"
attest_with other "${WORK}/first/${ARM64_FILE}" "${guarded}@${arm64_digest}"
if publish "${WORK}/guarded" e2e "$guarded" 2>"${WORK}/guarded.log"; then
  fail "publish attested next to an SBOM attestation that does not verify"
fi
grep -q "${arm64_digest} carries 1 SBOM attestations, 0 of them verified" "${WORK}/guarded.log" ||
  fail "publish failed for another reason: $(cat "${WORK}/guarded.log")"
# amd64 comes first, was scanned and waits for its attestation, which never happens
grep -q "${amd64_digest} carries no SBOM attestation yet" "${WORK}/guarded.log" ||
  fail "publish did not get to amd64 first: $(cat "${WORK}/guarded.log")"
# cosign's reason for the bundle it rejected is in the log
grep -Eq "no valid bundles exist in registry|no matching attestations|none of the attestations matched" \
  "${WORK}/guarded.log" || fail "publish did not show cosign's reason: $(cat "${WORK}/guarded.log")"
expect_counts "index=0 amd64=0 arm64=1" "the refused publish attested" "$guarded"

log "so does one on the index, where publish compares the listed attestations with the verified ones"
guarded_index="127.0.0.1:${port}/hivemq/guarded-index"
quietly "$CRANE" copy "${target}@${index_digest}" "${guarded_index}:2.4.0"
attest_with e2e "${WORK}/first/${AMD64_FILE}" "${guarded_index}@${amd64_digest}"
attest_with e2e "${WORK}/first/${ARM64_FILE}" "${guarded_index}@${arm64_digest}"
attest_with e2e "${WORK}/first/${AMD64_FILE}" "${guarded_index}@${index_digest}"
attest_with other "${WORK}/first/${ARM64_FILE}" "${guarded_index}@${index_digest}"
if publish "${WORK}/guarded-index" e2e "$guarded_index" 2>"${WORK}/guarded-index.log"; then
  fail "publish attested next to an SBOM attestation on the index that does not verify"
fi
grep -q "${index_digest} carries 2 SBOM attestations, 1 of them verified" "${WORK}/guarded-index.log" ||
  fail "publish failed for another reason: $(cat "${WORK}/guarded-index.log")"
expect_counts "index=2 amd64=1 arm64=1" "the refused publish attested" "$guarded_index"

log "and one next to a verified attestation on a platform image whose SBOM publish would reuse"
guarded_platform="127.0.0.1:${port}/hivemq/guarded-platform"
quietly "$CRANE" copy "${target}@${index_digest}" "${guarded_platform}:2.4.0"
attest_with e2e "${WORK}/first/${AMD64_FILE}" "${guarded_platform}@${amd64_digest}"
attest_with other "${WORK}/first/${AMD64_FILE}" "${guarded_platform}@${amd64_digest}"
if publish "${WORK}/guarded-platform" e2e "$guarded_platform" 2>"${WORK}/guarded-platform.log"; then
  fail "publish reused an SBOM next to an SBOM attestation that does not verify"
fi
grep -q "${amd64_digest} carries 2 SBOM attestations, 1 of them verified" "${WORK}/guarded-platform.log" ||
  fail "publish failed for another reason: $(cat "${WORK}/guarded-platform.log")"
expect_counts "index=0 amd64=2 arm64=0" "the refused publish attested" "$guarded_platform"

log "a publish whose attestation fails leaves <out> empty, even when it reuses every platform image's SBOM"
reused="127.0.0.1:${port}/hivemq/reused"
quietly "$CRANE" copy "${target}@${index_digest}" "${reused}:2.4.0"
attest_with e2e "${WORK}/first/${AMD64_FILE}" "${reused}@${amd64_digest}"
attest_with e2e "${WORK}/first/${ARM64_FILE}" "${reused}@${arm64_digest}"
# an earlier run's files under this run's names must not survive the failed run
mkdir "${WORK}/reused"
cp "${WORK}/first/${AMD64_FILE}" "${WORK}/reused/reused-2.4.0-linux-amd64.cdx.json"
cp "${WORK}/first/${AMD64_FILE}.sha256" "${WORK}/reused/reused-2.4.0-linux-amd64.cdx.json.sha256"
# cosign refuses the unknown flag, so the attestation on the index fails before anything is uploaded
if IMAGE_SBOM_ATTEST_FLAGS="${attest_flags} --no-such-flag" publish "${WORK}/reused" e2e "$reused" \
  2>"${WORK}/reused.log"; then
  fail "publish succeeded although cosign attest failed"
fi
grep -q "no-such-flag" "${WORK}/reused.log" || fail "publish failed for another reason: $(cat "${WORK}/reused.log")"
[[ "$(grep -c "already carries an SBOM attestation" "${WORK}/reused.log")" == 2 ]] ||
  fail "publish did not reuse both platform SBOMs: $(cat "${WORK}/reused.log")"
[[ -z "$(ls -A "${WORK}/reused")" ]] || fail "a failed publish left files in <out>: $(ls -A "${WORK}/reused")"
expect_counts "index=0 amd64=1 arm64=1" "the failed publish attested" "$reused"

log "a rerun on an image signed before it, whose earlier run also reached the index, attests next to the signatures"
presigned="127.0.0.1:${port}/hivemq/presigned"
quietly "$CRANE" copy "${target}@${index_digest}" "${presigned}:2.4.0"
sign_image "${presigned}@${index_digest}"
for digest in "$amd64_digest" "$index_digest"; do
  attest_with e2e "${WORK}/first/${AMD64_FILE}" "${presigned}@${digest}"
done
publish "${WORK}/presigned" e2e "$presigned" 2>"${WORK}/presigned.log" ||
  fail "the rerun on an image signed before it: $(cat "${WORK}/presigned.log")"
grep -qF "${presigned}@${amd64_digest} already carries an SBOM attestation" "${WORK}/presigned.log" ||
  fail "the rerun did not reuse the amd64 SBOM: $(cat "${WORK}/presigned.log")"
grep -qF "${presigned}@${arm64_digest} carries no SBOM attestation yet" "${WORK}/presigned.log" ||
  fail "the rerun did not scan the arm64 image: $(cat "${WORK}/presigned.log")"
expect_counts "index=2 amd64=1 arm64=1" "the rerun on an image signed before it" "$presigned"

log "an SBOM attestation in the older tag form stops publish, on an unsigned image and on a signed one"
# an SBOM of another release, which the checks of a reused SBOM would refuse, so the guard must speak first
python3 - "${WORK}/first/${AMD64_FILE}" "${WORK}/other-release.cdx.json" <<'EOF'
import json, sys
bom = json.load(open(sys.argv[1]))
bom["metadata"]["component"]["version"] = "9.9.9"
json.dump(bom, open(sys.argv[2], "w"))
EOF
for kind in unsigned signed; do
  tagged="127.0.0.1:${port}/hivemq/tag-form-${kind}"
  quietly "$CRANE" copy "${target}@${index_digest}" "${tagged}:2.4.0"
  if [[ "$kind" == signed ]]; then
    # with a signature bundle on the digest, cosign itself never looks at the tag form
    sign_image "${tagged}@${index_digest}"
  fi
  attest_tag_form "${WORK}/other-release.cdx.json" "${tagged}@${amd64_digest}"
  if publish "${WORK}/tag-form-${kind}" e2e "$tagged" 2>"${WORK}/tag-form-${kind}.log"; then
    fail "publish attested next to an SBOM attestation in the older tag form (${kind})"
  fi
  grep -q "sha256-${amd64_digest#sha256:}.att holds 1 SBOM attestations in the older tag form" \
    "${WORK}/tag-form-${kind}.log" ||
    fail "publish failed for another reason (${kind}): $(cat "${WORK}/tag-form-${kind}.log")"
  expect_counts "index=0 amd64=0 arm64=0" "the refused publish attested (${kind})" "$tagged"
done
log "passed"
