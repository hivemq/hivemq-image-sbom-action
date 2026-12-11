#!/usr/bin/env bash
# Checks that grype still matches OpenJDK vulnerabilities on the runtime entry as the post-processing writes it, for
# a Temurin and a Zulu runtime of an old version. A syft or grype upgrade that breaks the matching fails here.
set -Eeuo pipefail
shopt -s inherit_errexit

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT
OLD_JAVA_VERSION=21.0.1
OLD_RUNTIME_VERSION=21.0.1+12-LTS
DIGEST=sha256:0000000000000000000000000000000000000000000000000000000000000000

fail() {
  echo "grype: FAILED: $*" >&2
  exit 1
}

trap '((BASH_SUBSHELL == 0)) && echo "grype: FAILED at line ${LINENO}: ${BASH_COMMAND}" >&2' ERR

# shellcheck source=lib/tools.sh
source "${ROOT}/lib/tools.sh"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
install_grype

for runtime in temurin zulu; do
  # an old runtime version has known vulnerabilities whatever the date of the run
  python3 - "${ROOT}/tests/fixtures/${runtime}" "${WORK}/${runtime}" "$OLD_JAVA_VERSION" "$OLD_RUNTIME_VERSION" <<'EOF'
import json, sys
source, target, java, runtime = sys.argv[1:]
text = open(f"{source}.cdx.json").read().replace("25.0.5.1+2-LTS", runtime).replace(":25.0.5.1:", f":{java}:")
open(f"{target}.cdx.json", "w").write(text)
syft = json.load(open(f"{source}.syft.json"))
syft["artifacts"][0]["metadata"]["release"]["javaRuntimeVersion"] = runtime
json.dump(syft, open(f"{target}.syft.json", "w"))
EOF
  PYTHONSAFEPATH=1 PYTHONPATH="${ROOT}/lib" python3 -m image_sbom postprocess \
    --scan-cdx "${WORK}/${runtime}.cdx.json" --scan-syft "${WORK}/${runtime}.syft.json" \
    --vendors "${ROOT}/vendors.json" --repository example/image --tag old --version old --digest "$DIGEST" \
    --arch amd64 --base-image --out "${WORK}/${runtime}.processed.cdx.json"
  if ! "$GRYPE" "sbom:${WORK}/${runtime}.processed.cdx.json" --output json >"${WORK}/${runtime}.grype.json" \
    2>"${WORK}/${runtime}.grype.log"; then
    cat "${WORK}/${runtime}.grype.log" >&2
    fail "grype could not scan the ${runtime} SBOM"
  fi
  count=$(python3 -c '
import json, sys
matches = json.load(open(sys.argv[1]))["matches"]
print(sum(1 for m in matches if m["artifact"]["name"] == sys.argv[2]))
' "${WORK}/${runtime}.grype.json" "$runtime")
  ((count > 0)) || fail "grype reports no vulnerability for the ${runtime} runtime ${OLD_RUNTIME_VERSION}"
  echo "grype: ${count} vulnerabilities matched on the ${runtime} runtime ${OLD_RUNTIME_VERSION}" >&2
done
