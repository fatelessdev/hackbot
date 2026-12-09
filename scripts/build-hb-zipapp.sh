#!/usr/bin/env bash
# Canonical atomic builder for the sandbox `/opt/hb-tools/bin/hb` zipapp.
# Always pins `-m hackbot.cli:entrypoint` so non-zero exit codes propagate via SystemExit.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_PATH="${1:-/opt/hb-tools/bin/hb}"

if [[ -x "/opt/hb-tools/venv/bin/python" ]]; then
    INTERP="/opt/hb-tools/venv/bin/python"
elif [[ -x "${REPO_ROOT}/.venv/bin/python" ]]; then
    INTERP="${REPO_ROOT}/.venv/bin/python"
else
    INTERP="/usr/bin/env python3"
fi

BUILD_PY="${REPO_ROOT}/.venv/bin/python"
[[ -x "${BUILD_PY}" ]] || BUILD_PY="python3"

STAGE="$(mktemp -d)"
TMP_OUT="$(mktemp "${OUT_PATH}.tmp.XXXXXX")"
cleanup() {
    rm -rf "${STAGE}"
    rm -f "${TMP_OUT}"
}
trap cleanup EXIT

cp -a "${REPO_ROOT}/src/hackbot" "${STAGE}/hackbot"
find "${STAGE}" -name '__pycache__' -type d -exec rm -rf {} + 2>/dev/null || true
find "${STAGE}" -name '*.pyc' -delete 2>/dev/null || true

"${BUILD_PY}" -m zipapp "${STAGE}" \
    -o "${TMP_OUT}" \
    -p "${INTERP}" \
    -m "hackbot.cli:entrypoint" \
    -c

chmod 0755 "${TMP_OUT}"

# Self-verify: __main__.py MUST invoke entrypoint() (never bare main())
"${BUILD_PY}" - "${TMP_OUT}" <<'PY'
import sys, zipfile
p = sys.argv[1]
with zipfile.ZipFile(p) as z:
    main_src = z.read("__main__.py").decode("utf-8")
assert "hackbot.cli.entrypoint()" in main_src, f"Bad zipapp __main__.py: {main_src!r}"
PY

mv -f "${TMP_OUT}" "${OUT_PATH}"
echo "Built and verified ${OUT_PATH} (interpreter=${INTERP}, entry=hackbot.cli:entrypoint)"
