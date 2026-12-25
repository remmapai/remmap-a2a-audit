#!/usr/bin/env bash
set -euo pipefail
ACTION_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PYTHONPATH="${ACTION_DIR}/src:${PYTHONPATH:-}"
TARGET="${INPUT_PATH:?path input is required}"
FAIL_ON="${INPUT_FAIL_ON:-error}"
if [[ "${FAIL_ON}" == "never" ]]; then
  FAIL_ON="none"
fi
ARGS=(audit "${TARGET}" --fail-on "${FAIL_ON}")
if [[ "${INPUT_LIVE:-false}" == "true" ]]; then
  ARGS+=(--live)
fi
if [[ -n "${INPUT_BASELINE:-}" ]]; then
  ARGS+=(--baseline "${INPUT_BASELINE}")
fi
SARIF_FILE="${INPUT_SARIF_FILE:-}"
if [[ -n "${SARIF_FILE}" ]]; then
  python3 -m remmap_a2a_audit "${ARGS[@]}" --format sarif --output "${SARIF_FILE}"
  python3 -m remmap_a2a_audit "${ARGS[@]}"
else
  python3 -m remmap_a2a_audit "${ARGS[@]}"
fi
