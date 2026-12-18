#!/bin/bash
set -euo pipefail
umask 077
: "${SOURCE_DIR:?}" "${RESULT_DIR:?}"
MODE=${1:?init or run}
[[ "$MODE" == init || "$MODE" == run ]]
NAME="sast-rule-audit-${GITHUB_RUN_ID:-$$}-${GITHUB_RUN_ATTEMPT:-1}"
trap 'docker rm -f "$NAME" >/dev/null 2>&1 || true' EXIT
trap 'exit 143' TERM
trap 'exit 130' INT
IMAGE=semgrep/semgrep:1.188.0
# Use exact image ID recorded by the bulk scan, not a second mutable tag pull.
if [[ -s "$RESULT_DIR/image-id.txt" ]]; then IMAGE=$(cat "$RESULT_DIR/image-id.txt"); fi
LIMIT=${AUDIT_TIMEOUT_MINUTES:-180}
timeout --signal=TERM --kill-after=20s "$((LIMIT+2))m" docker run --rm --name "$NAME" \
  --user "$(id -u):$(id -g)" --network none --cap-drop ALL --security-opt no-new-privileges \
  -e HOME=/tmp -e XDG_CACHE_HOME=/tmp/.cache -e XDG_CONFIG_HOME=/tmp/.config \
  -e SEMGREP_SEND_METRICS=off -e SEMGREP_SRC_DIRECTORY=/src -e GIT_OPTIONAL_LOCKS=0 \
  -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0=/src \
  -e AUDIT_TIMEOUT_MINUTES -e AUDIT_RULE_TIMEOUT_SECONDS -e AUDIT_JOBS \
  -v "$SOURCE_DIR:/src:ro" -v "$(realpath rules):/rules:ro" \
  -v "$(realpath scripts):/audit:ro" -v "$RESULT_DIR:/results:rw" -w /src \
  --entrypoint python3 "$IMAGE" /audit/audit_rules.py "$MODE"
