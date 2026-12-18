#!/bin/bash
set -euo pipefail
umask 077
: "${SOURCE_DIR:?}" "${RESULT_DIR:?}"
IMAGE=semgrep/semgrep:1.188.0
RULES_DIR=$(realpath rules)
test -s "$RULES_DIR/nodejs-security.yml"
NAME="sast-nodejs-${GITHUB_RUN_ID:-$$}-${GITHUB_RUN_ATTEMPT:-1}"
LIMIT=${SCAN_TIMEOUT_MINUTES:-90}; JOBS=${SCAN_JOBS:-2}
[[ "$LIMIT" =~ ^[1-9][0-9]?$ ]] && (( LIMIT <= 95 ))
[[ "$JOBS" =~ ^[12]$ ]]
MONITOR=''
VALIDATION_DIR=''
VALIDATION_NAME="${NAME}-validation"
cleanup(){
  if [[ -n "$MONITOR" ]]; then kill "$MONITOR" 2>/dev/null || true; wait "$MONITOR" 2>/dev/null || true; fi
  docker rm -f "$NAME" "$VALIDATION_NAME" >/dev/null 2>&1 || true
  if [[ -n "$VALIDATION_DIR" ]]; then rm -rf -- "$VALIDATION_DIR"; fi
}
trap cleanup EXIT
trap 'exit 143' TERM
trap 'exit 130' INT
docker pull "$IMAGE"
docker image inspect --format '{{.Id}}' "$IMAGE" > "$RESULT_DIR/image-id.txt"
IMAGE=$(cat "$RESULT_DIR/image-id.txt")
docker image inspect --format '{{json .RepoDigests}}' "$IMAGE" > "$RESULT_DIR/image-digests.json"
BASE_COMMON=(--user "$(id -u):$(id -g)" --network none --cap-drop ALL --security-opt no-new-privileges
  -e HOME=/tmp -e XDG_CACHE_HOME=/tmp/.cache -e XDG_CONFIG_HOME=/tmp/.config
  -e SEMGREP_SEND_METRICS=off)
COMMON=("${BASE_COMMON[@]}" -e SEMGREP_SRC_DIRECTORY=/src -e GIT_OPTIONAL_LOCKS=0
  -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0=/src
  -v "$SOURCE_DIR:/src:ro" -v "$RULES_DIR:/rules:ro" -v "$RESULT_DIR:/results:rw" -w /src)
docker run --rm "${BASE_COMMON[@]}" --entrypoint semgrep "$IMAGE" --version > "$RESULT_DIR/semgrep-version.txt"
(cd "$RULES_DIR"; sha256sum nodejs-security.yml) > "$RESULT_DIR/rules-sha256.txt"
docker run --rm "${COMMON[@]}" --entrypoint /bin/sh "$IMAGE" -c 'set -eu; git rev-parse HEAD; test -r /rules/nodejs-security.yml; touch /results/.test; rm /results/.test'
bash scripts/run_rule_audit.sh init
# Validacao offline: nao usa --validate nem monta o codigo do cliente.
VALIDATION_DIR=$(mktemp -d)
cat > "$VALIDATION_DIR/validation.js" <<'JS'
const crypto = require("node:crypto");
function validationExample(value) {
  return crypto.createHash("sha256").update(String(value)).digest("hex");
}
validationExample("validation");
JS
cat > "$VALIDATION_DIR/validation.ts" <<'TS'
interface ValidationData { name: string; enabled: boolean; }
function validateData(data: ValidationData): string { return data.name; }
validateData({name: "validation", enabled: true});
TS
echo "Validacao offline das regras (JS e TS sinteticos)."
VALIDATION_STATUS=0
timeout --signal=TERM --kill-after=30s 5m docker run --rm --name "$VALIDATION_NAME" \
  "${BASE_COMMON[@]}" -v "$RULES_DIR:/rules:ro" \
  -v "$VALIDATION_DIR:/validation:ro" -v "$RESULT_DIR:/results:rw" \
  -w /validation --entrypoint semgrep "$IMAGE" scan \
  --config=/rules/nodejs-security.yml --oss-only --metrics=off \
  --disable-version-check --no-rewrite-rule-ids --strict --no-git-ignore --jobs=1 \
  --json-output=/results/rules-validation.json /validation \
  > "$RESULT_DIR/rules-validation.log" 2>&1 || VALIDATION_STATUS=$?
docker rm -f "$VALIDATION_NAME" >/dev/null 2>&1 || true
rm -rf -- "$VALIDATION_DIR"; VALIDATION_DIR=''
cat "$RESULT_DIR/rules-validation.log"
if [[ "$VALIDATION_STATUS" -eq 0 ]]; then
  python3 - "$RESULT_DIR/rules-validation.json" <<'PYVALID' || VALIDATION_STATUS=$?
import json, sys
from pathlib import Path
try:
    d=json.loads(Path(sys.argv[1]).read_text())
    if not isinstance(d, dict) or not isinstance(d.get('results'), list):
        raise ValueError('JSON de validacao invalido')
    if d.get('errors'):
        raise ValueError(json.dumps(d['errors'], ensure_ascii=False))
    scanned={Path(p).name for p in d.get('paths',{}).get('scanned',[]) if isinstance(p,str)}
    if not {'validation.js','validation.ts'} <= scanned:
        raise ValueError('Arquivos sinteticos nao processados: '+str(scanned))
    print('Validacao preliminar concluida; JS e TS processados.')
except (OSError, ValueError, AttributeError) as e:
    print(str(e)); sys.exit(2)
PYVALID
fi
if [[ "$VALIDATION_STATUS" -ne 0 ]]; then
  python3 - "$RESULT_DIR/scan-status.json" "$VALIDATION_STATUS" <<'PYSTATUS'
import json, sys
from pathlib import Path
Path(sys.argv[1]).write_text(json.dumps(dict(status='VALIDATION_FAILED',phase='offline_rules_validation',exit_code=int(sys.argv[2]),json_valid=False,scan_started=False,network_isolated=True),indent=2))
PYSTATUS
  echo "::error::Falha na validacao offline (codigo $VALIDATION_STATUS)."
  exit "$VALIDATION_STATUS"
fi

(
  while true; do
    date -u; uptime; free -m; df -h /
    docker stats --no-stream --format 'CPU={{.CPUPerc}} RAM={{.MemUsage}} PIDs={{.PIDs}}' "$NAME" 2>/dev/null || true
    sleep 60
  done
) > >(tee "$RESULT_DIR/resource-monitor.log") 2>&1 &
MONITOR=$!
export SCAN_START=$(date -u +%FT%TZ)
CMD=(docker run --name "$NAME" "${COMMON[@]}" --entrypoint semgrep "$IMAGE" scan
 --config=/rules/nodejs-security.yml --oss-only --metrics=off --disable-version-check --disable-nosem --strict --dataflow-traces --no-rewrite-rule-ids --optimizations=none
 --jobs="$JOBS" --max-target-bytes=5000000 --exclude=node_modules --exclude=.next --exclude=coverage
 --json-output=/results/semgrep-results.json --sarif-output=/results/semgrep-results.sarif --text-output=/results/semgrep-results.txt .)
SCAN_STATUS=0
if [[ "${LIVE_SCAN_LOG:-false}" == true ]]; then
  set +e
  timeout --signal=TERM --kill-after=30s "${LIMIT}m" "${CMD[@]}" 2>&1 | tee "$RESULT_DIR/scan.log"
  CODES=("${PIPESTATUS[@]}"); set -e
  SCAN_STATUS=${CODES[0]}; if [[ "$SCAN_STATUS" == 0 ]]; then SCAN_STATUS=${CODES[1]}; fi
else
  timeout --signal=TERM --kill-after=30s "${LIMIT}m" "${CMD[@]}" > "$RESULT_DIR/scan.log" 2>&1 || SCAN_STATUS=$?
fi
kill "$MONITOR" 2>/dev/null || true; wait "$MONITOR" 2>/dev/null || true; MONITOR=''
if [[ "$(docker inspect --format '{{.State.Running}}' "$NAME" 2>/dev/null || true)" == true ]]; then docker stop -t 10 "$NAME" >/dev/null || true; fi
docker inspect --format '{{json .State}}' "$NAME" > "$RESULT_DIR/container-state.json" 2>/dev/null || rm -f "$RESULT_DIR/container-state.json"
export SCAN_STATUS SCAN_END=$(date -u +%FT%TZ)
python3 - <<'PYCODE'
import json,os
from pathlib import Path
from datetime import datetime
p=Path(os.environ['RESULT_DIR'])
def load(name):
    try: return json.loads((p/name).read_text())
    except (OSError,ValueError): return {}
d=load('semgrep-results.json'); s=load('container-state.json'); code=int(os.environ['SCAN_STATUS'])
a=os.environ['SCAN_START']; b=os.environ['SCAN_END']
status=dict(engine='Semgrep Community Edition',project_language='nodejs',network_isolated=True,exit_code=code,scan_start=a,scan_end=b,duration_minutes=round((datetime.fromisoformat(b)-datetime.fromisoformat(a)).total_seconds()/60,2),json_valid=isinstance(d,dict) and isinstance(d.get('results'),list),oom_killed=s.get('OOMKilled'),container_exit_code=s.get('ExitCode'),timeout=code==124)
sarif=load('semgrep-results.sarif')
status.update(orchestrator_version='2.0.0',phase='sast_scan',scan_started=True,rules_validation='PASSED',sarif_valid=isinstance(sarif,dict) and isinstance(sarif.get('runs'),list),total_errors=len(d.get('errors',[])) if status['json_valid'] else None)
status['status']='SCAN_FAILED' if code else 'INVALID_REPORT' if not (status['json_valid'] and status['sarif_valid']) else 'COMPLETED_WITH_ERRORS' if status['total_errors'] else 'COMPLETED'
(p/'scan-status.json').write_text(json.dumps(status,indent=2)); print(json.dumps(status,indent=2))
if code: raise SystemExit(code)
if status['status'] != 'COMPLETED': raise SystemExit(2)
PYCODE
test -s "$RESULT_DIR/semgrep-results.sarif"
