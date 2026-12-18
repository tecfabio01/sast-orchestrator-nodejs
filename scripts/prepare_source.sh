#!/bin/bash
set -euo pipefail
umask 077
: "${TARGET_REPO_URL:?}" "${TARGET_REPO_BRANCH:?}" "${TARGET_REPO_COMMIT:?}"
: "${TARGET_REPO_USER:?}" "${TARGET_REPO_TOKEN:?}" "${SOURCE_DIR:?}" "${RESULT_DIR:?}"
[[ "$TARGET_REPO_COMMIT" =~ ^[0-9a-f]{40}$ ]]
python3 - <<'PYCODE'
import os,re
from urllib.parse import urlsplit
u=urlsplit(os.environ['TARGET_REPO_URL'])
if u.scheme!='https' or u.netloc!='github.com' or u.query or u.fragment or not re.fullmatch(r'/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',u.path) or any(p in ('.','..') for p in u.path.split('/')):
    raise SystemExit('URL GitHub invalida')
if u.path.split('/')[1].lower()!=os.environ['GITHUB_REPOSITORY_OWNER'].lower():
    raise SystemExit('Target fora da mesma organização')
PYCODE
git check-ref-format "refs/heads/$TARGET_REPO_BRANCH"
ASKPASS=$(mktemp)
trap 'rm -f -- "$ASKPASS"' EXIT
cat > "$ASKPASS" <<'EOF'
#!/bin/sh
case "$1" in
 *Username*) printf '%s\n' "$TARGET_REPO_USER";;
 *Password*) printf '%s\n' "$TARGET_REPO_TOKEN";;
 *) exit 1;;
esac
EOF
chmod 700 "$ASKPASS"
export GIT_ASKPASS="$ASKPASS" GIT_TERMINAL_PROMPT=0 GIT_LFS_SKIP_SMUDGE=1 LC_ALL=C
git init -q "$SOURCE_DIR"
git -C "$SOURCE_DIR" remote add origin "$TARGET_REPO_URL"
git -C "$SOURCE_DIR" -c credential.helper= -c http.followRedirects=false ls-remote --exit-code origin "refs/heads/$TARGET_REPO_BRANCH" >/dev/null
git -C "$SOURCE_DIR" -c credential.helper= -c http.followRedirects=false fetch --depth=1 --no-tags origin "$TARGET_REPO_COMMIT"
git -C "$SOURCE_DIR" checkout --detach -q "$TARGET_REPO_COMMIT"
[[ "$(git -C "$SOURCE_DIR" rev-parse HEAD)" == "$TARGET_REPO_COMMIT" ]]
git -C "$SOURCE_DIR" remote remove origin
unset TARGET_REPO_TOKEN TARGET_REPO_USER GIT_ASKPASS
python3 - <<'PYCODE'
import json,os
from pathlib import Path
from datetime import datetime,timezone
keys={'customer_id':'CUSTOMER_ID','assessment_id':'ASSESSMENT_ID','repository':'TARGET_REPO_URL','branch':'TARGET_REPO_BRANCH','commit':'TARGET_REPO_COMMIT','orchestrator':'GITHUB_REPOSITORY','orchestrator_commit':'GITHUB_SHA','run_id':'GITHUB_RUN_ID','run_attempt':'GITHUB_RUN_ATTEMPT'}
d={k:os.getenv(v) for k,v in keys.items()}
d.update(project_language='nodejs',runner='GitHub-hosted',collection_date=datetime.now(timezone.utc).isoformat())
(Path(os.environ['RESULT_DIR'])/'metadata.json').write_text(json.dumps(d,indent=2),encoding='utf-8')
PYCODE
