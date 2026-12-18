#!/usr/bin/env python3
"""Audit individual rule invocations; never infer execution from finding count."""
import collections
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import subprocess
import signal
import sys
import tempfile
import time
from datetime import datetime, timezone
import yaml

RULES = Path('/rules/nodejs-security.yml')
OUT = Path('/results')
EXPECTED = 500
EXTS = {'.js','.jsx','.mjs','.cjs','.ts','.tsx','.mts','.cts'}
PASS = {'EXECUTED_WITH_FINDINGS', 'EXECUTED_NO_FINDINGS'}
OPTIONS = ['--oss-only','--metrics=off','--disable-version-check','--disable-nosem',
           '--strict','--no-rewrite-rule-ids','--optimizations=none','--jobs=1',
           '--max-target-bytes=5000000','--exclude=node_modules','--exclude=.next','--exclude=coverage']

def now():
    return datetime.now(timezone.utc).isoformat()

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def write_json(path, payload):
    tmp = path.with_suffix('.tmp')
    tmp.write_text(json.dumps(payload, ensure_ascii=True, indent=2)+'\n')
    tmp.replace(path)

def eligible(paths):
    return {str(Path(x)) for x in paths if isinstance(x,str) and Path(x).suffix.lower() in EXTS}

def evaluate(report, rule_id, code, expected_files):
    if not isinstance(report,dict) or not isinstance(report.get('results'),list):
        return 'INVALID_JSON', 0, 0, None
    errors = report.get('errors',[])
    skipped = report.get('skipped_rules',[])
    files = eligible(report.get('paths',{}).get('scanned',[]))
    hits = report['results']
    if code or errors or skipped:
        return 'ENGINE_ERROR_OR_SKIP', len(hits), len(files), len(errors)
    if any(x.get('check_id') != rule_id for x in hits):
        return 'UNEXPECTED_RULE_ID',len(hits),len(files),len(errors)
    if not files:
        return 'NO_ELIGIBLE_FILES',len(hits),0,len(errors)
    if files != expected_files:
        return 'TARGET_SCOPE_DIVERGENCE',len(hits),len(files),len(errors)
    return ('EXECUTED_WITH_FINDINGS' if hits else 'EXECUTED_NO_FINDINGS'),len(hits),len(files),len(errors)

def run_one(rule, config_dir, expected_files, deadline, per_rule):
    ident = rule['id']
    if time.monotonic() >= deadline:
        return {'id':ident,'status':'NOT_EXECUTED_TOTAL_TIMEOUT'}
    config = config_dir / (ident+'.yml')
    config.write_text(yaml.safe_dump({'rules':[rule]},sort_keys=False,allow_unicode=True))
    # Keep independent settings/cache paths for concurrent scanner processes.
    home=config_dir / (ident+'-home'); home.mkdir()
    env={**os.environ,'HOME':str(home),'XDG_CACHE_HOME':str(home/'.cache'),'XDG_CONFIG_HOME':str(home/'.config')}
    start=now(); t=time.monotonic()
    result={'id':ident,'started_at':start,'config_sha256':sha(config.read_bytes())}
    try:
        remaining=max(0.1,min(per_rule,deadline-time.monotonic()))
        with subprocess.Popen(['semgrep','scan','--config',str(config),'--json',*OPTIONS,'.'],
            cwd='/src',env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True) as proc:
            try: stdout,stderr=proc.communicate(timeout=remaining)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.communicate()
                raise
        result['exit_code']=proc.returncode
        try: report=json.loads(stdout)
        except ValueError: report=None
        status,n,f,e=evaluate(report,ident,proc.returncode,expected_files)
        result.update(status=status,findings=n,eligible_files_scanned=f,errors=e,
                      output_sha256=sha(stdout),stderr_sha256=sha(stderr),
                      engine_version=report.get('version') if isinstance(report,dict) else None)
    except subprocess.TimeoutExpired:
        result.update(status='RULE_TIMEOUT',exit_code=124)
    except Exception as e:
        result.update(status='AUDIT_ERROR',error_type=type(e).__name__)
    result.update(ended_at=now(),duration_seconds=round(time.monotonic()-t,3))
    return result

def main():
    os.umask(0o077)
    raw=RULES.read_bytes(); rules=yaml.safe_load(raw)['rules']
    ids=[r['id'] for r in rules]
    if len(ids)!=EXPECTED or len(set(ids))!=EXPECTED:
        raise SystemExit('Expected exactly 500 unique rules')
    if any(not r['id'].replace('-','').replace('_','').isalnum() for r in rules):
        raise SystemExit('Unsafe rule ID')
    base={'expected_rules':EXPECTED,'configured_rules':len(ids),'rules_sha256':sha(raw),
          'audit_method':'one isolated scan invocation per rule, same source, no optimizations',
          'commit':subprocess.check_output(['git','rev-parse','HEAD'],cwd='/src',text=True).strip(),
          'created_at':now()}
    pending={i:{'id':i,'status':'NOT_EXECUTED'} for i in ids}
    log=OUT/'rules-execution.log'
    def checkpoint():
        counts=collections.Counter(x['status'] for x in pending.values())
        verified=sum(counts[s] for s in PASS)
        divergent=sum(x.get('bulk_count_divergence',False) for x in pending.values())
        invoked=sum('started_at' in x for x in pending.values())
        doc={**base,'invoked_rules':invoked,'verified_rules':verified,'unverified_rules':EXPECTED-verified,
             'bulk_count_divergences':divergent,'status_counts':dict(counts),
             'status':'VERIFIED_500' if verified==EXPECTED and not divergent else 'INCOMPLETE',
             'updated_at':now(),'rules':list(pending.values())}
        write_json(OUT/'rules-execution.json',doc)
        return doc
    # Initial manifest exists even before actual customer scans start.
    if sys.argv[1]=='init':
        (OUT/'rules-manifest.json').write_text(json.dumps({**base,'ids':ids},indent=2)+'\n')
        log.write_text(f'{now()} CONFIGURED={len(ids)} VERIFIED=0 SHA256={base["rules_sha256"]}\n')
        checkpoint(); return
    manifest=json.loads((OUT/'rules-manifest.json').read_text())
    if manifest['rules_sha256']!=base['rules_sha256'] or manifest['commit']!=base['commit']:
        raise SystemExit('Rules/source changed after initialization')
    bulk=json.loads((OUT/'semgrep-results.json').read_text())
    expected_files=eligible(bulk.get('paths',{}).get('scanned',[]))
    if not expected_files:
        with log.open('a') as f: f.write(f'{now()} NO_ELIGIBLE_FILES_IN_BULK\n')
        checkpoint(); raise SystemExit(2)
    matches=collections.Counter(x['check_id'] for x in bulk['results'])
    if set(matches)-set(ids):
        raise SystemExit('Unexpected rule ID in bulk scan')
    total=int(os.getenv('AUDIT_TIMEOUT_MINUTES','180'))
    per_rule=int(os.getenv('AUDIT_RULE_TIMEOUT_SECONDS','120'))
    workers=int(os.getenv('AUDIT_JOBS','2'))
    deadline=time.monotonic()+total*60
    with tempfile.TemporaryDirectory(prefix='sast-rule-') as td, log.open('a',buffering=1) as f:
        f.write(f'{now()} START individual_scans={EXPECTED} eligible_files={len(expected_files)}\n')
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            futures=[pool.submit(run_one,r,Path(td),expected_files,deadline,per_rule) for r in rules]
            for n, future in enumerate(concurrent.futures.as_completed(futures),1):
                item=future.result()
                item['bulk_findings']=matches[item['id']]
                item['bulk_count_divergence']=item['status'] in PASS and item.get('findings')!=matches[item['id']]
                pending[item['id']]=item
                f.write(f'{now()} {item["id"]} {item["status"]} files={item.get("eligible_files_scanned","-")} findings={item.get("findings","-")} bulk={item["bulk_findings"]} divergence={item["bulk_count_divergence"]} exit={item.get("exit_code","-")} duration_seconds={item.get("duration_seconds","-")}\n')
                checkpoint()
                if n%25==0 or n==EXPECTED: print(f'Auditoria individual: {n}/{EXPECTED}',flush=True)
        doc=checkpoint()
        f.write(f'{now()} FINAL status={doc["status"]} configured={EXPECTED} invoked={doc["invoked_rules"]} verified={doc["verified_rules"]} unverified={doc["unverified_rules"]} divergences={doc["bulk_count_divergences"]}\n')
    print(f'Audit: {doc["status"]} - verified {doc["verified_rules"]}/{EXPECTED}')
    if doc['status']!='VERIFIED_500': raise SystemExit(2)

if __name__=='__main__':
    main()
