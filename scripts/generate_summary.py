import json,os,sys
from collections import Counter
from pathlib import Path
p=Path(sys.argv[1]); outcome=os.getenv('SCAN_OUTCOME','unknown')
def load(name): return json.loads((p/name).read_text(encoding='utf-8'))
def save(d):
    try: a=load('rules-execution.json')
    except (OSError,ValueError): a={}
    d.update(configured_rules=a.get('configured_rules'),individually_verified_rules=a.get('verified_rules'),
        unverified_rules=a.get('unverified_rules'),rules_audit_status=a.get('status','UNAVAILABLE'),
        bulk_count_divergences=a.get('bulk_count_divergences'),rules_audit_step_outcome=os.getenv('AUDIT_OUTCOME'))
    if d.get('status')=='COMPLETED' and (a.get('status')!='VERIFIED_500' or os.getenv('AUDIT_OUTCOME')!='success'):
        d['status']='RULE_AUDIT_INCOMPLETE'
    (p/'summary.json').write_text(json.dumps(d,indent=2,ensure_ascii=False),encoding='utf-8')
try:
    d=load('semgrep-results.json'); inv=load('inventory.json'); findings=d['results']
    if not isinstance(findings,list): raise ValueError('JSON invalido')
except (OSError,ValueError,KeyError,TypeError) as e:
    save(dict(status='INCOMPLETE',total_findings=None,report_valid=False,scanner_step_outcome=outcome,error=str(e)))
    sys.exit(1)
def norm(s):
    q=Path(s)
    if q.is_absolute():
        try: q=q.relative_to('/src')
        except ValueError: return None
    return q.as_posix()
def values(v): return [v] if isinstance(v,str) else v if isinstance(v,list) else []
severity=Counter(); rules=Counter(); files=Counter(); cwe=Counter(); owasp=Counter()
for f in findings:
    e=f.get('extra',{}); m=e.get('metadata',{})
    severity[e.get('severity','UNKNOWN')]+=1; rules[f.get('check_id','UNKNOWN')]+=1; files[f.get('path','UNKNOWN')]+=1
    cwe.update(values(m.get('cwe'))); owasp.update(values(m.get('owasp')))
scanned=d.get('paths',{}).get('scanned',[]); available=set(inv['source_file_list']); covered={norm(s) for s in scanned if isinstance(s,str)} & available; errors=d.get('errors',[])
status='INCOMPLETE_OR_NONZERO_EXIT' if outcome!='success' else 'COMPLETED_WITH_ERRORS' if errors else 'COMPLETED'
s=dict(status=status,report_valid=True,engine='Semgrep Community Edition',project_language='nodejs',version=d.get('version'),total_findings=len(findings),total_errors=len(errors),affected_files=len(files),total_scanned_files=len(scanned),source_files_available=len(available),source_files_scanned=len(covered),estimated_source_file_coverage_percent=round(100*len(covered)/len(available),2) if available else None,source_physical_lines=inv.get('source_physical_lines'),files_by_language=inv.get('files_by_language'),lines_by_language=inv.get('lines_by_language'),findings_by_severity=dict(severity),findings_by_rule=dict(rules),findings_by_file=dict(files),findings_by_cwe=dict(cwe),findings_by_owasp=dict(owasp),excluded_files_count=len(inv.get('excluded_files',[])),submodules=inv.get('submodules'),git_lfs_pointers=inv.get('git_lfs_pointers'),scanner_step_outcome=outcome)
e=d.get('evidence_summary', {})
requested=os.getenv('EXTRACT_EVIDENCE','false')=='true'
s.update(orchestrator_version='2.0.0', evidence_requested=requested,
         evidence_status=e.get('status','UNAVAILABLE') if requested else 'NOT_REQUESTED',
         evidence_collected=e.get('evidence_collected'), evidence_unavailable=e.get('evidence_unavailable'),
         evidence_coverage_percent=e.get('evidence_coverage_percent'),
         evidence_step_outcome=os.getenv('EVIDENCE_OUTCOME'),
         evidence_validation_outcome=os.getenv('EVIDENCE_VALIDATION_OUTCOME'))
if status=='COMPLETED' and requested and (e.get('status')!='COMPLETED' or os.getenv('EVIDENCE_OUTCOME')!='success' or os.getenv('EVIDENCE_VALIDATION_OUTCOME')!='success'):
    s['status']='EVIDENCE_INCOMPLETE'
save(s)
(p/'summary.txt').write_text('\n'.join(f'{k}: {v}' for k,v in s.items()),encoding='utf-8')
print('Achados:',len(findings),'| Status:',status)

if s['status']!='COMPLETED': sys.exit(2)
