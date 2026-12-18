#!/usr/bin/env python3
"""Consolida evidências no JSON principal, preservando a saída nativa."""
import hashlib
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

os.umask(0o077)
root = Path(sys.argv[1]).resolve()
results = Path(sys.argv[2]).resolve()
context = int(os.getenv('EVIDENCE_CONTEXT_LINES', '15'))
limit = int(os.getenv('EVIDENCE_MAX_LINES', '100'))
MAX_BYTES = 5_000_000
MAX_CHARS = 50_000
if not 0 <= context <= 50 or not 1 <= limit <= 200:
    raise SystemExit('Limites de evidência inválidos.')


def sha(value):
    return hashlib.sha256(value).hexdigest()


def save(path, data):
    temp = path.with_suffix(path.suffix + '.tmp')
    temp.write_text(json.dumps(data, indent=2, ensure_ascii=True), encoding='utf-8')
    os.replace(temp, path)


def git(*args):
    return subprocess.check_output(['git', *args], cwd=root)


def collect():
    main = results / 'semgrep-results.json'
    original = results / 'semgrep-results-original.json'
    if not original.exists():
        with original.open('xb') as out:
            out.write(main.read_bytes())
    raw = original.read_bytes()
    data = json.loads(raw)
    findings = data['results']
    if not isinstance(findings, list):
        raise ValueError('Lista de findings inválida')
    meta = json.loads((results / 'metadata.json').read_text(encoding='utf-8'))
    commit = git('rev-parse', 'HEAD').decode().strip()
    if commit != meta['commit']:
        raise ValueError('Commit divergente')
    tracked = set()
    for entry in git('ls-files', '--stage', '-z').split(b'\0'):
        if entry:
            attr, name = entry.split(b'\t', 1)
            if attr.split()[0] in (b'100644', b'100755'):
                tracked.add(os.fsdecode(name))

    def evidence(f):
        rel = Path(f['path'])
        if rel.is_absolute():
            rel = rel.relative_to('/src') if rel.is_relative_to('/src') else rel.relative_to(root)
        if '..' in rel.parts or rel.as_posix() not in tracked:
            raise ValueError('Arquivo fora do escopo Git')
        p = root
        for part in rel.parts:
            p = p / part
            if p.is_symlink():
                raise ValueError('Link simbólico bloqueado')
        if not p.resolve(strict=True).is_relative_to(root) or not p.is_file() or p.stat().st_size > MAX_BYTES:
            raise ValueError('Arquivo inválido ou acima do limite')
        b = p.read_bytes()
        if b.startswith(b'version https://git-lfs.github.com/spec/v1'):
            raise ValueError('Objeto Git LFS não recuperado')
        lines = b.decode('utf-8', errors='replace').split('\n')
        lines = [line.removesuffix('\r') for line in lines]
        start, end = f['start'], f['end']
        a, z = int(start['line']), int(end['line'])
        if not 1 <= a <= z <= len(lines):
            raise ValueError('Intervalo de linhas inválido')
        last = min(z, a + limit - 1)
        matched = '\n'.join(lines[a-1:last])
        matched_truncated = last < z or len(matched) > MAX_CHARS
        matched = matched[:MAX_CHARS]
        if not matched.strip():
            raise ValueError('Trecho vazio')
        x, y = start.get('offset'), end.get('offset')
        exact, method = matched, 'line_range'
        exact_truncated = matched_truncated
        if type(x) is int and type(y) is int and 0 <= x < y <= len(b):
            candidate = b[x:y].decode('utf-8', errors='replace')
            if len(candidate) <= MAX_CHARS and not matched_truncated and candidate.strip():
                exact, method, exact_truncated = candidate, 'byte_offsets', False
            else:
                exact_truncated = True
        remaining = limit - (last-a+1)
        before = min(context, a-1, remaining//2)
        after = min(context, len(lines)-last, remaining-before)
        first, final = a-before, last+after
        numbered = []
        budget = MAX_CHARS
        for n in range(first, final+1):
            if budget <= 0:
                break
            line = lines[n-1][:budget]
            numbered.append({'line': n, 'code': line, 'vulnerable_line': a <= n <= z})
            budget -= len(line)+1
        block = '\n'.join(r['code'] for r in numbered)
        actual_end = numbered[-1]['line']
        repository = meta.get('repository') or ''
        url = (repository.removesuffix('.git') + '/blob/' + commit + '/' + quote(rel.as_posix(), safe='/') + f'#L{a}-L{z}') if repository.startswith('https://github.com/') else None
        return dict(status='collected', file=rel.as_posix(), commit=commit,
                    start_line=a, end_line=z, start_column=start.get('col'), end_column=end.get('col'),
                    extraction_method=method, matched_code=matched, exact_code=exact,
                    matched_code_truncated=matched_truncated, exact_code_truncated=exact_truncated,
                    context_start=first, context_end=actual_end, context_code=block,
                    context_truncated=first>max(1,a-context) or actual_end<min(len(lines),z+context) or any(r['code'] != lines[r['line']-1] for r in numbered),
                    numbered_lines=numbered, formatted_code='\n'.join(f"{r['line']:05d} {'>>' if r['vulnerable_line'] else '  '} | {r['code']}" for r in numbered),
                    file_sha256=sha(b), evidence_sha256=sha(block.encode()), source_url=url)

    failures = []
    for i, f in enumerate(findings, 1):
        extra = f.setdefault('extra', {})
        fid = sha(json.dumps([commit, f.get('check_id'), f.get('path'), f.get('start'), f.get('end')], sort_keys=True).encode())[:24]
        extra.update(finding_id=fid, finding_number=i)
        try:
            ev = evidence(f)
            extra.update(scanner_original_lines=extra.get('lines'), lines=ev['matched_code'], evidence=ev,
                         evidence_status='collected', evidence_source='local_source_file')
        except (OSError, ValueError, KeyError, TypeError) as exc:
            extra.update(evidence_status='unavailable', evidence={'status':'unavailable','reason':str(exc)})
            failures.append(dict(finding_id=fid, rule_id=f.get('check_id'), file=f.get('path'), reason=str(exc)))
    total = len(findings)
    n = total-len(failures)
    summary = dict(orchestrator_version='1.1.4', status='INCOMPLETE' if failures else 'COMPLETED',
                   collection_date=datetime.now(timezone.utc).isoformat(), commit=commit,
                   total_findings=total, evidence_collected=n, evidence_unavailable=len(failures),
                   evidence_coverage_percent=round(100*n/total,2) if total else None,
                   context_lines=context, original_result_sha256=sha(raw))
    data['evidence_summary'] = summary
    save(main, data)
    save(results/'evidence-status.json', dict(summary, unavailable_findings=failures))
    print(f'Findings: {total} | Evidências: {n} | Indisponíveis: {len(failures)}')
    return 2 if failures else 0


if __name__ == '__main__':
    try:
        sys.exit(collect())
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as exc:
        save(results/'evidence-status.json', {'status':'FAILED','reason':str(exc)})
        print('::error::Falha na consolidação de evidências.')
        sys.exit(2)
