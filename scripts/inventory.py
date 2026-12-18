import json, os, subprocess, sys
from pathlib import Path
from collections import Counter
root=Path(sys.argv[1]).resolve(); output=Path(sys.argv[2])
langs={'.js':'JavaScript','.mjs':'JavaScript','.cjs':'JavaScript','.jsx':'JavaScript JSX','.ts':'TypeScript','.mts':'TypeScript','.cts':'TypeScript','.tsx':'TypeScript JSX'}
exclude={'node_modules','.next','coverage'}
manifests={'package.json','package-lock.json','npm-shrinkwrap.json','yarn.lock','pnpm-lock.yaml'}
configs={'tsconfig.json','jsconfig.json','Dockerfile','docker-compose.yml','compose.yml','.npmrc'}
d={k:[] for k in ['source_file_list','dependency_manifests','configuration_files','package_inventory','excluded_files','submodules','git_lfs_pointers','unavailable_files']}
counts=Counter(); lines=Counter(); extensions=Counter(); total=0; tracked=0
for entry in subprocess.check_output(['git','ls-files','--stage','-z'],cwd=root).split(b'\0'):
    if not entry: continue
    meta,name=entry.split(b'\t',1); mode=meta.split()[0]; name=os.fsdecode(name); p=root/name
    if mode==b'160000': d['submodules'].append(name); continue
    tracked+=1
    try:
        if mode not in (b'100644',b'100755') or not p.resolve(strict=True).is_relative_to(root) or not p.is_file():
            d['unavailable_files'].append(name); continue
        size=p.stat().st_size; total+=size; extensions[p.suffix.lower() or '[none]']+=1
        with p.open('rb') as f: header=f.read(128)
        if header.startswith(b'version https://git-lfs.github.com/spec/v1'):
            d['git_lfs_pointers'].append(name); continue
        if exclude.intersection(Path(name).parts): d['excluded_files'].append(name); continue
        if p.name in manifests: d['dependency_manifests'].append(name)
        if p.name in configs: d['configuration_files'].append(name)
        if p.name=='package.json' and size<=2_000_000:
            try:
                pkg=json.loads(p.read_text(encoding='utf-8'))
                d['package_inventory'].append({'file':name,**{k:pkg.get(k) for k in ('name','version','dependencies','devDependencies')}})
            except (ValueError,OSError,AttributeError): d['unavailable_files'].append(name)
        lang=langs.get(p.suffix.lower())
        if lang:
            with p.open('rb') as f: lines[lang]+=sum(1 for _ in f)
            counts[lang]+=1; d['source_file_list'].append(name)
    except OSError: d['unavailable_files'].append(name)
d.update(project_language='nodejs',tracked_files=tracked,repository_bytes=total,source_files_count=len(d['source_file_list']),source_physical_lines=sum(lines.values()),files_by_language=dict(counts),lines_by_language=dict(lines),extensions=dict(extensions))
output.write_text(json.dumps(d,indent=2,ensure_ascii=False),encoding='utf-8')
print('Arquivos versionados:',tracked,'| JS/TS:',sum(counts.values()),'| Linhas:',sum(lines.values()))
