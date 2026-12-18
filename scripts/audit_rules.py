#!/usr/bin/env python3
"""
Audit individual rule invocations;
never infer execution from finding count.
"""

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
import re


# ==================================================
# CONFIGURACAO DA AUDITORIA
# ==================================================

RULES = Path('/rules/nodejs-security.yml')
OUT = Path('/results')

EXPECTED = 500

EXTS = {
    '.js',
    '.jsx',
    '.mjs',
    '.cjs',
    '.ts',
    '.tsx',
    '.mts',
    '.cts'
}

PASS = {
    'EXECUTED_WITH_FINDINGS',
    'EXECUTED_NO_FINDINGS'
}

OPTIONS = [
    '--oss-only',
    '--metrics=off',
    '--disable-version-check',
    '--disable-nosem',
    '--strict',
    '--no-rewrite-rule-ids',
    '--optimizations=none',
    '--jobs=1',
    '--max-target-bytes=5000000',
    '--exclude=node_modules',
    '--exclude=.next',
    '--exclude=coverage'
]


# ==================================================
# LEITURA DO CATALOGO DE REGRAS SEM PYYAML
# ==================================================

def split_rule_catalog(raw):
    """
    Le o formato padronizado do catalogo:

    rules:
    - id: identificador-da-regra

    Preserva o bloco YAML original.
    A validacao da sintaxe completa fica a cargo
    do Semgrep.
    """

    text = raw.decode('utf-8')

    blocks = []
    current = None
    header = False

    for lineno, line in enumerate(
        text.splitlines(keepends=True), 1
    ):

        stripped = line.rstrip('\r\n')

        if not header:

            if stripped == 'rules:':
                header = True

            elif stripped and not stripped.startswith('#'):
                raise ValueError(
                    f'Unsupported rules header at line {lineno}'
                )

            continue

        m = re.fullmatch(
            r'- id: ([A-Za-z0-9_-]+)[ \t]*',
            stripped
        )

        if m:

            current = {
                'id': m.group(1),
                'block': [line]
            }

            blocks.append(current)

        elif not stripped.strip() or stripped.startswith('#'):

            if current is not None:
                current['block'].append(line)

        elif current is not None and line.startswith(' '):

            current['block'].append(line)

        else:

            raise ValueError(
                f'Unsupported rules layout at line {lineno}'
            )

    if (
        not header
        or len(blocks) != EXPECTED
        or len({r['id'] for r in blocks}) != EXPECTED
    ):

        raise ValueError(
            f'Expected exactly {EXPECTED} unique canonical rules; '
            f'found {len(blocks)}'
        )

    return [
        {
            'id': r['id'],
            'yaml': 'rules:\n' + ''.join(r['block'])
        }
        for r in blocks
    ]


# ==================================================
# FUNCOES AUXILIARES
# ==================================================

def now():

    return datetime.now(timezone.utc).isoformat()


def sha(raw):

    return hashlib.sha256(raw).hexdigest()


def write_json(path, payload):

    tmp = path.with_suffix('.tmp')

    tmp.write_text(
        json.dumps(
            payload,
            ensure_ascii=True,
            indent=2
        ) + '\n'
    )

    tmp.replace(path)


# ==================================================
# IDENTIFICACAO DOS ARQUIVOS ELEGIVEIS
# ==================================================

def eligible(paths):

    return {
        str(Path(x))
        for x in paths
        if isinstance(x, str)
        and Path(x).suffix.lower() in EXTS
    }


# ==================================================
# VALIDACAO DO RESULTADO INDIVIDUAL
# ==================================================

def evaluate(report, rule_id, code, expected_files):

    if (
        not isinstance(report, dict)
        or not isinstance(report.get('results'), list)
    ):

        return 'INVALID_JSON', 0, 0, None

    errors = report.get('errors', [])
    skipped = report.get('skipped_rules', [])

    files = eligible(
        report.get('paths', {}).get('scanned', [])
    )

    hits = report['results']

    if code or errors or skipped:

        return (
            'ENGINE_ERROR_OR_SKIP',
            len(hits),
            len(files),
            len(errors)
        )

    if any(
        x.get('check_id') != rule_id
        for x in hits
    ):

        return (
            'UNEXPECTED_RULE_ID',
            len(hits),
            len(files),
            len(errors)
        )

    if not files:

        return (
            'NO_ELIGIBLE_FILES',
            len(hits),
            0,
            len(errors)
        )

    if files != expected_files:

        return (
            'TARGET_SCOPE_DIVERGENCE',
            len(hits),
            len(files),
            len(errors)
        )

    return (
        'EXECUTED_WITH_FINDINGS'
        if hits
        else 'EXECUTED_NO_FINDINGS',
        len(hits),
        len(files),
        len(errors)
    )


# ==================================================
# EXECUCAO INDIVIDUAL DE CADA REGRA
# ==================================================

def run_one(
    rule,
    config_dir,
    expected_files,
    deadline,
    per_rule
):

    ident = rule['id']

    if time.monotonic() >= deadline:

        return {
            'id': ident,
            'status': 'NOT_EXECUTED_TOTAL_TIMEOUT'
        }

    # Cria o YAML temporario da regra sem PyYAML.

    config = config_dir / (ident + '.yml')

    config.write_bytes(
        rule['yaml'].encode('utf-8')
    )

    # Isolamento das configuracoes e caches
    # de processos simultaneos.

    home = config_dir / (ident + '-home')

    home.mkdir()

    env = {
        **os.environ,
        'HOME': str(home),
        'XDG_CACHE_HOME': str(home / '.cache'),
        'XDG_CONFIG_HOME': str(home / '.config')
    }

    start = now()
    t = time.monotonic()

    result = {
        'id': ident,
        'started_at': start,
        'config_sha256': sha(config.read_bytes())
    }

    try:

        remaining = max(
            0.1,
            min(
                per_rule,
                deadline - time.monotonic()
            )
        )

        with subprocess.Popen(
            [
                'semgrep',
                'scan',
                '--config',
                str(config),
                '--json',
                *OPTIONS,
                '.'
            ],
            cwd='/src',
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True

        ) as proc:

            try:

                stdout, stderr = proc.communicate(
                    timeout=remaining
                )

            except subprocess.TimeoutExpired:

                os.killpg(
                    proc.pid,
                    signal.SIGKILL
                )

                proc.communicate()

                raise

        result['exit_code'] = proc.returncode

        try:

            report = json.loads(stdout)

        except ValueError:

            report = None

        status, n, f, e = evaluate(
            report,
            ident,
            proc.returncode,
            expected_files
        )

        result.update(
            status=status,
            findings=n,
            eligible_files_scanned=f,
            errors=e,
            output_sha256=sha(stdout),
            stderr_sha256=sha(stderr),
            engine_version=(
                report.get('version')
                if isinstance(report, dict)
                else None
            )
        )

    except subprocess.TimeoutExpired:

        result.update(
            status='RULE_TIMEOUT',
            exit_code=124
        )

    except Exception as e:

        result.update(
            status='AUDIT_ERROR',
            error_type=type(e).__name__
        )

    result.update(
        ended_at=now(),
        duration_seconds=round(
            time.monotonic() - t,
            3
        )
    )

    return result


# ==================================================
# PROCESSO PRINCIPAL
# ==================================================

def main():

    os.umask(0o077)

    # Leitura das 500 regras sem bibliotecas externas.

    raw = RULES.read_bytes()

    rules = split_rule_catalog(raw)

    ids = [
        r['id']
        for r in rules
    ]

    # Verifica quantidade e unicidade das regras.

    if (
        len(ids) != EXPECTED
        or len(set(ids)) != EXPECTED
    ):

        raise SystemExit(
            'Expected exactly 500 unique rules'
        )

    if any(
        not r['id']
        .replace('-', '')
        .replace('_', '')
        .isalnum()
        for r in rules
    ):

        raise SystemExit(
            'Unsafe rule ID'
        )

    # Identificacao da auditoria e do codigo analisado.

    base = {
        'expected_rules': EXPECTED,
        'configured_rules': len(ids),
        'rules_sha256': sha(raw),
        'audit_method': (
            'one isolated scan invocation per rule, '
            'same source, no optimizations'
        ),
        'commit': subprocess.check_output(
            [
                'git',
                'rev-parse',
                'HEAD'
            ],
            cwd='/src',
            text=True
        ).strip(),
        'created_at': now()
    }

    pending = {
        i: {
            'id': i,
            'status': 'NOT_EXECUTED'
        }
        for i in ids
    }

    log = OUT / 'rules-execution.log'


    # ==============================================
    # ATUALIZACAO DOS INDICADORES DA AUDITORIA
    # ==============================================

    def checkpoint():

        counts = collections.Counter(
            x['status']
            for x in pending.values()
        )

        verified = sum(
            counts[s]
            for s in PASS
        )

        divergent = sum(
            x.get('bulk_count_divergence', False)
            for x in pending.values()
        )

        invoked = sum(
            'started_at' in x
            for x in pending.values()
        )

        doc = {
            **base,

            'invoked_rules': invoked,

            'verified_rules': verified,

            'unverified_rules': EXPECTED - verified,

            'bulk_count_divergences': divergent,

            'status_counts': dict(counts),

            'status': (
                'VERIFIED_500'
                if verified == EXPECTED and not divergent
                else 'INCOMPLETE'
            ),

            'updated_at': now(),

            'rules': list(pending.values())
        }

        write_json(
            OUT / 'rules-execution.json',
            doc
        )

        return doc


    # ==============================================
    # INICIALIZACAO DO MANIFESTO
    # ==============================================

    if sys.argv[1] == 'init':

        (OUT / 'rules-manifest.json').write_text(
            json.dumps(
                {
                    **base,
                    'ids': ids
                },
                indent=2
            ) + '\n'
        )

        log.write_text(
            f'{now()} '
            f'CONFIGURED={len(ids)} '
            f'VERIFIED=0 '
            f'SHA256={base["rules_sha256"]}\n'
        )

        checkpoint()

        print(
            f'Manifesto inicial: {EXPECTED} regras '
            f'configuradas; 0 verificadas.',
            flush=True
        )

        return


    # ==============================================
    # VERIFICACAO DA INTEGRIDADE DO MANIFESTO
    # ==============================================

    manifest = json.loads(
        (OUT / 'rules-manifest.json').read_text()
    )

    if (
        manifest['rules_sha256'] != base['rules_sha256']
        or manifest['commit'] != base['commit']
    ):

        raise SystemExit(
            'Rules/source changed after initialization'
        )


    # ==============================================
    # LEITURA DO SCAN CONSOLIDADO
    # ==============================================

    bulk = json.loads(
        (OUT / 'semgrep-results.json').read_text()
    )

    expected_files = eligible(
        bulk.get('paths', {}).get('scanned', [])
    )

    if not expected_files:

        with log.open('a') as f:

            f.write(
                f'{now()} NO_ELIGIBLE_FILES_IN_BULK\n'
            )

        checkpoint()

        raise SystemExit(2)

    matches = collections.Counter(
        x['check_id']
        for x in bulk['results']
    )

    if set(matches) - set(ids):

        raise SystemExit(
            'Unexpected rule ID in bulk scan'
        )


    # ==============================================
    # CONFIGURACAO DOS LIMITES DA AUDITORIA
    # ==============================================

    total = int(
        os.getenv(
            'AUDIT_TIMEOUT_MINUTES',
            '180'
        )
    )

    per_rule = int(
        os.getenv(
            'AUDIT_RULE_TIMEOUT_SECONDS',
            '120'
        )
    )

    workers = int(
        os.getenv(
            'AUDIT_JOBS',
            '2'
        )
    )

    deadline = time.monotonic() + total * 60


    # ==============================================
    # EXECUCAO DAS 500 REGRAS
    # ==============================================

    with tempfile.TemporaryDirectory(
        prefix='sast-rule-'
    ) as td, log.open(
        'a',
        buffering=1
    ) as f:

        f.write(
            f'{now()} '
            f'START individual_scans={EXPECTED} '
            f'eligible_files={len(expected_files)}\n'
        )

        with concurrent.futures.ThreadPoolExecutor(
            max_workers=workers
        ) as pool:

            futures = [
                pool.submit(
                    run_one,
                    r,
                    Path(td),
                    expected_files,
                    deadline,
                    per_rule
                )
                for r in rules
            ]

            for n, future in enumerate(
                concurrent.futures.as_completed(futures),
                1
            ):

                item = future.result()

                # Comparacao com o scan principal.

                item['bulk_findings'] = matches[
                    item['id']
                ]

                item['bulk_count_divergence'] = (
                    item['status'] in PASS
                    and item.get('findings')
                    != matches[item['id']]
                )

                pending[item['id']] = item


                # Registro individual no log.

                f.write(
                    f'{now()} '
                    f'{item["id"]} '
                    f'{item["status"]} '
                    f'files={item.get("eligible_files_scanned", "-")} '
                    f'findings={item.get("findings", "-")} '
                    f'bulk={item["bulk_findings"]} '
                    f'divergence={item["bulk_count_divergence"]} '
                    f'exit={item.get("exit_code", "-")} '
                    f'duration_seconds={item.get("duration_seconds", "-")}\n'
                )

                checkpoint()

                # Progresso no GitHub Actions
                # a cada 25 regras processadas.

                if n % 25 == 0 or n == EXPECTED:

                    print(
                        f'Auditoria individual: {n}/{EXPECTED}',
                        flush=True
                    )


        # ==========================================
        # CONSOLIDACAO FINAL
        # ==========================================

        doc = checkpoint()

        f.write(
            f'{now()} '
            f'FINAL '
            f'status={doc["status"]} '
            f'configured={EXPECTED} '
            f'invoked={doc["invoked_rules"]} '
            f'verified={doc["verified_rules"]} '
            f'unverified={doc["unverified_rules"]} '
            f'divergences={doc["bulk_count_divergences"]}\n'
        )

    print(
        f'Audit: {doc["status"]} - '
        f'verified {doc["verified_rules"]}/{EXPECTED}'
    )

    # Falha no job caso as 500 regras
    # nao tenham sido verificadas.

    if doc['status'] != 'VERIFIED_500':

        raise SystemExit(2)


# ==================================================
# INICIALIZACAO
# ==================================================

if __name__ == '__main__':

    main()
