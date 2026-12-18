# SAST Node.js — 500 regras | v2.0.0

## Topologia
Na organização privada do cliente, crie **um segundo repositório privado**, por exemplo:
- `cliente-org/aplicacao-nodejs` — origem, sem alterações.
- `cliente-org/sast-orchestrator-nodejs-500` — este projeto.

O workflow manual usa GitHub Actions com runner hospedado pelo GitHub (ubuntu-24.04) e Docker. Há checkout temporário da aplicação por SHA no runner. A mesma organização não torna a VM on-premises; o processamento ocorre na infraestrutura do GitHub. Se a política exigir processamento exclusivamente na infraestrutura do cliente, use runner self-hosted dedicado e aprovado (adapte runs-on, disponibilidade Docker, capacidade e limpeza). Não há comunicação do scanner com semgrep.dev, execução do código da aplicação, instalação de suas dependências ou push para a origem. A rede do container está desabilitada, mas o host acessa GitHub e Docker Hub para checkout e obtenção da imagem. Não há cache intencional do código.

## Instalação
Extraia o ZIP e publique **o conteúdo** da pasta do projeto na raiz do repositório do orquestrador; inclua .github. Não publique o repositório da aplicação. Proteja main e limite quem pode alterar ou executar o workflow e ler os artefatos. O cliente aprova escopo, SHA, processamento na VM e coleta/exportação de código. Restrinja a execução e revogue o token ao término. A validação rejeita URL de outra organização.

No repositório privado do orquestrador: Settings > Secrets and variables > Actions:
- Secrets: `TARGET_REPO_USER` (usuário do titular do PAT), `TARGET_REPO_TOKEN` (Fine-grained PAT emitido pelo cliente; resource owner = organização; somente repositório alvo; Contents Read-only; aprovação da organização se exigida; expiração curta).
- Variables:

| Nome | Exemplo | Descrição |
|---|---|---|
| CUSTOMER_ID | CLI-001 | Identificador |
| ASSESSMENT_ID | SAST-NODEJS-500-001 | Identificador do teste |
| TARGET_REPO_URL | https://github.com/cliente-org/aplicacao-nodejs.git | Mesmo proprietário do orquestrador |
| TARGET_REPO_BRANCH | main | Branch cuja existência é validada |
| TARGET_REPO_COMMIT | SHA completo de 40 caracteres | Commit autorizado, checkout detached; a branch existir não prova ancestralidade |
| EXTRACT_EVIDENCE | true | Obrigatório, mediante autorização |
| EVIDENCE_CONTEXT_LINES | 15 | Linhas antes/depois, 0–50 |
| EVIDENCE_MAX_LINES | 100 | Limite de linhas do contexto, 1–200 |
| UPLOAD_ARTIFACTS | true | Obrigatório para baixar resultados, apenas se aprovado |
| ARTIFACT_RETENTION_DAYS | 7 | 1–90, sujeito à política da organização |
| SCAN_TIMEOUT_MINUTES | 90 | 1–95 |
| SCAN_JOBS | 2 | 1–2 |
| AUDIT_TIMEOUT_MINUTES | 180 | 1–195 |
| AUDIT_RULE_TIMEOUT_SECONDS | 120 | 10–600 |
| AUDIT_JOBS | 2 | 1–2 |
| LIVE_SCAN_LOG | false | Evitar conteúdo sensível no console |

Sem preencher as duas autorizações, evidências são recusadas ou artefatos não são publicados. Mesmo o JSON nativo, SARIF e logs podem incluir código. O GITHUB_TOKEN padrão é limitado ao repositório do workflow; o PAT é necessário para um segundo repo privado neste modelo.

## Execução e auditoria
Actions > SAST Node.js - 500 Rules (Same Organization) > Run workflow > main. O pipeline:
1. Verifica parâmetros e identidade da organização; busca SHA exato em workspace temporário.
2. Inventaria arquivos Git. Usa imagem Semgrep CE 1.188.0, registra ID e digest e hash das regras.
3. Inicializa manifesto e log em estado não executado. Valida localmente com JS/TS sintéticos, sem rede.
4. Faz scan combinado com exatamente 500 IDs, `--no-rewrite-rule-ids`, `--optimizations=none`, `--strict`, regras locais, métricas desativadas. Não usa `semgrep ci`.
5. Faz 500 invocações individuais, com a mesma imagem por ID, código, exclusões e opções de análise. Uma única regra por arquivo temporário. A auditoria roda no máximo dois processos simultâneos. Não inclui os findings da auditoria novamente no relatório combinado; compara contagens com o scan principal.
6. Preserva o JSON nativo e enriquece o principal com evidências. Valida contagem, identidade, commit, hash e integridade. Publica artefatos se autorizados, remove workspace e resultados temporários.

A auditoria é intencionalmente mais cara que um scan único. Pode consumir várias horas; o job inteiro tem limite de 350 minutos. Os limites de tempo são ajustáveis dentro dos intervalos acima. Em caso de projetos grandes, use runner dedicado ou planeje dividir assessments; nunca declare 500 verificadas com execução parcial. O log é atualizado continuamente; o console mostra progresso a cada 25 regras. Cancelamento abrupto ou perda do runner pode impedir publicação/limpeza.

## O que significam as 500 regras
100 regras anteriores + 400 regras taint de revisão (100 operações sensíveis × 4 canais HTTP: body, query, params e headers). São 500 IDs únicos, não 500 CWEs, nem 500 vulnerabilidades confirmadas. As 400 variantes são regras locais preliminares de revisão, com confiança LOW; os nomes de receivers e padrões de entrada podem não corresponder à arquitetura real. Podem existir achados sobrepostos e falsos positivos. A validação sintética coletiva não é uma homologação funcional positiva/negativa de cada regra. O código de auditoria foi testado localmente com dados simulados, mas motor e pipeline precisam ser homologados no GitHub Actions.

## Arquivos de resultado
| Arquivo | Finalidade |
|---|---|
| semgrep-results.json | JSON principal, com cada achado e evidência em extra.lines e extra.evidence |
| semgrep-results-original.json | JSON nativo preservado byte a byte |
| semgrep-results.sarif / .txt | Formatos originais do scan combinado |
| evidence-status.json | Situação da extração de evidências |
| rules-manifest.json | 500 IDs, commit e hash da configuração |
| rules-execution.log | Uma linha por execução, estado, contagem, escopo e duração |
| rules-execution.json | Manifesto das 500 regras, status por ID, contadores e divergências |
| rules-validation.json / .log | Validação preliminar offline |
| scan.log / scan-status.json | Log e status do scan combinado |
| inventory.json / metadata.json | Inventário da aplicação e contexto do teste |
| summary.json / .txt | Indicadores, findings, CWE, severidade, cobertura e auditoria |
| image-id.txt / image-digests.json / rules-sha256.txt / SHA256SUMS | Rastreabilidade e verificação |
| resource-monitor.log / container-state.json | Diagnóstico de execução |

O exemplo em docs/rules-execution.example.log é fictício, não é evidência de execução real.

## Critérios de auditoria
- EXECUTED_WITH_FINDINGS: invocação individual concluída, sem erros/skips, mesmos arquivos JS/TS escaneados informados pelo motor, resultado com achados.
- EXECUTED_NO_FINDINGS: mesmos controles, mas sem achados. Não significa que a aplicação esteja livre de falhas.
- NO_ELIGIBLE_FILES, TARGET_SCOPE_DIVERGENCE, INVALID_JSON, ENGINE_ERROR_OR_SKIP, UNEXPECTED_RULE_ID, RULE_TIMEOUT, AUDIT_ERROR ou NOT_EXECUTED*: não comprovada.
- VERIFIED_500: 500/500 invocações individuais verificadas e nenhuma divergência de contagem em relação ao scan combinado. O job falha se não cumprir essa condição. Os contadores não equivalem a cobertura semântica total: o mecanismo pode deixar de analisar construções específicas, e regras podem não representar o framework; exclusões, .semgrepignore, limites de tamanho, submódulos e LFS reduzem escopo. O log registra invocação e saída do motor, não prova matematicamente que todo caminho de execução tenha sido analisado.

Baixe artefatos da execução, extraia e verifique:
```bash
sha256sum -c SHA256SUMS
jq '{status, configured_rules, invoked_rules, verified_rules, unverified_rules, bulk_count_divergences}' rules-execution.json
jq -r '.rules[] | select(.status != "EXECUTED_WITH_FINDINGS" and .status != "EXECUTED_NO_FINDINGS") | [.id,.status] | @tsv' rules-execution.json
jq '.results[] | {check_id,path,start,end,evidence:.extra.evidence,code:.extra.lines}' semgrep-results.json
```
Verifique também summary.json e scan-status.json; se houver faltas ou divergências, mantenha o resultado como parcial. Trate os arquivos como confidenciais e faça triagem manual dos achados. Não foi executado contra o cliente nem validado com o binário Semgrep neste ambiente.
