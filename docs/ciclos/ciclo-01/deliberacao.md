# DELIBERAÇÃO DO CICLO 01 — MODO HÍBRIDO v2

- DIRETRIZ_HASH: 3843da8d82e551a0b7adf6ce9acff9c3067b1173e42315937f22317b8d643408

- **Ciclo:** 01
- **Origem:** importação determinística do Modo Híbrido v2.

## 1. Resumo da Rodada (Ciclo 01)

- **Itens no escopo aprovado:** 11
- **Aprovadas:** 11
- **Adiadas:** 0
- **Descartadas:** 0

## 2. Ata das Deliberações do Ciclo 01

### DOS-001 — Infraestrutura, config fail-closed, runner resiliente e separação núcleo × packs

- **Natureza:** DELIBERACAO_POLITICA_NEGOCIO
- **Resolução:** APROVADA
- **Escolha vencedora:** [A] Implementar núcleo agnóstico com biblioteca padrão Python 3.11+ e `rich`, escrita atômica com `fsync`, travas exclusivas, runner `shell=False` e configuração congelada fail-closed.
- **Condicionantes do decisor:** Preservar `INV-001` e `INV-002`; nenhum módulo em `bora/core/` pode importar `bora/packs/`. Atende `DIR-001`, `DIR-002` e `DIR-009`.
- **Vedações (opções rejeitadas):** Vedado adicionar dependências Python obrigatórias além de `rich` e vedado usar `shell=True` na execução de comandos ou agentes.
- **Impacto normativo:** Mantém `INV-001`, `INV-002`, `RGN-009`, `DTC-002`, `DTC-004`, `CTN-001`, `CTN-007` e `CTN-011`.
- **Justificativa da decisão:** Garantir fundação segura, determinística e reproduzível desde o primeiro ciclo.

### DOS-002 — Evidências brutas imutáveis, manifesto SHA-256 e política Git para binários

- **Natureza:** DELIBERACAO_POLITICA_NEGOCIO
- **Resolução:** APROVADA
- **Escolha vencedora:** [A] Proteger `evidencias/` com manifesto SHA-256 em estado protegido fora da árvore e manter apenas a representação intermediária textual versionada no Git.
- **Condicionantes do decisor:** Executar remoção ou alerta de metadados EXIF via `exiftool` quando disponível. Atende `DIR-003`.
- **Vedações (opções rejeitadas):** Vedado implementar backend alternativo sem Git (`vcs = "snapshot"`) neste ciclo e vedado permitir alteração ou exclusão de arquivos em `evidencias/` por agentes.
- **Impacto normativo:** Mantém `INV-003`, `DTC-006` e `CTN-002`.
- **Justificativa da decisão:** Aproveitar o histórico e o rollback do Git sem inflá-lo com binários pesados.

### DOS-003 — Cláusulas Pétreas, ficha decisória, Rodada 0, norma culta e Cadeia de Prova

- **Natureza:** DELIBERACAO_POLITICA_NEGOCIO
- **Resolução:** APROVADA
- **Escolha vencedora:** [A] Implementar Cláusulas Pétreas com hash normalizado e multi-desbloqueio auditado, ficha decisória de quatro naturezas incluindo `INCERTEZA_FACTUAL` (Rodada 0) e Cadeia de Prova Legislativa em três elos.
- **Condicionantes do decisor:** Formalizar manifestações humanas em norma culta PT-BR sem truncamento. Atende `DIR-004` e `DIR-012`.
- **Vedações (opções rejeitadas):** Vedado promover item pendente, adiado ou descartado para o escopo aprovado e vedado inferir escopo a partir de plano.
- **Impacto normativo:** Mantém `INV-004`, `RGN-005`, `RGN-006`, `DTC-007`, `CTN-003` e `CTN-008`.
- **Justificativa da decisão:** Evitar distorção entre intenção humana, constituição vigente e plano de execução.

### DOS-004 — Airlock fail-closed sem eco de segredos e envelope de proveniência

- **Natureza:** DELIBERACAO_POLITICA_NEGOCIO
- **Resolução:** APROVADA
- **Escolha vencedora:** [A] Sanitizar artefatos no ponto de escrita respeitando `[airlock]`, bloquear credencial residual com código de saída 2 sem ecoar o valor e estampar envelope de proveniência em artefatos determinísticos.
- **Condicionantes do decisor:** Preservar hashes hexadecimais, caminhos técnicos e identificadores CamelCase contra falsos positivos. Atende `DIR-003` e `DIR-013`.
- **Vedações (opções rejeitadas):** Vedado reproduzir segredos ou recortes em mensagens de erro, logs ou egressos.
- **Impacto normativo:** Mantém `INV-005`, `DTC-001` e `CTN-004`.
- **Justificativa da decisão:** Impedir vazamento acidental de credenciais e dados pessoais em qualquer saída.

### DOS-005 — Concepção interativa grounded sem dump (Fase 0) e Linter de Diretriz

- **Natureza:** DIRETRIZ_TECNICA_RECOMENDADA
- **Resolução:** APROVADA
- **Escolha vencedora:** [A] Implementar `bora conceber` como comando do núcleo com semente compacta congelada, protocolo universal cache-first, retomada via JSON e linter determinístico prévio da diretriz.
- **Condicionantes do decisor:** Suportar `--insumo`, aceleração opcional por `--session`/`--file` e comandos locais de inspeção. Atende `DIR-005` e `DIR-010`.
- **Vedações (opções rejeitadas):** Vedado adotar RAG vetorial, embeddings ou exigir dump integral do projeto.
- **Impacto normativo:** Mantém `RGN-001`, `RGN-002`, `DTC-003` e `CTN-005`.
- **Justificativa da decisão:** Viabilizar diretrizes precisas e econômicas em projetos grandes usando apenas busca em funil.

### DOS-006 — Pacotes de Domínio (`pack.toml` + `SKILL.md`), EARS por pack e `bora eval`

- **Natureza:** DIRETRIZ_TECNICA_RECOMENDADA
- **Resolução:** APROVADA
- **Escolha vencedora:** [A] Implementar carregamento declarativo de `pack.toml` via `tomllib`, *progressive disclosure* para `skills/*/SKILL.md`, sujeito EARS configurável e bancada `bora eval --deterministico`.
- **Condicionantes do decisor:** Exigir opt-in e validação SHA-256 para scripts de packs externos. Atende `DIR-006` e `DIR-011`.
- **Vedações (opções rejeitadas):** Vedado implementar `bora pack conceber` e `bora eval --com-agente` neste ciclo.
- **Impacto normativo:** Mantém `RGN-003`, `RGN-011`, `DTC-005` e `CTN-006`.
- **Justificativa da decisão:** Permitir expansão agnóstica de domínio com verificação automatizada a zero tokens.

### DOS-007 — Barramento universal de sensores CLI e anti-reward hacking

- **Natureza:** DIRETRIZ_TECNICA_RECOMENDADA
- **Resolução:** APROVADA
- **Escolha vencedora:** [A] Implementar contrato JSON padronizado de sensores CLI com baseline append-only de métricas e bloqueios determinísticos de anti-fabricação, omissão e adulteração de configuração.
- **Condicionantes do decisor:** Distinguir `FERRAMENTA_AUSENTE` de `LIMPO`. Atende `DIR-006`.
- **Vedações (opções rejeitadas):** Vedado mascarar ferramenta ausente ou erro de execução como aprovação.
- **Impacto normativo:** Mantém `RGN-004` e `CTN-007`.
- **Justificativa da decisão:** Estender a blindagem determinística a qualquer domínio fora de software.

### DOS-008 — Cerimônia adaptativa (`rapido`/`enxuto`/`completo`) com núcleo inviolável

- **Natureza:** DIRETRIZ_TECNICA_RECOMENDADA
- **Resolução:** APROVADA
- **Escolha vencedora:** [A] Adaptar a quantidade de lentes, revisores e verificadores ao porte da tarefa mantendo invioláveis Read-Only Guard, Cláusulas Pétreas, sensores, Airlock e trava epistemológica.
- **Condicionantes do decisor:** Bloquear modo `rapido` quando exceder os limites de etapas ou tocar Cláusula Pétrea. Atende `DIR-007`.
- **Vedações (opções rejeitadas):** Vedado desabilitar guardas determinísticos em qualquer nível de cerimônia.
- **Impacto normativo:** Mantém `RGN-007` e `CTN-009`.
- **Justificativa da decisão:** Reduzir custo e atrito em ciclos enxutos sem abrir mão da segurança.

### DOS-009 — Diff semântico de IR e inspeção visual determinística de SVG/PDF

- **Natureza:** DIRETRIZ_TECNICA_RECOMENDADA
- **Resolução:** APROVADA
- **Escolha vencedora:** [A] Produzir diff semântico para JSON/YAML/XML/CSV e inspeção visual geométrica determinística para SVG e PDF com baseline por ciclo e retenção limitada.
- **Condicionantes do decisor:** Utilizar stdlib para SVG/JSON/XML/CSV e ferramentas opcionais (`poppler-utils`, `resvg`, `diff-pdf`, `dyff`, `jd`) via `shell=False`. Atende `DIR-003`.
- **Vedações (opções rejeitadas):** Vedado depender de navegador ou Playwright no núcleo deste ciclo.
- **Impacto normativo:** Mantém `RGN-008` e `CTN-010`.
- **Justificativa da decisão:** Tornar alterações estruturadas e saídas gráficas objetivamente auditáveis.

### DOS-010 — Fechamento honesto, Caderno HTML, Telegram multimodal e camada durável

- **Natureza:** CORRECAO_TECNICA_UNANIME
- **Resolução:** APROVADA
- **Escolha vencedora:** [A] Implementar trava epistemológica, Sign-Off exato com autoria, Caderno HTML estático autocontido, Telegram multimodal em stdlib e preservação do núcleo em `docs/ciclos/ciclo-XX/`.
- **Condicionantes do decisor:** Sanitizar token e conteúdo em todos os canais externos e excluir referências efêmeras de entregas duráveis. Atende `DIR-004`, `DIR-007` e `DIR-013`.
- **Vedações (opções rejeitadas):** Vedado criar servidor web interativo ou cliente HTTP direto de provedor de LLM.
- **Impacto normativo:** Mantém `RGN-010`, `DTC-008` e `CTN-012`.
- **Justificativa da decisão:** Viabilizar aprovação humana segura e visual inclusive para não-programadores.

### DOS-011 — Pack piloto `pack-relatorio` com paridade numérica, citações e fixtures

- **Natureza:** CORRECAO_TECNICA_UNANIME
- **Resolução:** APROVADA
- **Escolha vencedora:** [A] Entregar o pack embutido `bora/packs/relatorio/` com sensores determinísticos de paridade numérica e citações, skill de relatório auditável e golden fixtures.
- **Condicionantes do decisor:** Validar ponta a ponta sobre `fixtures/relatorio_exemplo/` sem depender de instalação obrigatória de `typst`/`pandoc`/`vale`. Atende `DIR-008`, `DIR-011` e `DIR-014`.
- **Vedações (opções rejeitadas):** Vedado implementar `pack-eletrica`, `pack-software`, `pack-iac` ou `pack-cad-mecanico` neste ciclo.
- **Impacto normativo:** Mantém `RGN-012` e `CTN-012`.
- **Justificativa da decisão:** Provar o núcleo agnóstico com um caso piloto completo e enxuto antes de expandir para novos domínios.

### Itens fora de escopo

- Packs `pack-eletrica`, `pack-software`, `pack-iac` e `pack-cad-mecanico`.
- Backend sem Git (`vcs = "snapshot"`).
- RAG vetorial, servidor web interativo, cliente HTTP direto de LLM e servidor MCP.
- `bora pack conceber`, `bora ref` (biblioteca indexada de normas externas) e `bora eval --com-agente`.

### Vedações do ciclo

- Nenhuma norma revogada neste ciclo.
- Arquivos de governança protegidos (`.gitignore`, `docs/auditoria/_arquivo/`, `docs/planos/`) e `evidencias/` não podem ser alterados sem autorização expressa.

## 3. Delta Normativo do Ciclo 01

### 3.1 Novas regras criadas neste ciclo

### 3.2 Regras de ciclos anteriores alteradas neste ciclo

### 3.3 Regras de ciclos anteriores revogadas neste ciclo

### 3.4 Riscos residuais aceitos neste ciclo

Nenhum risco residual aceito neste ciclo.

## 4. Escopo Obrigatório para o Planejador Técnico

| DOS | Natureza | Título | RGN/INV/DTC/CTN vinculados | Evidência / arquivo central |
|---|---|---|---|---|
| `DOS-001` | DELIBERACAO_POLITICA_NEGOCIO | Escopo aprovado | CTN-001, CTN-007, CTN-011, DTC-002, DTC-004, INV-001, INV-002, RGN-009 | `bora/core/config.py`, `bora/core/runner.py` |
| `DOS-002` | DELIBERACAO_POLITICA_NEGOCIO | Escopo aprovado | CTN-002, DTC-006, INV-003 | `bora/core/evidencias.py` |
| `DOS-003` | DELIBERACAO_POLITICA_NEGOCIO | Escopo aprovado | CTN-003, CTN-008, DTC-007, INV-004, RGN-005, RGN-006 | `bora/core/petreas.py`, `bora/core/pauta.py` |
| `DOS-004` | DELIBERACAO_POLITICA_NEGOCIO | Escopo aprovado | CTN-004, DTC-001, INV-005 | `bora/core/airlock.py` |
| `DOS-005` | DIRETRIZ_TECNICA_RECOMENDADA | Escopo aprovado | CTN-005, DTC-003, RGN-001, RGN-002 | `bora/core/conceber.py`, `bora/core/diretriz.py` |
| `DOS-006` | DIRETRIZ_TECNICA_RECOMENDADA | Escopo aprovado | CTN-006, DTC-005, RGN-003, RGN-011 | `bora/core/packs.py`, `bora/core/eval_pack.py` |
| `DOS-007` | DIRETRIZ_TECNICA_RECOMENDADA | Escopo aprovado | CTN-007, RGN-004 | `bora/core/sensores.py` |
| `DOS-008` | DIRETRIZ_TECNICA_RECOMENDADA | Escopo aprovado | CTN-009, RGN-007 | `bora/core/planejar.py`, `bora/core/executar.py` |
| `DOS-009` | DIRETRIZ_TECNICA_RECOMENDADA | Escopo aprovado | CTN-010, RGN-008 | `bora/core/diff_semantico.py`, `bora/core/visual.py` |
| `DOS-010` | CORRECAO_TECNICA_UNANIME | Escopo aprovado | CTN-012, DTC-008, RGN-010 | `bora/core/fechar.py`, `bora/core/caderno_html.py` |
| `DOS-011` | CORRECAO_TECNICA_UNANIME | Escopo aprovado | CTN-012, RGN-012 | `bora/packs/relatorio/pack.toml` |

## 5. Fora de Escopo e Vedações do Ciclo

- Nenhum item `ADIADA` ou `DESCARTADA` na Ata.
- Nenhuma norma revogada neste ciclo.
