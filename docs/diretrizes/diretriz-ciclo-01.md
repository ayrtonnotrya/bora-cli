# Diretriz do Ciclo 01 — Fundação do `bora-cli` (Núcleo + Fase 0 + Suporte a Packs + `pack-relatorio`)

## Objetivo

Construir a versão fundacional (v0.1) do `bora-cli` como motor determinístico
agnóstico de domínio sobre ferramentas Linux, nascendo com toda a solidez de
execução, segurança, durabilidade e cadeia de prova legislativa no núcleo
(`bora/core/`), com a etapa interativa de concepção de diretriz (`bora conceber`
— Fase 0) integrada nativamente, suporte completo a Pacotes de Domínio e
bancada de avaliação (`bora pack`, `bora eval`), validados ponta a ponta pelo
primeiro pack piloto embutido: `pack-relatorio`.

## Entregáveis e Comportamentos Observáveis

- **DIR-001** — Fundação de infraestrutura em `bora/core/`: `caminhos.py` (escrita atômica com `os.fsync` em arquivo e diretório, `travar_arquivo_exclusivo` bloqueante/não-bloqueante com exit 4 em concorrência, estado protegido fora da árvore em `.git/bora/` ou XDG, `timestamp_iso_local`), `config.py` (parser tipado congelado do `.bora.toml` com modo fail-closed em seções críticas), `progresso.py` (heartbeat `SinalDeVida`) e `terminal.py` (`rich`/ANSI/plain).
- **DIR-002** — Executor resiliente de agentes CLI em `bora/core/runner.py`: execução `shell=False` com `shlex.split`, `start_new_session=True` + handler `SIGTERM`/`Ctrl+C` (exit 130) sem processos órfãos, isolamento de `XDG_DATA_HOME` em chamadas paralelas com `sessao_dir` opcional para sessões sequenciais, proteção `MAX_ARG_STRLEN` (aviso >100 KiB, envelope >120 KiB), placeholders `{files_flags}` e `{variant_flag}`, e telemetria por ciclo com trava exclusiva, custo por etapa e teto `[limites].max_chamadas_sessao`.
- **DIR-003** — Segurança, evidências imutáveis e diff semântico: `bora/core/airlock.py` (sanitização determinística no ponto de escrita, lista `[airlock]`, detector residual fail-closed exit 2 sem eco de segredo, preservação de hashes hexadecimais), `bora/core/evidencias.py` (manifesto SHA-256 imutável de `evidencias/`, strip/alerta EXIF via `exiftool` opcional) e `bora/core/diff_semantico.py` (diff estrutural JSON/YAML/XML/CSV).
- **DIR-004** — Motor legislativo completo em `bora/core/`: `petreas.py` (Cláusulas Pétreas com hash normalizado, baseline append-only protegida, EARS com sujeito configurável por pack, multi-desbloqueio auditado), `pauta.py` (4 naturezas incluindo `INCERTEZA_FACTUAL`, ficha decisória integral sem truncamento, norma culta PT-BR e cálculo automático de vedações), `perfil_decisor.py` (conselheiro read-only multi-projeto) e `notificador.py` (terminal + Telegram multimodal `sendMessage`/`sendPhoto`/`sendDocument` em stdlib pura).
- **DIR-005** — Fase 0 nativa (`bora conceber`) e Linter de Diretriz em `bora/core/diretriz.py` e `bora/core/conceber.py`: geração de semente determinística compacta (≤ 25 KiB, sem dump integral), loop socrático read-only com protocolo universal cache-first (`_concepcao_sessao.json` retomável via `--retomar`), suporte a `--insumo` e aceleração opcional por `--session`/`--file`, linter determinístico de diretriz (5 seções, critérios verificáveis, existência de caminhos/insumos e conflito prévio com Pétreas) e gravação vinculante com `DIR-xxx`, `DIRETRIZ_HASH` e `ESCOPO: estrito`.
- **DIR-006** — Arquitetura de Pacotes de Domínio e bancada de avaliação em `bora/core/packs.py`, `bora/core/sensores.py` e `bora/core/eval_pack.py`: carregamento declarativo de `pack.toml` (`tomllib`), suporte *progressive disclosure* a `skills/*/SKILL.md`, barramento universal de sensores CLI (contrato JSON `DTC-011`, `FERRAMENTA_AUSENTE` distinto de `LIMPO`, baseline append-only de métricas e bloqueio anti-reward hacking incl. `FABRICACAO_EVIDENCIA` e `OMISSAO_COMPONENTE`), subcomandos `bora pack listar|validar` e `bora eval --deterministico`.
- **DIR-007** — Orquestração completa das Fases 1 a 5 com cerimônia adaptativa (`rapido`/`enxuto`/`completo`), Git workspace, visual SVG/PDF e Caderno HTML em `bora/core/`: `auditar.py`, `consolidar.py`, `deliberar.py` (com Rodada 0 para `INCERTEZA_FACTUAL`), `normatizar.py`, `planejar.py` (prioridade P1→P4, duas passagens `3A->3B->3C` e importação híbrida transacional), `validar_plano.py` (Elo 3), `executar.py` (commit restrito antes do status, Circuit Breaker, checkpoint de pausa), `visual.py` (SVG/PDF + baseline), `caderno_html.py`, `fechar.py` (trava epistemológica + Sign-Off exato + arquivamento), `ciclos_manifesto.py`, `rastrear.py`, `validar.py`, `init_projeto.py` (`--pack`, `--auto-git`), `doctor.py` e `status.py`.
- **DIR-008** — Primeiro pack piloto embutido `bora/packs/relatorio/` (`pack-relatorio`): `pack.toml` (cerimônia padrão `enxuto`, 4 lentes de diagnóstico, 1 revisor, 2 verificadores, sujeito EARS `O RELATÓRIO|O LAUDO|O SISTEMA`), `skills/relatorio-auditavel/SKILL.md`, prompts agnósticos, sensores determinísticos `paridade_dados.py` (CSV/JSON imutável vs. texto) e `citacoes_estrutura.py` (seções obrigatórias, citações, anti-placeholder e anti-fabricação), renderização opcional (`typst`/`pandoc`) + `vale` opcional + checagem visual PDF, e golden fixtures de avaliação.

## Critérios de Aceite

- **DIR-009** — Isolamento estrutural verificado: teste AST confirma zero imports de `bora/core` para `bora/packs`, `pyproject.toml` mantém exclusivamente `rich>=13.7.0,<15.0.0` e `python3 -m compileall -q bora tests` encerra com código 0.
- **DIR-010** — `bora conceber` executa sessão multi-turno simulada sem dump integral com prefixo byte-estável entre turnos, retoma após interrupção (`--retomar`), detecta critério vago e conflito com Cláusula Pétrea no linter e grava diretriz válida com `DIR-xxx` e `DIRETRIZ_HASH`.
- **DIR-011** — `bora pack validar relatorio` e `bora eval --deterministico --pack relatorio` retornam código 0 a 0 tokens, provando aprovação na fixture limpa e bloqueio de 100% dos defeitos plantados (número divergente do CSV, evidência bruta alterada, dado incerto fabricado sem Rodada 0, placeholder residual e SVG com overflow/colisão).
- **DIR-012** — A Cadeia de Prova Legislativa em 3 elos bloqueia em testes unitários: `DOS` pendente/descartado na Seção 4, divergência Pauta × Ata, vigência inconsistente na `NORMATIVA.md`, norma revogada tratada como ativa, omissão da Lei Nova no plano e alteração não autorizada de `.gitignore`/`evidencias/`.
- **DIR-013** — Guardas de execução e fechamento comprovados dinamicamente: trava concorrente retorna exit 4, Airlock bloqueia resíduo não classificado com exit 2 sem ecoar segredo, commit da Fase 4 rejeita arquivo fora dos alvos, Telegram multimodal formata `multipart/form-data` sanitizado sem dependências extras, Caderno HTML estático é gerado sem referências efêmeras e Sign-Off recusa respostas ambíguas.
- **DIR-014** — Fluxo ponta a ponta em `fixtures/relatorio_exemplo/` com `bora init --pack relatorio --auto-git`, `bora doctor`, `bora validar` e suíte completa `python3 -m unittest discover -s tests -v` encerram com 0 falhas e 0 erros.

## Fora de Escopo

- Não implementar ainda os demais packs (`pack-eletrica`, `pack-software`, `pack-iac`, `pack-cad-mecanico`) — eles serão ciclos subsequentes sobre a arquitetura entregue aqui.
- Não implementar backend sem Git (`vcs = "snapshot"`); Git via `bora init --auto-git` + manifesto SHA-256 para binários é o único backend de workspace nesta versão.
- Não implementar RAG vetorial, servidor web interativo, cliente HTTP direto de provedores de LLM nem servidor MCP.
- Não implementar `bora pack conceber`, `bora ref` (biblioteca indexada de normas externas) nem `bora eval --com-agente` com LLM real neste ciclo.

## Restrições

- Idioma oficial único em PT-BR (CLI, prompts, mensagens, pareceres e documentação); apenas identificadores de máquina (`DIR-xxx`, `INV-xxx`, `ETP-xxx`, `STATUS_*`) em ASCII.
- Zero novas dependências Python obrigatórias (`INV-001`); todo binário externo opcional deve degradar graciosamente para `FERRAMENTA_AUSENTE` sem quebrar a suíte em ambientes onde não esteja instalado.
- Todos os prompts em `bora/core/prompts/` e `bora/packs/relatorio/prompts/` devem permanecer 100% agnósticos de projetos específicos.
