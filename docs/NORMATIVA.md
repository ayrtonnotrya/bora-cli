# NORMATIVA — BORA-CLI

## Cabeçalho de Vigência

- **Ciclo de referência:** 01
- **Origem:** Constituição inicial do projeto `bora-cli`.

## 1. Invariantes

### INV-001 — Zero dependências Python obrigatórias extras e execução externa segura

- **Cláusula Pétrea:** Sim
- **Vigência:** Pétrea (Produção)
- **Enunciado:** QUANDO o motor instalar dependências ou invocar ferramentas externas de linha de comando, O SISTEMA DEVE restringir as dependências Python obrigatórias em `pyproject.toml` à biblioteca padrão do Python 3.11+ e `rich>=13.7.0,<15.0.0`, detectar binários opcionais exclusivamente via `shutil.which` e executá-los por lista de argumentos com `shell=False` e timeout explícito, nunca mascarando ferramenta ausente como resultado limpo.
- **DOS de origem:** `DOS-001`

### INV-002 — Separação estrita entre núcleo agnóstico e pacotes de domínio

- **Cláusula Pétrea:** Sim
- **Vigência:** Pétrea (Produção)
- **Enunciado:** QUANDO qualquer módulo dentro de `bora/core/` for implementado ou alterado, O SISTEMA NÃO DEVE importar símbolos de `bora/packs/` nem embutir regras, extensões ou lentes específicas de um único domínio, consumindo toda especialização exclusivamente por meio do contrato declarativo `pack.toml`.
- **DOS de origem:** `DOS-001`

### INV-003 — Imutabilidade de evidências brutas e proibição de fabricação de dados

- **Cláusula Pétrea:** Sim
- **Vigência:** Pétrea (Produção)
- **Enunciado:** QUANDO um projeto declarar diretórios de evidência bruta imutável ou possuir itens classificados como `INCERTEZA_FACTUAL`, O SISTEMA DEVE proteger as evidências por manifesto SHA-256 fora da árvore de trabalho impedindo qualquer alteração ou remoção por agentes, e bloquear deterministicamente o preenchimento de dados marcados como ilegíveis ou incertos sem registro prévio de confirmação humana na Rodada 0.
- **DOS de origem:** `DOS-002`

### INV-004 — Imutabilidade de Cláusulas Pétreas sob hash normalizado

- **Cláusula Pétrea:** Sim
- **Vigência:** Pétrea (Produção)
- **Enunciado:** QUANDO qualquer fluxo de normatização, importação, execução ou validação processar `docs/NORMATIVA.md`, SE um bloco marcado como `Cláusula Pétrea: Sim` ou `Vigência: Pétrea (Produção)` tiver seu conteúdo normalizado alterado, revogado ou removido sem `--desbloquear-petrea <ID> --motivo "<justificativa>"` (repetível para múltiplos IDs), O SISTEMA DEVE bloquear a operação com código de saída 2 e restaurar o snapshot canônico protegido.
- **DOS de origem:** `DOS-003`

### INV-005 — Sanitização fail-closed (Airlock) e não vazamento em egressos

- **Cláusula Pétrea:** Sim
- **Vigência:** Pétrea (Produção)
- **Enunciado:** QUANDO o motor gravar pacotes consolidados, enviar notificações ao Telegram, gerar cadernos HTML ou exportar artefatos derivados, O SISTEMA DEVE aplicar a sanitização determinística do Airlock no ponto de escrita respeitando `[airlock]`, bloquear com código de saída 2 se restar credencial residual não classificada e nunca ecoar o valor detectado nem recortes do segredo em mensagens de erro ou logs.
- **DOS de origem:** `DOS-004`

## 2. Regras

### RGN-001 — Concepção interativa grounded no projeto sem dump integral (Fase 0)

- **Cláusula Pétrea:** Não
- **Vigência:** Ativa (Criada no Ciclo 01)
- **Enunciado:** QUANDO o operador executar `bora conceber`, O SISTEMA DEVE gerar uma semente determinística compacta do projeto, conduzir entrevista socrática multi-turno em modo estritamente read-only com estado retomável em JSON, manter prefixo estático byte-estável para cache de contexto e produzir uma diretriz estruturada (`DIR-xxx`) validada antes da gravação.
- **DOS de origem:** `DOS-005`

### RGN-002 — Linter determinístico prévio da Diretriz vinculante

- **Cláusula Pétrea:** Não
- **Vigência:** Ativa (Criada no Ciclo 01)
- **Enunciado:** QUANDO uma diretriz for finalizada em `bora conceber` ou carregada via `--diretriz-arquivo`, O SISTEMA DEVE validar deterministicamente as cinco seções obrigatórias, a unicidade de `DIR-xxx`, a existência física dos caminhos e insumos citados, a presença de critérios observáveis e eventuais conflitos prévios com Cláusulas Pétreas de `docs/NORMATIVA.md`.
- **DOS de origem:** `DOS-005`

### RGN-003 — Arquitetura declarativa de Pacotes de Domínio e suporte a `SKILL.md`

- **Cláusula Pétrea:** Não
- **Vigência:** Ativa (Criada no Ciclo 01)
- **Enunciado:** QUANDO o motor carregar um domínio configurado em `[dominio].pack`, O SISTEMA DEVE ler o manifesto `pack.toml` via `tomllib`, carregar lentes, perfis, sujeitos EARS, regras de evidência, sensores e metadados de `skills/*/SKILL.md` em modo *progressive disclosure*, exigindo opt-in explícito e verificação de hash SHA-256 para executar scripts de packs externos.
- **DOS de origem:** `DOS-006`

### RGN-004 — Barramento universal de sensores CLI e anti-reward hacking por domínio

- **Cláusula Pétrea:** Não
- **Vigência:** Ativa (Criada no Ciclo 01)
- **Enunciado:** QUANDO uma etapa da Fase 4 concluir a produção da volta, O SISTEMA DEVE executar todos os sensores determinísticos do pack e da configuração via contrato JSON padronizado, comparar métricas numéricas contra a baseline append-only protegida fora da árvore e gerar `FIS-xxx` bloqueante impedindo o commit diante de regressão, omissão de componentes, edição de `.bora.toml` ou violação bloqueante.
- **DOS de origem:** `DOS-007`

### RGN-005 — Contrato único da decisão humana, Rodada 0 de incertezas e norma culta

- **Cláusula Pétrea:** Não
- **Vigência:** Ativa (Criada no Ciclo 01)
- **Enunciado:** QUANDO a Fase 2 registrar confirmações factuais (`INCERTEZA_FACTUAL`) ou deliberações (`APROVADA`, `ADIADA`, `DESCARTADA`), O SISTEMA DEVE gravar atomicamente os cinco campos estruturais sem truncamento, formalizar condicionantes em norma culta PT-BR, calcular vedações das opções rejeitadas e separar fatos físicos confirmados em arquivo próprio da rodada.
- **DOS de origem:** `DOS-003`

### RGN-006 — Prevalência da lei nova e Cadeia de Prova Legislativa em três elos

- **Cláusula Pétrea:** Não
- **Vigência:** Ativa (Criada no Ciclo 01)
- **Enunciado:** QUANDO `bora normatizar`, `bora planejar`, `bora validar` ou a importação híbrida processarem os artefatos do ciclo, O SISTEMA DEVE impor a substituição explícita de normas conflitantes, excluir normas revogadas do contexto ativo, priorizar `P1 (Ata/Vedações) > P2 (Lei Nova) > P3 (Lei Antiga) > P4 (Dossiê)` sob orçamento de bytes e validar fail-closed os elos Pauta ↔ Decreto ↔ NORMATIVA ↔ Plano.
- **DOS de origem:** `DOS-003`

### RGN-007 — Cerimônia adaptativa com núcleo determinístico inviolável

- **Cláusula Pétrea:** Não
- **Vigência:** Ativa (Criada no Ciclo 01)
- **Enunciado:** QUANDO o ciclo operar com `--cerimonia` igual a `rapido`, `enxuto` ou `completo`, O SISTEMA DEVE ajustar o número de lentes, revisores e verificadores conforme o perfil, mantendo sempre ativos o Read-Only Guard, as Cláusulas Pétreas, os sensores determinísticos, o Airlock, a trava epistemológica e o manifesto durável, e recusando o modo `rapido` quando o escopo ultrapassar os limites seguros de atomicidade.
- **DOS de origem:** `DOS-008`

### RGN-008 — Inspeção visual determinística de SVG/PDF e diff semântico de IR

- **Cláusula Pétrea:** Não
- **Vigência:** Ativa (Criada no Ciclo 01)
- **Enunciado:** QUANDO uma etapa alterar arquivos estruturados (`.json`, `.yaml`, `.xml`, `.csv`) ou renderizar saídas `.svg`/`.pdf`, O SISTEMA DEVE anexar resumo de diff semântico ao patch da etapa, executar verificações geométricas/estruturais determinísticas sobre SVG e PDF (com baseline por ciclo e retenção limitada ao ciclo atual e anterior) e emitir selo visual objetivo no cabeçalho dos verificadores.
- **DOS de origem:** `DOS-009`

### RGN-009 — Execução confiável de agentes CLI, concorrência e telemetria de sessão

- **Cláusula Pétrea:** Não
- **Vigência:** Ativa (Criada no Ciclo 01)
- **Enunciado:** QUANDO o motor despachar subprocessos de agentes CLI ou comandos de verificação, O SISTEMA DEVE isolar grupos de processo com encerramento limpo em `SIGTERM`/`Ctrl+C`, isolar diretórios de dados em chamadas paralelas, aplicar fallback seguro acima do limite `MAX_ARG_STRLEN`, adquirir trava exclusiva não-bloqueante por projeto/ciclo e registrar telemetria com custo por etapa concluída e aviso de teto configurável.
- **DOS de origem:** `DOS-001`

### RGN-010 — Fechamento honesto, Caderno de Revisão HTML e Telegram multimodal

- **Cláusula Pétrea:** Não
- **Vigência:** Ativa (Criada no Ciclo 01)
- **Enunciado:** QUANDO o ciclo avançar para Sign-Off e fechamento na Fase 5, O SISTEMA DEVE aplicar a trava epistemológica sobre a verificação dinâmica global, gerar o Caderno de Revisão HTML estático autocontido, exigir confirmação exata (`A` ou `CONFIRMAR`) com autor e timestamp ISO local, suportar envio sanitizado de texto/foto/documento via Telegram em stdlib pura e preservar o núcleo durável em `docs/ciclos/ciclo-XX/`.
- **DOS de origem:** `DOS-010`

### RGN-011 — Bancada determinística de avaliação de packs (`bora eval`)

- **Cláusula Pétrea:** Não
- **Vigência:** Ativa (Criada no Ciclo 01)
- **Enunciado:** QUANDO `bora eval --deterministico` for executado sobre um pack e suas golden fixtures, O SISTEMA DEVE validar o manifesto `pack.toml`, executar os sensores e pré-gates do pack sobre fixtures limpas e com defeitos plantados a 0 tokens, e retornar código de saída 2 se qualquer defeito plantado deixar de ser detectado ou gerar falso positivo na fixture limpa.
- **DOS de origem:** `DOS-006`

### RGN-012 — Primeiro pack piloto (`pack-relatorio`) com paridade numérica e citações

- **Cláusula Pétrea:** Não
- **Vigência:** Ativa (Criada no Ciclo 01)
- **Enunciado:** QUANDO o `pack-relatorio` auditar ou verificar um relatório técnico ou laudo, O SISTEMA DEVE validar a paridade numérica entre âncoras do texto e os arquivos CSV/JSON imutáveis em `evidencias/`, verificar citações/seções obrigatórias, bloquear placeholders e dados fabricados sobre incertezas não confirmadas e renderizar opcionalmente via `typst`/`pandoc` com checagem visual do PDF.
- **DOS de origem:** `DOS-011`

## 3. Diretrizes

### DTC-001 — Envelope padronizado de proveniência para todo artefato determinístico

- **Cláusula Pétrea:** Não
- **Vigência:** Ativa (Criada no Ciclo 01)
- **Enunciado:** Todo artefato determinístico gerado ou injetado em prompts (manifesto de evidências, saída de sensores, mapa de artefatos, inspeção visual, relatórios de avaliação e estados persistidos) deve registrar `schema_version`, `origem`, `hash_referencia`, `timestamp_iso_local` (ISO 8601 com offset) e `status` explícito, passando pelo Airlock no ponto de escrita.
- **DOS de origem:** `DOS-004`

### DTC-002 — Durabilidade de escrita atômica, travas e reconciliação de commit

- **Cláusula Pétrea:** Não
- **Vigência:** Ativa (Criada no Ciclo 01)
- **Enunciado:** Toda gravação de artefato crítico deve usar arquivo temporário no mesmo diretório com `os.fsync` do arquivo antes de `os.replace` e `os.fsync` do diretório depois; na Fase 4, o commit atômico restrito aos alvos precede a marcação de etapa concluída no plano, com reconciliação bidirecional no boot.
- **DOS de origem:** `DOS-001`

### DTC-003 — Prefixo estático cacheável e cercamento de dados externos

- **Cláusula Pétrea:** Não
- **Vigência:** Ativa (Criada no Ciclo 01)
- **Enunciado:** Todos os prompts das Fases 0 a 5 devem posicionar o bloco estático de protocolo no início e todo dado volátil ou externo ao final em blocos cercados (`<<<DADOS_NAO_CONFIAVEIS>>>` e `<<<DIRETIVA_VINCULANTE>>>`), neutralizando delimitadores no conteúdo cercado.
- **DOS de origem:** `DOS-005`

### DTC-004 — Schema único congelado do `.bora.toml` com modo fail-closed

- **Cláusula Pétrea:** Não
- **Vigência:** Ativa (Criada no Ciclo 01)
- **Enunciado:** A configuração do projeto-alvo deve ser lida por um parser tipado único retornando dataclasses congeladas (`frozen=True`), recusando iniciar em modo fail-closed diante de sintaxe inválida ou erro de tipo nas seções críticas de proteção (`dominio`, `evidencias`, `git`, `verificacao`, `airlock`) e revertendo edições não autorizadas durante a etapa.
- **DOS de origem:** `DOS-001`

### DTC-005 — Sujeito EARS configurável por pack e rastreabilidade genérica

- **Cláusula Pétrea:** Não
- **Vigência:** Ativa (Criada no Ciclo 01)
- **Enunciado:** A validação EARS aceita o sujeito normativo declarado no `pack.toml` (padrão `O SISTEMA`, extensível para `O RELATÓRIO`, `O LAUDO`, `O DIAGRAMA`, `O QUADRO`) combinado com `DEVE`/`NÃO DEVE`, e `bora rastrear` varre os diretórios e extensões de prova definidos no pack sem seguir symlinks e ignorando arquivos acima de 1 MiB.
- **DOS de origem:** `DOS-006`

### DTC-006 — Política de Git padrão com binários protegidos fora do índice

- **Cláusula Pétrea:** Não
- **Vigência:** Ativa (Criada no Ciclo 01)
- **Enunciado:** `bora init --pack <nome> --auto-git` inicializa Git no projeto-alvo, configura `.gitignore` para excluir `.bora/runtime/` e binários pesados de `evidencias/` (que permanecem blindados pelo manifesto SHA-256 fora da árvore) e versiona integralmente a IR textual e a camada durável.
- **DOS de origem:** `DOS-002`

### DTC-007 — Modo Híbrido em ordem causal e autoria explícita de autoaprovação

- **Cláusula Pétrea:** Não
- **Vigência:** Ativa (Criada no Ciclo 01)
- **Enunciado:** Os prompts híbridos embutidos seguem estritamente a ordem `1: Abertura e Deliberação`, `2: Delta e Decreto Normativo` e `3: Plano Subordinado`; a importação exige delta ou deliberação validada e o atalho `--aprovar-gate` declara expressamente `autoaprovação do operador`, sem atribuir o parecer a revisores ou consolidador.
- **DOS de origem:** `DOS-003`

### DTC-008 — Idioma único PT-BR e fronteira limpa entre durável e efêmero

- **Cláusula Pétrea:** Não
- **Vigência:** Ativa (Criada no Ciclo 01)
- **Enunciado:** Toda interface, prompt e documentação oficial usa PT-BR; caminhos efêmeros de `.bora/runtime/` e identificadores internos de etapa são bloqueados em assuntos/corpos de commit e entregas duráveis, apontando exclusivamente para `docs/ciclos/ciclo-XX/manifesto.md`.
- **DOS de origem:** `DOS-010`

## 4. Casos de Teste

### CTN-001 — Isolamento arquitetural núcleo × packs e execução externa segura

- **Cláusula Pétrea:** Não
- **Vigência:** Ativa (Criada no Ciclo 01)
- **Vinculação:** `INV-001`, `INV-002`
- **Dado:** O código completo em `bora/core/` e `pyproject.toml`.
- **Quando:** A suíte inspeciona imports via AST, valida dependências de `pyproject.toml` e executa ferramenta externa ausente e presente via `executar_ferramenta_opcional`.
- **Então:** Nenhum arquivo em `bora/core/` importa `bora/packs/`, nenhuma dependência extra consta em `pyproject.toml`, ferramenta ausente retorna `FERRAMENTA_AUSENTE` e chamadas usam `shell=False` com timeout.

### CTN-002 — Imutabilidade de evidências brutas e bloqueio anti-fabricação

- **Cláusula Pétrea:** Não
- **Vigência:** Ativa (Criada no Ciclo 01)
- **Vinculação:** `INV-003`, `RGN-005`
- **Dado:** Um projeto com `evidencias/indicadores_trimestrais.csv` selado no manifesto SHA-256 e um campo `INC-001` marcado como ilegível sem confirmação na Rodada 0.
- **Quando:** Uma volta da Fase 4 tenta alterar o CSV ou preencher o valor de `INC-001` sem registro em `fatos-confirmados-ciclo-01.md`.
- **Então:** O guarda bloqueia a volta com `FIS-xxx` determinístico, reverte a alteração em `evidencias/` e só libera o campo após confirmação humana registrada.

### CTN-003 — Blindagem de Cláusulas Pétreas e multi-desbloqueio auditado

- **Cláusula Pétrea:** Não
- **Vigência:** Ativa (Criada no Ciclo 01)
- **Vinculação:** `INV-004`, `DTC-005`
- **Dado:** Uma normativa com duas Cláusulas Pétreas e baseline capturada em estado protegido.
- **Quando:** Uma operação altera uma pétrea sem flag e, depois, altera ambas fornecendo dois `--desbloquear-petrea` com `--motivo` válido.
- **Então:** Sem flag, retorna `exit 2` e restaura o snapshot; com ambos os IDs e motivo `>= 5` caracteres, autoriza exclusivamente os dois IDs e grava auditoria na deliberação.

### CTN-004 — Airlock fail-closed sem eco de segredos

- **Cláusula Pétrea:** Não
- **Vigência:** Ativa (Criada no Ciclo 01)
- **Vinculação:** `INV-005`, `DTC-001`
- **Dado:** Conteúdo contendo API key, CPF, CNPJ, termo autorizado em `[airlock].ignorar_termos` e uma credencial residual não classificada.
- **Quando:** O empacotador ou exportador executa a gravação sanitizada.
- **Então:** Padrões conhecidos são mascarados preservando o termo da allowlist e hashes hexadecimais; diante do resíduo não classificado, a gravação é abortada com `exit 2` e o stderr não contém o valor nem recorte do segredo.

### CTN-005 — Fase 0 (`bora conceber`) cache-first, retomável e com Linter de Diretriz

- **Cláusula Pétrea:** Não
- **Vigência:** Ativa (Criada no Ciclo 01)
- **Vinculação:** `RGN-001`, `RGN-002`, `DTC-003`
- **Dado:** Um projeto com `docs/NORMATIVA.md` contendo Cláusula Pétrea e uma sessão simulada de 3 turnos de `bora conceber` interrompida no turno 2.
- **Quando:** A sessão é retomada com `--retomar` e finalizada com uma diretriz contendo um critério vago e um conflito com Cláusula Pétrea.
- **Então:** Os turnos preservam prefixo byte-estável idêntico, o estado é retomado de `_concepcao_sessao.json`, o linter aponta o critério vago e o conflito pétreo antes da gravação e a diretriz válida é salva com `DIR-xxx` e `DIRETRIZ_HASH`.

### CTN-006 — Carregamento e validação de `pack.toml`, `SKILL.md` e `bora eval`

- **Cláusula Pétrea:** Não
- **Vigência:** Ativa (Criada no Ciclo 01)
- **Vinculação:** `RGN-003`, `RGN-011`
- **Dado:** O `pack-relatorio` embutido com `pack.toml`, `SKILL.md` e suas golden fixtures (limpa e com defeitos plantados).
- **Quando:** Executam-se `bora pack validar` e `bora eval --deterministico --pack relatorio`.
- **Então:** O manifesto e os placeholders validam sem erro, apenas metadados curtos do `SKILL.md` entram no cabeçalho inicial, a fixture limpa passa e 100% dos defeitos plantados são bloqueados a 0 tokens.

### CTN-007 — Barramento de sensores CLI, baseline de métricas e proteção de `.bora.toml`

- **Cláusula Pétrea:** Não
- **Vigência:** Ativa (Criada no Ciclo 01)
- **Vinculação:** `RGN-004`, `DTC-004`
- **Dado:** Uma etapa da Fase 4 com sensor CLI retornando `BLOQUEADO`, queda de métrica frente à baseline protegida ou edição não autorizada de `.bora.toml`.
- **Quando:** O pipeline de guardas da volta executa antes dos verificadores.
- **Então:** Cada violação gera `FIS-xxx` automático bloqueando o commit mesmo com aprovação dos verificadores, e `.bora.toml` alterado fora dos alvos é restaurado.

### CTN-008 — Cadeia de Prova Legislativa em 3 elos e prioridade de contexto

- **Cláusula Pétrea:** Não
- **Vigência:** Ativa (Criada no Ciclo 01)
- **Vinculação:** `RGN-005`, `RGN-006`, `DTC-007`
- **Dado:** Uma pauta com item `DESCARTADA`, uma norma `Revogada`, uma norma criada no ciclo e orçamento de bytes apertado no planejamento.
- **Quando:** `bora validar`, `recortar_contexto_para_esqueleto` e `validar_plano_completo` executam.
- **Então:** O recorte preserva P1 (Ata/Vedações) e P2 (Lei Nova) truncando apenas P4, exclui a norma revogada, e o validador bloqueia qualquer plano que omita a Lei Nova ou inclua o item descartado.

### CTN-009 — Cerimônia adaptativa com guarda de limiar no modo `rapido`

- **Cláusula Pétrea:** Não
- **Vigência:** Ativa (Criada no Ciclo 01)
- **Vinculação:** `RGN-007`
- **Dado:** Um ciclo configurado em `--cerimonia rapido` com 1 etapa simples e outro com 4 etapas tocando Cláusula Pétrea.
- **Quando:** O planejamento e o pré-gate avaliam ambos os casos.
- **Então:** O caso simples executa com cerimônia reduzida mantendo sensores e trava epistemológica; o caso complexo é bloqueado no pré-gate recomendando `enxuto` ou `completo`.

### CTN-010 — Diff semântico de IR e inspeção visual determinística de SVG/PDF

- **Cláusula Pétrea:** Não
- **Vigência:** Ativa (Criada no Ciclo 01)
- **Vinculação:** `RGN-008`, `DTC-001`
- **Dado:** Um arquivo JSON/CSV alterado e um SVG com `<text>` fora do `viewBox` ou sobreposto a outro elemento.
- **Quando:** `capturar_diff_semantico` e `inspecionar_svg` executam.
- **Então:** O diff lista exatamente as chaves/células alteradas e o sensor visual emite `QUEBRA_GEOMETRICA_CONFIRMADA` com envelope de proveniência completo.

### CTN-011 — Durabilidade de escrita, trava concorrente, SIGTERM e telemetria

- **Cláusula Pétrea:** Não
- **Vigência:** Ativa (Criada no Ciclo 01)
- **Vinculação:** `RGN-009`, `DTC-002`
- **Dado:** Dois processos tentando executar o mesmo projeto/ciclo simultaneamente e uma sessão atingindo `max_chamadas_sessao`.
- **Quando:** A execução é disparada em concorrência e depois sequencialmente até o teto.
- **Então:** O segundo processo é recusado imediatamente com código 4 (`TRAVA`), a escrita atômica chama `fsync` e a telemetria emite `[AVISO DE LIMITE]` sem abortar quando `abortar_no_limite = false`.

### CTN-012 — Paridade numérica do `pack-relatorio`, Caderno HTML e Sign-Off honesto

- **Cláusula Pétrea:** Não
- **Vigência:** Ativa (Criada no Ciclo 01)
- **Vinculação:** `RGN-010`, `RGN-012`, `DTC-008`
- **Dado:** A fixture `fixtures/relatorio_exemplo/` com `indicadores_trimestrais.csv`, um rascunho de relatório com divergência numérica proposital e fechamento sem verificação global.
- **Quando:** Os sensores do `pack-relatorio` e `bora fechar` executam.
- **Então:** `paridade_dados` bloqueia o número divergente com evidência `arquivo:linha`, após correção o Caderno HTML autocontido é gerado sanitizado sem vazamento de caminhos efêmeros, e o Sign-Off recusa respostas como `"Adeus"` exigindo igualdade exata `"A"`.

## 5. Riscos Residuais

_Nenhum risco residual ativo neste ciclo._
