# PARECER DO GATE DE PLANEJAMENTO — CICLO 01

- **Ciclo:** 01
- **Data:** 2026-12-30 02:30:50
- **Plano auditado:** `docs/auditoria/consolidado/plano-implementacao-ciclo-01.md`
- **Exigências:** `docs/auditoria/consolidado/exigencias-plano-ciclo-01.md`
- **Volta:** 2

## 1. Lista Fechada de Julgamento

- PLN-001: CUMPRIDO
- PLN-002: CUMPRIDO
- PLN-003: CUMPRIDO
- PLN-004: CUMPRIDO
- PLN-005: CUMPRIDO
- PLN-006: CUMPRIDO
- PLN-007: CUMPRIDO
- PLN-008: CUMPRIDO
- PLN-009: CUMPRIDO

## 2. Justificativa por Item

### PLN-001

- **Critério de Baixa:** O plano revisado não contém `ignorar_guardas` sem escopo restritivo, e a redação restante é compatível com `RGN-007` (NORMATIVA.md:93) e com a vedação de `DOS-008` (deliberacao-ciclo-01.md:93: "Vedado desabilitar guardas determinísticos em qualquer nível de cerimônia").
- **Evidência no plano revisado:** `ETP-001` (plano:59). A string `ignorar_guardas` não ocorre em nenhum ponto do plano (busca textual vazia). A seção `execucao` do schema de `bora/core/config.py` contém apenas `quorum_verificadores=2`, e o texto declara expressamente: "Nenhuma chave do schema permite desativar guardas determinísticos (Read-Only Guard, Cláusulas Pétreas, manifesto de evidências, sensores, Airlock ou trava epistemológica), em conformidade com `RGN-007` e com a vedação de `DOS-008`." Nenhum outro trecho prevê desativação de guardas.
- **Resultado:** `CUMPRIDO`

### PLN-002

- **Critério de Baixa:** `ETP-002` descreve encadeamento, âncora imutável em `docs/ciclos/` e bloqueio fail-closed contra remoção/regravação do próprio manifesto, fechando a exigência de `INV-003` (NORMATIVA.md:28: "impedindo qualquer alteração ou remoção por agentes").
- **Evidência no plano revisado:** `ETP-002` (plano:73): "O manifesto usa encadeamento de hash append-only (`hash_anterior` + `hash_conteudo`), é fail-closed quando ausente ou corrompido e nunca é regenerado a partir da árvore atual: o hash da geração inicial é estampado como âncora imutável no `manifesto.md` durável de `docs/ciclos/ciclo-XX/` (gravado em `ETP-008`); divergência entre a âncora durável e o manifesto vivo gera `FIS-xxx` bloqueante, impedindo remoção ou regravação do próprio manifesto por agentes (`INV-003`)." Espelhado em `ETP-008` (plano:156), onde `ciclos_manifesto.py` estampa a âncora durável confrontada por `verificar_integridade_evidencias`.
- **Resultado:** `CUMPRIDO`

### PLN-003

- **Critério de Baixa:** A redação de `airlock.py`/`config.py` no plano inclui a validação da allowlist e o registro de exceções no envelope, impedindo que a allowlist converta o fail-closed de `INV-005` (NORMATIVA.md:42) em opt-out silencioso.
- **Evidência no plano revisado:** `ETP-001` (plano:59): entradas de `[airlock].ignorar_termos`/`ignorar_padroes` que casem com os padrões sensíveis do Airlock (PEM, JWT, `AKIA`/`ASIA`, `ghp_`/`sk-`/`AIza`/`xox`, CPF, CNPJ, e-mail ou telefone) ou cuja regex seja mais ampla que um literal específico do domínio "preenchem `erro_critico` (fail-closed) e nunca são aplicadas". `ETP-002` (plano:72): `validar_allowlist_airlock` rejeita com erro crítico fail-closed e "toda exceção efetivamente aplicada a um artefato sanitizado é listada em `excecoes_aplicadas` no envelope `DTC-001` do artefato, impedindo que a allowlist converta `INV-005` em opt-out silencioso".
- **Resultado:** `CUMPRIDO`

### PLN-004

- **Critério de Baixa:** O texto de `runner.py` em `ETP-003` contém as quatro obrigações de proteção da credencial e a parametrização do agente/credencial, sem acoplar o núcleo a um CLI específico.
- **Evidência no plano revisado:** `ETP-003` (plano:85), em `ambiente_agente`: diretório temporário criado com permissão `0o700`; cópia de credencial com `0o600`; remoção "em `finally` e no handler de `SIGTERM`/`Ctrl+C` da mesma etapa"; caminho "nunca é gravado em telemetria, logs, manifestos nem mensagens de erro"; "o Airlock exclui esse diretório de qualquer egresso". Parametrização: arquivos declarados em `[dominio].arquivos_credencial` do `.bora.toml`/`pack.toml` e `[dominio].agente_cli`, "sem hardcode de agente específico em `bora/core/`, `INV-002`". As quatro obrigações e a declarabilidade estão presentes.
- **Resultado:** `CUMPRIDO`

### PLN-005

- **Critério de Baixa:** O plano descreve a sanitização do perfil antes da injeção em prompt, atendendo `DTC-001` (NORMATIVA.md:137: todo artefato "gerado ou injetado em prompts" passa pelo Airlock no ponto de escrita).
- **Evidência no plano revisado:** `ETP-004` (plano:99): "O perfil persistido e a versão injetada em prompts passam por `sanitizar_texto_airlock` no ponto de escrita (`DTC-001`), contendo apenas padrões decisórios do próprio operador." Espelhado em `ETP-007` (plano:138): "O perfil injetado via `--perfil` em `auditar.py` e `deliberar.py` passa por `sanitizar_texto_airlock` antes da injeção no prompt (`DTC-001`)."
- **Resultado:** `CUMPRIDO`

### PLN-006

- **Critério de Baixa:** O plano elimina a contradição entre o default `permitir_scripts_pack=False` (plano:59), a regra de packs externos (plano:111) e o critério `bora eval --deterministico --pack relatorio` com exit 0 (DIR-011/CTN-006), descrevendo um caminho de execução determinável para os sensores `paridade_dados.py` e `citacoes_estrutura.py` sem falso bloqueio das fixtures do pack.
- **Evidência no plano revisado:** `ETP-005` (plano:111): packs embutidos (`bora/packs/<nome>/`, identificados pela origem no diretório do pacote instalado) têm `script` resolvido "exclusivamente a partir do diretório do pack carregado, como caminho relativo validado contra traversal (nunca `shutil.which` para caminho relativo nem string free-form)" e conferido contra SHA-256 do `pack.toml`; packs externos exigem `[dominio].permitir_scripts_pack = true` + hash, "preservando `RGN-003`". `ETP-005` (plano:112) e `ETP-010` (plano:184): guardas de imutabilidade de `evidencias/` resolvem `diretorios` "exclusivamente a partir da raiz do projeto-alvo (nunca dentro de `fixtures_eval/` ou `bora/packs/`)"; os sensores do pack piloto "dispensam `[dominio].permitir_scripts_pack`, que permanece default `false` e aplicável apenas a packs externos". A contradição está resolvida e o caminho de execução dos dois sensores é determinável.
- **Resultado:** `CUMPRIDO`

### PLN-007

- **Critério de Baixa:** Nenhum subcomando registrado no plano carece de módulo implementador em algum `ETP-xxx`, e todo código de saída asserido em teste (`0`, `1`, `2`, `3`, `4`, `130`) possui semântica definida no plano ou em `docs/NORMATIVA.md`, respeitando o MODO ESCOPO ESTRITO (todo artefato acionável com vínculo a DIR/DOS).
- **Evidência no plano revisado:** `ETP-009` (plano:172): a string `empacotar` não ocorre no plano; a lista de subcomandos registra apenas `--version`, `init` (`init_projeto.py`), `conceber` (`conceber.py`, `ETP-006`), `auditar`/`consolidar`/`deliberar`/`normatizar`/`planejar` (`ETP-007`), `executar`/`fechar`/`rastrear` (`ETP-008`), `status`/`validar`/`doctor` (`ETP-009`), `pack`/`eval`/`visual` (`ETP-005`), `perfil-decisor` (`perfil_decisor.py`, `ETP-004`) — todos com módulo em algum `ETP-xxx`. `ETP-009` (plano:173): a asserção cobre somente `0`, `1`, `2`, `4`, `130`, "com semântica definida: `0` sucesso, `1` erro de uso/validação de argumentos, `2` bloqueio fail-closed (Airlock, validação estrita ou Cadeia de Prova), `4` trava concorrente (`CODIGO_TRAVA_CONCORRENTE`), `130` interrupção por `SIGTERM`/`Ctrl+C`"; o código `3` foi removido da lista.
- **Resultado:** `CUMPRIDO`

### PLN-008

- **Critério de Baixa:** Nenhum arquivo existente sob `fixtures/relatorio_exemplo/evidencias/` consta como alvo editável/criável de ETP alguma, eliminando a contradição com plano:211, com a vedação de deliberação (deliberacao-ciclo-01.md:137) e o risco a `INV-003` (Pétrea) no fluxo de commit restrito aos alvos da Fase 4.
- **Evidência no plano revisado:** `ETP-010` (plano:181): a lista de Alvos não contém `fixtures/relatorio_exemplo/evidencias/indicadores_trimestrais.csv` nem `notas_campo.md`; o único arquivo novo sob `fixtures/relatorio_exemplo/` é `modelo/relatorio.md`. `ETP-010` (plano:182) declara no Fora de Escopo: "não alterar nenhum byte sob `fixtures/relatorio_exemplo/evidencias/` (os arquivos pré-existentes ali são somente insumos read-only, nunca alvos de escrita)", reiterado no critério de aceite (plano:189) e na Seção 5 (plano:211).
- **Resultado:** `CUMPRIDO`

### PLN-009

- **Critério de Baixa:** O plano descreve o cenário Dado/Quando/Então exigido por `CTN-012` (NORMATIVA.md:295: fixture com "rascunho de relatório com divergência numérica proposital"), o teste deixa de passar trivialmente sobre uma fixture sem relatório, e a suíte permanece idempotente (sem `.git` aninhado nem working tree suja em `fixtures/`).
- **Evidência no plano revisado:** `ETP-010` (plano:181) inclui o alvo novo `fixtures/relatorio_exemplo/modelo/relatorio.md`; (plano:189) descreve o fluxo como Dado/Quando/Então: "dado `fixtures/relatorio_exemplo/` com `indicadores_trimestrais.csv` e o novo rascunho `fixtures/relatorio_exemplo/modelo/relatorio.md` contendo âncora `<!-- fonte: indicadores_trimestrais.csv#linha:col -->` com valor numérico propositalmente divergente do CSV, quando `paridade_dados.py` executa sobre cópia temporária da fixture, então bloqueia com evidência exata `arquivo:linha` antes de qualquer fluxo limpo; após a correção da divergência na cópia temporária, o fluxo `bora init --pack relatorio --auto-git` → `bora doctor` → `bora validar` executado na cópia em diretório temporário retorna 0", com idempotência declarada ("sem `.git` aninhado nem working tree suja em `fixtures/`").
- **Resultado:** `CUMPRIDO`

## 3. Observações

- Nenhuma violação flagrante da `NORMATIVA.md` foi introduzida pelas correções: o plano não reintroduz opção rejeitada pelo decisor, não trata norma `Revogada` como ativa (plano:157 ignora `Vigência: Revogada`), não omite regra criada ou alterada no ciclo (matrizes de cobertura plano:16-47 cobrem os 14 `DIR-xxx`) e não planeja alteração do `.gitignore` do repositório, de `docs/auditoria/_arquivo/` ou de `docs/planos/` — a criação de `.gitignore` em `ETP-009` (plano:169) refere-se ao projeto-alvo inicializado por `bora init`, comportamento previsto em `DIR-007`, e o Elo 3 (plano:142) bloqueia alteração não autorizada de `.gitignore`/`evidencias/`.
- Não bloqueante: o plano mantém a referência ao contrato `[arquitetura].proibir_import` do `.codar.toml` (plano:210) sem consumidor no motor, e `ETP-007`/`ETP-010` excedem `max_arquivos_por_etapa=6` sem dispensa motivada declarada — ambos já registrados como notas não bloqueantes no arquivo de exigências (R1-003/R3-006, R3-004); não constituem `PLN-xxx` novo.
- Não bloqueante: `docs/auditoria/consolidado/dossie-consolidado.md`, citado como insumo e prioridade P4 em `planejar.py` (plano:142), segue inexistente no repositório (nota R1-002/R3-009 das exigências), sem impacto material nos critérios de baixa julgados.

## 4. Veredito

STATUS_GATE: APROVADO
