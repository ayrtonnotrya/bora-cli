# Doutrina Normativa e Processo Legislativo do `bora-cli`

Este documento estabelece o regime de autoridade, vigência, desambiguação
factual e prova determinística que governa todos os ciclos executados pelo
`bora-cli`, independentemente do Pacote de Domínio ativo.

## 1. Hierarquia das Fontes e Prevalência da Lei Nova

```mermaid
flowchart TD
    E["0. Evidências Brutas Imutáveis (evidencias/)<br/>Fatos primários bloqueados por SHA-256"]
    D0["1. Diretriz Vinculante do Operador (Fase 0)<br/>Itens DIR-xxx + Critérios de Aceite"]
    V["2. Deliberação Humana do Ciclo (Fase 2)<br/>Rodada 0 (Fatos Confirmados) + Decisões (Lei Nova)"]
    DEC["3. Decreto do Ciclo (deliberacao-ciclo-XX.md / delta.md)<br/>Ata + Delta Normativo + Escopo Aprovado + Vedações"]
    N["4. Constituição Vigente (docs/NORMATIVA.md)<br/>Lei Nova substitui ou revoga Lei Antiga conflitante"]
    P["5. Plano de Execução (plano-implementacao-ciclo-XX.md)<br/>Subordinado ao Decreto, às Vedações e à Lei Nova"]
    X["6. Execução, Guardas Determinísticos e Fechamento (Fases 4–5)"]

    E & D0 --> V
    V --> DEC
    DEC --> N
    DEC & N --> P
    P --> X
```

1. **Constituição Vigente (`docs/NORMATIVA.md`) e Cláusulas Pétreas:**
   normas marcadas como `Vigência: Pétrea (Produção)` / `Cláusula Pétrea: Sim`
   prevalecem sobre qualquer diretriz ou decisão comum; só podem ser alteradas
   ou revogadas por ato humano explícito e individualizado
   (`--desbloquear-petrea <ID> --motivo "<justificativa>"`).
2. **Diretriz Vinculante do Operador (`DIR-xxx`):** define o alvo obrigatório
   do ciclo. Omitir, adiar ou reduzir um `DIR-xxx` exige `VETO_DIRETRIZ`
   fundamentado em conflito normativo material. Com diretriz ativa, o escopo
   **estrito** é o padrão.
3. **Deliberação Humana do Ciclo (Lei Nova):** resolve incertezas factuais e
   dilemas de política/escopo; prevalece sobre normas ordinárias anteriores.
4. **Plano e Execução:** atos estritamente subordinados. Jamais criam norma,
   reabilitam alternativa rejeitada ou servem para inferir deliberação.

### 1.1 Princípio da Substituição Explícita

Não coexistem duas regras ativas contraditórias em `docs/NORMATIVA.md`. Toda
decisão conflitante com preceito anterior altera o bloco original in-place com
`Vigência: Ativa (Alterada no Ciclo <CICLO>)` ou o revoga com
`Vigência: Revogada no Ciclo <CICLO> (substituída por <ID>)`. IDs históricos
nunca são apagados nem reutilizados; normas revogadas deixam imediatamente de
produzir efeitos sobre planejamento, execução e rastreabilidade.

## 2. Taxonomia de Itens e Anatomia da Decisão Humana

Todo achado consolidado (`DOS-xxx`) recebe exatamente uma de quatro naturezas:

| Natureza | Papel | Encaminhamento |
|---|---|---|
| `INCERTEZA_FACTUAL` | Dado ausente, ilegível ou contraditório em evidência bruta | **Rodada 0** da Fase 2: confirmação factual do operador (grava `fatos-confirmados-ciclo-XX.md`). |
| `DELIBERACAO_POLITICA_NEGOCIO` | Escolha humana de escopo, norma, risco ou critério | Rodadas de decisão na Fase 2 com opções `[A]`/`[B]`/`[C]` e recomendação única. |
| `DIRETRIZ_TECNICA_RECOMENDADA` | Solução técnica convergente sem dilema de negócio | Homologação técnica em lote com alternativa explícita. |
| `CORRECAO_TECNICA_UNANIME` | Defeito objetivo sem trade-off | Direto para o escopo aprovado da Fase 3. |

### 2.1 Resoluções Canônicas e Ficha Decisória

Cada item submetido à deliberação recebe resolução explícita em
`APROVADA`, `ADIADA` ou `DESCARTADA`, com cinco campos obrigatórios gravados
sem truncamento:

1. **Resolução:** `APROVADA` | `ADIADA` | `DESCARTADA`.
2. **Escolha vencedora:** letra/identificador e enunciado integral.
3. **Condicionantes do decisor:** reescritas em **norma culta da língua
   portuguesa (PT-BR)**, eliminando abreviações e coloquialismos sem alterar o
   sentido técnico.
4. **Vedações (opções rejeitadas):** alternativas preteridas que passam a ser
   proibição vinculante para a Fase 3 e a Fase 4.
5. **Impacto normativo:** IDs criados, alterados, revogados ou mantidos.

## 3. Equivalência Causal entre Ritos (CLI e Modo Híbrido)

Em qualquer modo de operação, a ordem causal é única e imutável:

`Concepção (Fase 0) → Diagnóstico (Fase 1) → Deliberação (Fase 2A) → Decreto e Delta Normativo (Fase 2B) → Constituição (Fase 2C) → Planejamento Subordinado (Fase 3) → Execução e Guardas (Fase 4) → Fechamento e Sign-Off (Fase 5)`.

No Modo Híbrido externo, o Prompt 1 conduz a deliberação, o **Prompt 2** gera
obrigatoriamente primeiro o `delta.md` (Decreto e Lei Nova) e somente o
**Prompt 3** gera o `plano.md` subordinado. É proibido inferir escopo ou
decisões a partir de um plano; a reimportação sincroniza atomicamente pauta,
decreto, constituição e plano sob trava única com rollback integral em falha.

## 4. Prioridade de Contexto no Planejamento

Sob orçamento de bytes, o recorte de contexto da Fase 3 protege informações na
seguinte ordem estrita (truncando primeiro P4, depois P3):

1. **P1 — Ata das Decisões, Fatos Confirmados da Rodada 0 e Vedações do Ciclo**;
2. **P2 — Lei Nova (normas criadas ou alteradas no ciclo)**;
3. **P3 — Lei Antiga Vigente Aplicável (excluindo revogadas)**;
4. **P4 — Fichas do Dossiê e Topologia de Artefatos**.

## 5. Cadeia de Prova Legislativa (3 Elos Fail-Closed)

1. **Elo 1 (Pauta ↔ Decreto):** 100% dos itens possuem resolução explícita;
   opções vencedoras coincidem; nenhum item `PENDENTE`/`ADIADA`/`DESCARTADA`
   entra na Seção 4 (Escopo Obrigatório); todos os `ADIADA`/`DESCARTADA`
   constam na Seção 5 (Fora de Escopo e Vedações).
2. **Elo 2 (Decreto ↔ Constituição):** criações, alterações e revogações do
   Delta correspondem exatamente às vigências em `docs/NORMATIVA.md`; nenhuma
   Cláusula Pétrea alterada sem registro auditado de desbloqueio.
3. **Elo 3 (Decreto/Constituição ↔ Plano):** 100% dos `DIR-xxx`, `DOS-xxx`
   aprovados e normas da Lei Nova estão cobertos por `ETP-xxx`; nenhum item
   vedado, norma revogada ou arquivo protegido (`.gitignore`, `evidencias/`,
   arquivos de governança) é alvo de escrita sem autorização expressa.

## 6. Trava Epistemológica e Camada Durável

Análise estática ou relato textual de agente nunca substituem execução real de
verificação. Sem verificação dinâmica global na Fase 5, `APTO_PARA_SIGNOFF` é
rebaixado automaticamente para `APTO_COM_RESSALVAS`; falha de verificação força
`BLOQUEADO`. O núcleo decisório de cada ciclo é preservado de forma durável em
`docs/ciclos/ciclo-XX/` com `manifesto.md`; caminhos efêmeros de runtime nunca
vazam para commits, entregas finais ou documentação viva.
