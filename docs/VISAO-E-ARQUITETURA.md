# Visão e Arquitetura do `bora-cli`

## 1. Propósito e Limites Explícitos

O `bora-cli` é um motor determinístico de governança e produção controlada de
artefatos técnicos sobre arquivos e ferramentas de linha de comando no Linux.
Ele coordena agentes CLI externos, valida invariantes deterministicamente (0
tokens), exige deliberação humana sobre incertezas e escolhas materiais, e
registra uma cadeia auditável da evidência bruta até a entrega final.

**O que o `bora-cli` explicitamente NÃO é:**

- Não é um framework de agentes nem um cliente HTTP de LLMs: ele orquestra
  agentes CLI externos como subprocessos isolados (`shell=False`).
- Não usa RAG vetorial nem banco de embeddings: exploração e consultas sobre
  projetos grandes acontecem em funil por busca lexical (`rg`), índices
  estruturais e *progressive disclosure*.
- Não tem servidor web nem interface SPA: revisão visual humana acontece via
  terminal (`rich`/ANSI/plain), Telegram opcional e Caderno HTML estático
  autocontido.
- Não adiciona dependências Python pesadas: restringe-se à biblioteca padrão do
  Python 3.11+ e `rich`.

## 2. Fronteira Estrutural: Núcleo × Pacotes de Domínio

```mermaid
flowchart TD
    CLI["bora/cli.py<br/>Interface de linha de comando"] --> CORE["bora/core/<br/>Núcleo 100% agnóstico de domínio"]
    CORE -->|"carrega pack.toml + SKILL.md"| PACKS["bora/packs/<nome>/<br/>Pacotes de Domínio"]
    CORE -->|"executa subprocesso shell=False"| AG["Agente CLI externo<br/>(ex.: kilo, claude, codex)"]
    CORE -->|"executa contrato JSON"| SENS["Sensores & Renderizadores CLI<br/>(typst, vale, pdftotext, resvg, ...)"]
```

**Regra estrutural inviolável (`INV-002`):** nenhum módulo em `bora/core/` pode
importar `bora/packs/` ou embutir lógica específica de um domínio. Toda
especificidade de domínio entra por contrato declarativo via `pack.toml`.

### 2.1 Árvore de Módulos Alvo

```text
bora/
├── __init__.py
├── cli.py                       # Entrypoint enxuto e despacho de subcomandos
├── core/
│   ├── caminhos.py              # Caminhos, escrita atômica (fsync arq+dir), flock, XDG, ISO-8601 local
│   ├── config.py                # Parser tipado congelado do .bora.toml (fail-closed em seções críticas)
│   ├── runner.py                # Execução de agentes CLI (shell=False, SIGTERM, process groups,
│   │                            # isolamento SQLite/XDG, sessao_dir, MAX_ARG_STRLEN, telemetria)
│   ├── progresso.py             # Heartbeat periódico (SinalDeVida)
│   ├── terminal.py              # Renderização rich / ANSI / texto puro
│   ├── airlock.py               # Sanitização determinística, lista de exceções, bloqueio fail-closed
│   ├── notificador.py           # Terminal + Telegram multimodal (sendMessage/sendPhoto/sendDocument, stdlib)
│   ├── evidencias.py            # Camada 1: manifesto SHA-256 imutável de evidencias/, alerta/strip EXIF
│   ├── diff_semantico.py        # Diff estrutural JSON/YAML/XML/CSV + proteção de binários
│   ├── git_workspace.py         # Operações Git seguras, branch do ciclo, commit restrito aos alvos
│   ├── packs.py                 # Carregador/validador de pack.toml e skills/*/SKILL.md (progressive disclosure)
│   ├── sensores.py              # Barramento universal de sensores CLI (DTC-011), baseline de métricas, anti-reward hacking
│   ├── visual.py                # Inspeção visual determinística SVG (XML) e PDF (poppler/diff-pdf) + baseline
│   ├── diretriz.py              # Contrato vinculante DIR-xxx, hash, escopo estrito e Linter de Diretriz
│   ├── conceber.py              # Fase 0: entrevista socrática grounded no projeto (cache-first + retomada)
│   ├── pauta.py                 # Ficha decisória (4 naturezas incl. INCERTEZA_FACTUAL), norma culta, vedações
│   ├── petreas.py               # Cláusulas Pétreas (hash, cadeia append-only, EARS configurável, multi-desbloqueio)
│   ├── perfil_decisor.py        # Agregação read-only multi-projeto de preferências (conselho, não autoridade)
│   ├── auditar.py               # Fase 1: execução paralela Zero-Dependency das lentes do pack + empacotamento
│   ├── consolidar.py            # Índice determinístico + consolidação transversal
│   ├── deliberar.py             # Fase 2: Rodada 0 (incertezas) + deliberação interativa (? / V / M / E / X)
│   ├── normatizar.py            # Atualização cumulativa de NORMATIVA.md + Decreto do Ciclo + Elos 1 e 2
│   ├── planejar.py              # Fase 3: contexto priorizado, 3A->3B->3C, banca revisora, Gate e importação híbrida
│   ├── validar_plano.py         # Linter simbólico de plano + Elo 3 da Cadeia de Prova Legislativa
│   ├── executar.py              # Fase 4: DAG de ETP-xxx, sensores, verificadores, Circuit Breaker, checkpoint de pausa
│   ├── fechar.py                # Fase 5: trava epistemológica, Caderno HTML, Sign-Off exato e arquivamento
│   ├── ciclos_manifesto.py      # Camada durável em docs/ciclos/ciclo-XX/ e manifesto commit->ETP
│   ├── caderno_html.py          # Gerador HTML estático autocontido de revisão/Sign-Off (stdlib pura)
│   ├── rastrear.py              # Rastreabilidade read-only de Cláusulas Pétreas até evidências do pack
│   ├── validar.py               # Validação determinística read-only (0 tokens) das Fases 0 a 5 e artefatos
│   ├── eval_pack.py             # Bancada determinística de avaliação de packs sobre golden fixtures
│   ├── init_projeto.py          # Auto-configuração segura (`bora init --pack <nome> --auto-git`)
│   ├── doctor.py                # Diagnóstico 0 tokens do ambiente, pack ativo e ferramentas opcionais
│   └── status.py                # Visão consolidada das Fases 0 a 5 e telemetria
└── packs/
    └── relatorio/               # Primeiro pack piloto embutido (Ciclo 01)
        ├── pack.toml
        ├── skills/
        │   └── relatorio-auditavel/
        │       └── SKILL.md
        ├── prompts/
        │   ├── auditores/
        │   ├── revisores/
        │   └── verificadores/
        ├── sensores/
        │   ├── paridade_dados.py
        │   └── citacoes_estrutura.py
        └── fixtures_eval/       # Golden fixtures com defeitos plantados para `bora eval`
```

## 3. Modelo de Três Camadas de Artefato e Armazenamento

Em qualquer projeto-alvo governado pelo `bora`:

| Camada | Local padrão | Versionamento Git | Regra |
|---|---|---|---|
| **1. Evidência Bruta Imutável** | `evidencias/` | Opcional (binários pesados no `.gitignore`) | Protegida por manifesto SHA-256 fora da árvore; **nenhum agente pode modificar ou apagar** em nenhuma fase. |
| **2. Representação Intermediária (IR)** | `modelo/` (ou caminhos do pack) | **Versionado em Git** | Arquivos textuais estruturados (`.json`, `.yaml`, `.typ`, `.md`, `.xml`, `.csv`) editados na Fase 4 e comparados por diff textual + semântico. |
| **3. Artefato Renderizado** | `saida/` | Opcional | Produzido deterministicamente por comando de renderização (`typst compile`, `pandoc`, etc.) e auditado por sensores visuais/estruturais. |
| **Governança Durável** | `docs/NORMATIVA.md`, `docs/ciclos/ciclo-XX/` | **Versionado em Git** | Constituição viva, plano, deliberação, riscos residuais, selo de gate e manifesto do ciclo. |
| **Runtime Efêmero** | `.bora/runtime/` e `.bora/arquivo/` | **Ignorado pelo Git** | Logs, prompts temporários, diffs, pareceres brutos e histórico arquivado; nunca citados em commits ou entregas finais. |

## 4. Arquitetura da Fase 0 (`bora conceber`) — Concepção sem Dump

Para projetos grandes onde um dump integral é inviável:

1. **Semente Congelada (0 tokens, ≤ 25 KiB):** gerada no Turno 0 e nunca
   mutada durante a entrevista (árvore resumida, mapa do pack, índice de
   Cláusulas Pétreas de `docs/NORMATIVA.md`, últimos commits/manifestos e
   inventário dos arquivos passados via `--insumo`).
2. **Protocolo Universal Cache-First:** estado persistido em
   `.bora/runtime/consolidado/_concepcao_sessao.json` com escrita atômica. Cada
   turno monta o prompt em ordem byte-estável:
   `[Instruções Estáticas] + [Semente Congelada] + [Histórico Append-Only Turnos 1..N-1] + [Entrada Atual]`.
   Garante aproveitamento máximo de *prefix caching* em qualquer agente CLI,
   com retomada após `Ctrl+C` (`--retomar`) e proteção contra `MAX_ARG_STRLEN`.
3. **Aceleração Opcional por Sessão/Anexos:** quando o agente CLI suporta
   sessão persistente ou anexos (`--session` / `--file`), `runner.py` aceita
   `sessao_dir` dedicado em estado protegido (mantendo diretórios temporários
   isolados nas chamadas paralelas).
4. **Linter Determinístico da Diretriz (0 tokens):** antes de gravar a diretriz
   final, valida as 5 seções obrigatórias, gera IDs `DIR-xxx`, alerta sobre
   critérios vagos sem condição verificável, confere existência física dos
   caminhos/insumos citados e detecta conflito prévio com Cláusulas Pétreas.

## 5. Contrato de Pacotes de Domínio (`pack.toml`) e Sensores CLI

### 5.1 Descoberta e Segurança de Packs
Precedência: `.bora/packs/<nome>/` (projeto) → `~/.config/bora/packs/<nome>/`
(usuário) → `bora/packs/<nome>/` (embutidos). Manifestos usam exclusivamente
TOML (`tomllib` da stdlib). Scripts de packs externos exigem opt-in explícito
(`[dominio].permitir_scripts_pack = true`) e verificação de SHA-256.

Cada pack pode incluir `skills/<nome>/SKILL.md` (padrão aberto *Agent Skills*),
carregados com *progressive disclosure*: apenas `name` e `description` entram
no cabeçalho inicial; corpo e referências são consultados sob demanda.

### 5.2 Contrato Universal de Sensor CLI
Todo sensor determinístico (embutido no pack ou declarado em `.bora.toml`)
recebe argumentos padronizados (`--projeto`, `--diff`, `--evidencias`,
`--ciclo`), roda via `shutil.which` + `shell=False` + timeout e imprime JSON no
`stdout`:

```json
{
  "schema_version": 1,
  "origem": "pack-relatorio:paridade_dados",
  "hash_referencia": "<HEAD>",
  "timestamp_iso_local": "2026-12-30T10:00:00-03:00",
  "selo": "STATUS_PARIDADE_DADOS_DETERMINISTICO",
  "status": "APROVADO | ALERTA | BLOQUEADO | NAO_APLICAVEL | FERRAMENTA_AUSENTE",
  "metricas": {"indicadores_verificados": 12, "divergencias": 0},
  "detalhes": ["..."],
  "fis": [
    {
      "titulo": "Valor numérico diverge da tabela fonte",
      "evidencia": "modelo/relatorio.typ:42 vs evidencias/indicadores.csv:3",
      "exigencia": "Corrigir o valor no texto para corresponder ao CSV imutável."
    }
  ]
}
```

Sensores com `status = "BLOQUEADO"` geram `FIS-xxx` automáticos que barram o
commit da etapa mesmo com aprovação dos Verificadores LLM. Sensores podem ser
configurados como `consultivo` (padrão) ou `bloqueante` (`--estrito` promove
alertas bloqueáveis).

## 6. Perfis de Cerimônia Adaptativos

| Nível | Quando usar | Lentes Fase 1 | Revisores Fase 3 | Verificadores Fase 4 | Núcleo Inviolável |
|---|---|---:|---:|---:|---|
| `rapido` | Ajustes curtos (≤ 2 etapas, sem tocar Pétreas) | 0 (direto da Fase 0) | 0 (pré-gate 0 tokens) | 1 (modelo independente) | Read-Only Guard, Pétreas, Sensores 0 tokens, Airlock, Trava Epistemológica, Manifesto Durável |
| `enxuto` | Default de packs focados (ex.: `pack-relatorio`) | 3–5 lentes do pack | 1 independente + pré-gate | 2 independentes | Idem |
| `completo` | Projetos grandes ou críticos | Todas do pack | 3 independentes + Juiz | 3 independentes | Idem |

## 7. Primeiro Pack Piloto (`pack-relatorio`) e Evolução Futura

O Ciclo 01 valida o núcleo inteiro com **`pack-relatorio`** (relatórios
técnicos e laudos auditáveis):

- **Lentes de Diagnóstico (4):** *Fidelidade aos Dados e Evidências*,
  *Estrutura, Coesão e Normas Editoriais*, *Incertezas, Lacunas e Premissas* e
  *Riscos de Privacidade, Sigilo e Apresentação*.
- **Sensores Determinísticos:**
  1. `paridade_dados`: cruza números/percentuais/totais ancorados no texto
     (`.typ`/`.md`) contra os CSV/JSON imutáveis em `evidencias/`;
  2. `citacoes_estrutura`: verifica seções obrigatórias, citações a anexos/tabelas
     e ausência de placeholders (`TBD`, `TODO`, `???`) ou fabricação sobre
     campos marcados `INCERTEZA_FACTUAL`;
  3. Adaptadores opcionais: `typst compile` (renderização PDF/PNG), `vale`
     (terminologia/estilo) e `visual.py` backend PDF (`pdfinfo`/`pdftotext`/
     `pdftoppm`/`diff-pdf`).
- **Bancada `bora eval --deterministico`:** golden fixtures com defeitos
  plantados (número adulterado frente ao CSV, evidência editada, dado borrado
  inventado sem confirmação, citação quebrada) provando em 0 tokens que o pack
  bloqueia todos os defeitos.

Packs futuros (como engenharia elétrica com fotos/rascunhos de campo →
QElectroTech/SVG/NBR 5410, infraestrutura IaC ou software) entram nos ciclos
seguintes como diretórios em `bora/packs/` **sem alterar `bora/core/`**.
