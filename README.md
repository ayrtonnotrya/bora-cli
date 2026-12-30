# bora-cli

Motor determinístico de **concepção, auditoria, governança normativa,
planejamento e execução controlada** sobre arquivos e ferramentas de linha de
comando no Linux.

O `bora` separa **raciocínio assistido por IA** de **verificação determinística
e autoridade humana**. Ele não é restrito a código-fonte: qualquer projeto
baseado em arquivos e ferramentas Linux — relatórios técnicos, diagramas de
engenharia, análises de dados, infraestrutura ou software — pode ser governado
por meio de **Pacotes de Domínio (`Domain Packs`)**.

## Idioma Oficial

A CLI, os prompts, os artefatos de governança e toda a documentação oficial
adotam **PT-BR (português do Brasil)** como idioma único. Apenas
identificadores de máquina (`DIR-xxx`, `INV-xxx`, `RGN-xxx`, `ETP-xxx`,
`STATUS_*`) permanecem em ASCII.

## Filosofia

1. **Determinismo antes do LLM:** contagens, integridade de evidências,
   validações de normas, checagens geométricas/visuais, commits e selos de gate
   são calculados em Python e por ferramentas CLI locais (0 tokens).
2. **Três Camadas de Artefato:** **Evidência Bruta Imutável** (`evidencias/`,
   protegida por SHA-256) → **Representação Intermediária Semântica** (JSON,
   YAML, Markdown, Typst, XML versionados em Git) → **Artefato Renderizado**
   (PDF, SVG, DOCX, BOM).
3. **Concepção Integrada (Fase 0):** projetos grandes não exigem dump integral
   para escrever uma boa diretriz. O `bora conceber` entrevista o operador
   explorando o projeto em funil, valida conflitos com Cláusulas Pétreas e gera
   uma diretriz vinculante (`DIR-xxx`).
4. **Honest Stop (Anti-Fabricação):** dado ausente, borrado ou contraditório em
   evidências de entrada nunca é "chutado" — vira `INCERTEZA_FACTUAL` na
   Rodada 0 de deliberação humana (no terminal ou via Telegram).
5. **Zero Bloat:** biblioteca padrão do Python 3.11+ e `rich` como única
   dependência obrigatória. Todas as ferramentas externas de domínio (`typst`,
   `vale`, `pdftotext`, `resvg`, etc.) são opcionais, invocadas com
   `shell=False` e timeout explícito.

## As 6 Fases (0 a 5)

```mermaid
flowchart LR
    F0["Fase 0<br/>Concepção<br/>conceber"] --> F1["Fase 1<br/>Diagnóstico<br/>auditar + consolidar"]
    F1 --> F2["Fase 2<br/>Governança<br/>deliberar + normatizar"]
    F2 --> F3["Fase 3<br/>Planejamento<br/>planejar"]
    F3 --> F4["Fase 4<br/>Execução<br/>executar"]
    F4 --> F5["Fase 5<br/>Fechamento<br/>fechar"]
    F5 -->|"próximo ciclo"| F0
```

O nível de cerimônia adapta-se ao porte do trabalho (`--cerimonia rapido`,
`enxuto` ou `completo`), mantendo sempre invioláveis o Read-Only Guard, as
Cláusulas Pétreas, os guardas determinísticos, o Airlock e a trava
epistemológica do fechamento.

## Arquitetura: Núcleo vs. Pacotes de Domínio

- **`bora/core/` (Núcleo Agnóstico):** execução segura de agentes CLI,
  concepção interativa (Fase 0), escrita atômica com `fsync` e travas
  inter-processo, Airlock *fail-closed*, manifesto de evidências imutáveis,
  Cadeia de Prova Legislativa, Cláusulas Pétreas (EARS), barramento universal
  de sensores CLI, diffs semânticos, inspeção visual SVG/PDF, Caderno de
  Revisão HTML estático, Telegram multimodal, perfil do decisor e `bora eval`.
- **`bora/packs/` (Pacotes de Domínio):** diretórios declarativos (`pack.toml`
  + `skills/*/SKILL.md` + prompts + sensores CLI + golden fixtures). O primeiro
  pack embutido é o **`pack-relatorio`** (relatórios técnicos e laudos
  auditáveis com paridade numérica entre dados brutos e texto).

## Instalação (Desenvolvimento)

```bash
python3 -m pip install -e .
bora --version
python3 -m unittest discover -s tests -v
```

## Documentação

| Documento | Conteúdo |
|---|---|
| [Visão e Arquitetura](docs/VISAO-E-ARQUITETURA.md) | Princípios, arquitetura Núcleo × Packs, protocolo de sensores, Fase 0 cache-first e camadas de artefato. |
| [Doutrina Normativa](docs/DOUTRINA-NORMATIVA.md) | Hierarquia das fontes, anatomia da decisão em norma culta, Rodada 0 de incertezas e Cadeia de Prova Legislativa. |
| [Especificação Normativa](docs/NORMATIVA.md) | Constituição vigente do `bora-cli` (`INV-xxx`, `RGN-xxx`, `DTC-xxx`, `CTN-xxx`). |
| [Diretriz do Ciclo 01](docs/diretriz-ciclo-01.md) | Escopo vinculante (`DIR-xxx`) e critérios de aceite do MVP fundacional. |
