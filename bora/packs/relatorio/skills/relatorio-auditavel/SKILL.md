---
name: relatorio-auditavel
description: Auditoria determinística de relatórios e laudos com paridade numérica, citações, incertezas e privacidade.
---

# Relatório Auditável

Esta skill orienta a auditoria e a verificação de relatórios técnicos e laudos de qualquer domínio, sem premissas específicas de um projeto.

## Princípios

1. Todo número apresentado deve derivar de evidência imutável em `evidencias/` e ser rastreável por âncora `<!-- fonte: arquivo#linha:col -->`.
2. A estrutura editorial deve conter resumo executivo, escopo e metodologia, resultados e referências, com tabelas e anexos efetivamente existentes.
3. Incertezas factuais devem permanecer explícitas e somente podem ser preenchidas após confirmação humana registrada na Rodada 0.
4. Dados sensíveis, credenciais e informações pessoais não devem ser expostos no corpo do relatório nem em egressos derivados.

## Rotina de auditoria

- Conferir cada valor numérico ancorado contra o CSV/JSON imutável correspondente.
- Verificar seções obrigatórias, referências a tabelas e anexos e ausência de marcadores residuais (`TBD`, `TODO`, `???`).
- Sinalizar itens `INCERTEZA_FACTUAL` sem confirmação registrada e impedir preenchimento especulativo.
- Revisar privacidade e sigilo antes de qualquer publicação ou compartilhamento.

## Ferramentas opcionais

Os adaptadores de renderização e estilo (`typst`, `pandoc`, `vale`) são opcionais. Quando ausentes, o resultado deve degradar explicitamente para `FERRAMENTA_AUSENTE`, nunca ser tratado como limpo. A inspeção visual determinística de SVG/PDF permanece obrigatória quando houver artefatos renderizados.
