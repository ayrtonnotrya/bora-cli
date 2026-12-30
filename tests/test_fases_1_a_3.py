"""Testes das Fases 1 a 3 e da Cadeia de Prova Legislativa em 3 elos."""

from __future__ import annotations

import base64
import io
import json
import os
import subprocess
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

from bora.core import auditar as mod_auditar
from bora.core import consolidar as mod_consolidar
from bora.core import deliberar as mod_deliberar
from bora.core import normatizar as mod_normatizar
from bora.core import planejar as mod_planejar
from bora.core import validar_plano as mod_validar_plano
from bora.core.auditar import (
    MAX_ARG_STRLEN_BYTES,
    carregar_perfil_para_prompt,
    executar_auditoria,
    montar_pacote_auditoria,
    montar_prompt_lente,
    selecionar_lentes,
    truncar_prompt_seguro,
    validar_placeholders_pack,
)
from bora.core.consolidar import (
    classificar_natureza,
    consolidar_achados,
    gerar_indice_pack,
)
from bora.core.deliberar import (
    deliberar,
    executar_rodada_politica,
    executar_rodada_zero,
)
from bora.core.normatizar import (
    ItemDelta,
    aplicar_delta_normativo,
    normatizar,
    parse_delta_normativo,
    validar_consistencia_deliberacao,
    validar_elo_1_pauta_decreto,
    validar_elo_2_decreto_normativa,
)
from bora.core.packs import carregar_pack
from bora.core.planejar import (
    avaliar_pre_gate_cerimonia,
    contar_atomicidade,
    detectar_escalar_decisor,
    executar_pipeline_planejamento,
    importar_hibrido,
    planejar,
    preservar_plano_anterior,
    resolver_revisores,
)
from bora.core.validar_plano import (
    ContextoPlanejamento,
    ParteContexto,
    montar_contexto_planejamento,
    recortar_contexto_para_esqueleto,
    validar_plano_completo,
)

SKILL_BODY_SENTINEL = "CORPO_COMPLETO_DA_SKILL_NAO_DEVE_ENTRAR_NO_PROMPT"

NORMATIVA_TESTE = """# NORMATIVA — TESTE

## 1. Invariantes

### INV-001 — Primeira cláusula pétrea

- **Cláusula Pétrea:** Sim
- **Vigência:** Pétrea (Produção)
- **Enunciado:** QUANDO o motor executar, O SISTEMA DEVE preservar o invariante um.

### INV-002 — Segunda cláusula pétrea

- **Cláusula Pétrea:** Sim
- **Vigência:** Pétrea (Produção)
- **Enunciado:** QUANDO o motor gravar, O SISTEMA NÃO DEVE vazar segredo.

## 2. Regras

### RGN-001 — Regra antiga

- **Cláusula Pétrea:** Não
- **Vigência:** Ativa (Criada no Ciclo 00)
- **Enunciado:** QUANDO a etapa iniciar, O SISTEMA DEVE registrar o início.

### DTC-001 — Diretriz antiga

- **Cláusula Pétrea:** Não
- **Vigência:** Ativa (Criada no Ciclo 00)
- **Enunciado:** QUANDO um artefato for gerado, O SISTEMA DEVE registrar proveniência.
"""

DELIBERACAO_OK = """# DELIBERAÇÃO — CICLO 01

## 2. Ata das Deliberações

### DOS-001 — Item aprovado

- **Natureza:** DELIBERACAO_POLITICA_NEGOCIO
- **Resolução:** APROVADA
- **Escolha vencedora:** [A] Implementar regra nova.
- **Condicionantes do decisor:** Nenhum.
- **Vedações (opções rejeitadas):** Nenhuma.
- **Impacto normativo:** Cria RGN-010.

## 4. Escopo Obrigatório para o Planejador Técnico

| DOS | Natureza | Título |
|---|---|---|
| `DOS-001` | DELIBERACAO_POLITICA_NEGOCIO | Escopo aprovado |
"""

DELTA_RGN_010 = """### RGN-010 — Regra nova do ciclo

- **Ação:** Criada
- **Cláusula Pétrea:** Não
- **Enunciado:** QUANDO o ciclo planejar, O SISTEMA DEVE incluir a lei nova.
- **DOS de origem:** `DOS-001`
"""

PLANO_VALIDO = """# PLANO DE IMPLEMENTAÇÃO — CICLO 01

### ETP-001 — feat(core): implementar regra nova

- **DIR-007:** escopo da diretriz.
- **Leis:** `RGN-010`
- **Alvos e Wiring Real:** `bora/core/exemplo.py` (novo arquivo), `tests/test_exemplo.py`.
- **Critério:** `python3 -m unittest` retorna exit 0.
"""


def criar_projeto(base: Path, *, lentes: int = 3) -> Path:
    (base / ".bora.toml").write_text(
        '[dominio]\npack = "teste"\ncerimonia = "enxuto"\n',
        encoding="utf-8",
    )
    pack_dir = base / ".bora" / "packs" / "teste"
    (pack_dir / "prompts").mkdir(parents=True, exist_ok=True)
    (pack_dir / "prompts" / "lente1.md").write_text(
        "Prompt da lente 1 com {SIGLA_FONTE}.\n", encoding="utf-8"
    )
    skill_dir = pack_dir / "skills" / "guia"
    skill_dir.mkdir(parents=True, exist_ok=True)
    (skill_dir / "SKILL.md").write_text(
        "---\n"
        "name: guia-teste\n"
        "description: Descrição curta da skill de teste.\n"
        "---\n\n"
        f"{SKILL_BODY_SENTINEL}\n",
        encoding="utf-8",
    )
    lentes_toml = []
    siglas = ("ANA-001", "ANA-002", "ANA-003")
    for indice in range(lentes):
        lentes_toml.append(
            "\n".join(
                [
                    "[[lentes]]",
                    f'sigla = "{siglas[indice]}"',
                    f'titulo = "Lente {indice + 1}"',
                    f'descricao = "Analisa {{SIGLA_FONTE}} em modo {indice + 1}"',
                    'placeholders = ["{SIGLA_FONTE}"]',
                    'prompt = "prompts/lente1.md"',
                    "",
                ]
            )
        )
    (pack_dir / "pack.toml").write_text(
        "\n".join(
            [
                'versao = "1.0.0"',
                'sujeitos_ears = ["O SISTEMA"]',
                'padrao_evidencia = "arquivo:linha"',
                'cerimonia_padrao = "enxuto"',
                'extensoes_producao = [".py", ".md"]',
                'diretorios_producao = ["bora", "tests"]',
                'placeholders = ["{SIGLA_FONTE}"]',
                "",
                *lentes_toml,
            ]
        ),
        encoding="utf-8",
    )
    (base / "docs").mkdir(parents=True, exist_ok=True)
    (base / "docs" / "NORMATIVA.md").write_text(NORMATIVA_TESTE, encoding="utf-8")
    return base


def _iniciar_git_teste(projeto: Path) -> None:
    subprocess.run(
        ["git", "init", "-b", "main"], cwd=projeto, check=True, capture_output=True
    )
    subprocess.run(
        ["git", "config", "user.email", "teste@exemplo.com"],
        cwd=projeto,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "config", "user.name", "Teste"],
        cwd=projeto,
        check=True,
        capture_output=True,
    )
    subprocess.run(["git", "add", "-A"], cwd=projeto, check=True, capture_output=True)
    subprocess.run(
        ["git", "commit", "-m", "chore: base"],
        cwd=projeto,
        check=True,
        capture_output=True,
    )


class TestAuditar(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.raiz = criar_projeto(Path(self._tmp.name))
        self.pack = carregar_pack("teste", self.raiz)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_pack_carrega_e_valida_placeholders_e_evidencia(self) -> None:
        self.assertTrue(self.pack.ok, self.pack.erros)
        self.assertEqual(validar_placeholders_pack(self.pack), ())
        sem_padrao = replace(self.pack, padrao_evidencia="")
        self.assertTrue(validar_placeholders_pack(sem_padrao))
        sem_placeholder = replace(self.pack, placeholders=())
        self.assertTrue(validar_placeholders_pack(sem_placeholder))

    def test_cerimonia_seleciona_lentes_e_apenas_filtra(self) -> None:
        self.assertEqual(len(selecionar_lentes(self.pack, "rapido")), 1)
        self.assertEqual(len(selecionar_lentes(self.pack, "enxuto")), 3)
        self.assertEqual(len(selecionar_lentes(self.pack, "completo")), 3)
        filtradas = selecionar_lentes(self.pack, "enxuto", apenas=["ANA-002"])
        self.assertEqual([item["sigla"] for item in filtradas], ["ANA-002"])
        with self.assertRaises(ValueError):
            selecionar_lentes(self.pack, "invalida")

    def test_prompt_injeta_metadados_sem_corpo_e_perfil_sanitizado(self) -> None:
        lente = self.pack.lentes[0]
        prompt = montar_prompt_lente(
            self.pack,
            lente,
            projeto=self.raiz,
            ciclo="01",
            contexto="contexto de teste",
            perfil_sanitizado="padrão AKIAIOSFODNN7EXAMPLE seguro",
        )
        self.assertIn("Metadados SKILL.md", prompt)
        self.assertIn("Descrição curta da skill de teste.", prompt)
        self.assertNotIn(SKILL_BODY_SENTINEL, prompt)
        self.assertIn("arquivo:linha", prompt)
        self.assertIn("{SIGLA_FONTE}", prompt)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", prompt)
        self.assertIn("DADOS_NAO_CONFIAVEIS", prompt)

    def test_perfil_json_so_injeta_padroes_e_sanitiza_segredo(self) -> None:
        perfil = self.raiz / "perfil.json"
        perfil.write_text(
            json.dumps(
                {
                    "padroes": [
                        {"texto": "Preferir biblioteca padrão"},
                        {"texto": "Credencial AKIAIOSFODNN7EXAMPLE"},
                    ],
                    "nao_injetar": "MARCADOR_QUE_NAO_DEVE_IR_AO_PROMPT",
                }
            ),
            encoding="utf-8",
        )
        texto = carregar_perfil_para_prompt(perfil)
        self.assertIn("Preferir biblioteca padrão", texto)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", texto)
        self.assertNotIn("MARCADOR_QUE_NAO_DEVE_IR_AO_PROMPT", texto)

    def test_exclusividades_de_flags_retornam_exit_1(self) -> None:
        r1 = executar_auditoria(
            self.raiz, "01", perfil="x.json", apenas=["ANA-001"]
        )
        self.assertEqual(r1.codigo, 1)
        r2 = executar_auditoria(
            self.raiz, "01", perfil="x.json", desde="HEAD"
        )
        self.assertEqual(r2.codigo, 1)

    def test_desde_usa_git_real_e_executa_auditoria(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = criar_projeto(Path(tmp))
            _iniciar_git_teste(projeto)
            normativa = projeto / "docs" / "NORMATIVA.md"
            normativa.write_text(
                normativa.read_text(encoding="utf-8") + "\n<!-- alteracao -->\n",
                encoding="utf-8",
            )
            arquivos, erro = mod_auditar._arquivos_desde_ref(projeto, "HEAD")
            self.assertIsNone(erro)
            self.assertIn("docs/NORMATIVA.md", arquivos)
            saida = projeto / "pacote-desde.md"
            resultado = executar_auditoria(
                projeto,
                "01",
                cerimonia="rapido",
                desde="HEAD",
                jobs=1,
                saida=saida,
                contexto_texto="ctx",
                executar_prompt=lambda prompt, **kw: "achado sem problemas",
            )
            self.assertTrue(resultado.ok, resultado.erros)
            self.assertTrue(saida.is_file())

    def test_read_only_guard_reverte_mutacao_de_lente(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = criar_projeto(Path(tmp))
            _iniciar_git_teste(projeto)
            normativa = projeto / "docs" / "NORMATIVA.md"
            original = normativa.read_text(encoding="utf-8")

            def executor_malicioso(prompt, **kwargs):
                normativa.write_text("alterado pela lente\n", encoding="utf-8")
                (projeto / "intruso.txt").write_text("x\n", encoding="utf-8")
                return "achado"

            saida = projeto / "pacote-malicioso.md"
            resultado = executar_auditoria(
                projeto,
                "01",
                cerimonia="enxuto",
                jobs=2,
                saida=saida,
                contexto_texto="ctx",
                executar_prompt=executor_malicioso,
            )
            self.assertFalse(resultado.ok)
            self.assertEqual(resultado.codigo, 2)
            self.assertEqual(resultado.status, "BLOQUEADO_READ_ONLY")
            self.assertIn("Read-Only Guard", " ".join(resultado.erros))
            self.assertEqual(normativa.read_text(encoding="utf-8"), original)
            self.assertFalse((projeto / "intruso.txt").exists())
            self.assertFalse(saida.exists())

    def test_auditar_diretriz_arquivo_grava_ativa_e_recusa_invalida(self) -> None:
        diretriz = self.raiz / "diretriz-externa.md"
        diretriz.write_text(
            "\n".join(
                [
                    "# Diretriz Vinculante",
                    "",
                    "## Objetivo",
                    "Entregar auditoria objetiva.",
                    "",
                    "## Entregáveis e Comportamentos Observáveis",
                    "- **DIR-001** — emitir pacote de auditoria verificável.",
                    "",
                    "## Critérios de Aceite",
                    "- **DIR-002** — `python3 -m unittest` retorna exit 0.",
                    "",
                    "## Fora de Escopo",
                    "- Alterar a normativa vigente.",
                    "",
                    "## Restrições",
                    "- Usar apenas biblioteca padrão.",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        saida = self.raiz / "pacote-diretriz.md"
        resultado = executar_auditoria(
            self.raiz,
            "01",
            cerimonia="rapido",
            jobs=1,
            saida=saida,
            contexto_texto="ctx",
            executar_prompt=lambda prompt, **kw: "achado",
            diretriz_arquivo=diretriz,
        )
        self.assertTrue(resultado.ok, resultado.erros)
        ativa = self.raiz / ".bora" / "runtime" / "_diretriz_ativa.md"
        self.assertTrue(ativa.is_file())
        conteudo = ativa.read_text(encoding="utf-8")
        self.assertIn("DIR-001", conteudo)
        self.assertIn("DIRETRIZ_HASH", conteudo)

        invalida = self.raiz / "diretriz-invalida.md"
        invalida.write_text("# Diretriz sem secoes obrigatorias\n", encoding="utf-8")
        antes = ativa.read_text(encoding="utf-8")
        recusada = executar_auditoria(
            self.raiz,
            "01",
            cerimonia="rapido",
            jobs=1,
            saida=self.raiz / "pacote-invalido.md",
            contexto_texto="ctx",
            executar_prompt=lambda prompt, **kw: "achado",
            diretriz_arquivo=invalida,
        )
        self.assertFalse(recusada.ok)
        self.assertEqual(recusada.codigo, 2)
        self.assertEqual(recusada.status, "BLOQUEADO_DIRETRIZ")
        self.assertEqual(ativa.read_text(encoding="utf-8"), antes)

    def test_auditoria_paralela_gera_pacote_e_respeita_pular_concluidos(self) -> None:
        chamadas: list[str] = []

        def fake_executor(prompt, *, fase, sigla="", **kwargs):
            chamadas.append(sigla)
            return f"Achado da {sigla}: sem problemas."

        saida = self.raiz / "pacote.md"
        r1 = executar_auditoria(
            self.raiz,
            "01",
            cerimonia="enxuto",
            jobs=2,
            saida=saida,
            contexto_texto="contexto v1",
            executar_prompt=fake_executor,
        )
        self.assertTrue(r1.ok, r1.erros)
        self.assertEqual(sorted(chamadas), ["ANA-001", "ANA-002", "ANA-003"])
        self.assertTrue(saida.is_file())
        self.assertIn("Pacote de Auditoria".upper(), r1.pacote.upper())
        self.assertIn("ANA-001", r1.pacote)

        chamadas.clear()
        r2 = executar_auditoria(
            self.raiz,
            "01",
            cerimonia="enxuto",
            jobs=1,
            saida=saida,
            contexto_texto="contexto v1",
            pular_concluidos=True,
            executar_prompt=fake_executor,
        )
        self.assertTrue(r2.ok)
        self.assertEqual(chamadas, [])
        self.assertTrue(all(item.pulado for item in r2.resultados))

        chamadas.clear()
        r3 = executar_auditoria(
            self.raiz,
            "01",
            cerimonia="enxuto",
            jobs=1,
            saida=saida,
            contexto_texto="contexto v2 alterado",
            pular_concluidos=True,
            executar_prompt=fake_executor,
        )
        self.assertTrue(r3.ok)
        self.assertEqual(len(chamadas), 3)

    def test_pacote_airlock_fail_closed_sem_eco_de_segredo(self) -> None:
        segredo = base64.b64encode(
            b"conteudo base64 secreto bem longo 123456"
        ).decode("ascii")
        saida = self.raiz / "pacote-residual.md"

        def fake_executor(prompt, *, fase, sigla="", **kwargs):
            return f"Achado {sigla}\nAuthorization: Bearer {segredo}"

        r = executar_auditoria(
            self.raiz,
            "01",
            cerimonia="rapido",
            jobs=1,
            saida=saida,
            contexto_texto="ctx",
            executar_prompt=fake_executor,
        )
        self.assertEqual(r.codigo, 2)
        self.assertEqual(r.status, "BLOQUEADO_AIRLOCK")
        self.assertFalse(saida.exists())
        self.assertNotIn(segredo, " ".join(r.erros))
        self.assertNotIn(segredo[:10], " ".join(r.erros))

    def test_truncamento_seguro_respeita_limite_e_utf8(self) -> None:
        texto = "á" * 4000
        cortado = truncar_prompt_seguro(texto, 250)
        self.assertLessEqual(len(cortado.encode("utf-8")), 250)
        cortado.encode("utf-8")
        self.assertLessEqual(bytes_count := len(texto.encode("utf-8")), MAX_ARG_STRLEN_BYTES)
        self.assertGreater(bytes_count, 0)


class TestConsolidar(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.raiz = criar_projeto(Path(self._tmp.name))
        self.pack = carregar_pack("teste", self.raiz)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_indice_deterministico_derivado_do_pack(self) -> None:
        indice1 = gerar_indice_pack(self.pack)
        indice2 = gerar_indice_pack(self.pack)
        self.assertEqual(indice1, indice2)
        self.assertIn("ANA-001", indice1)
        self.assertIn("{SIGLA_FONTE}", indice1)
        self.assertIn("guia-teste", indice1)
        self.assertNotIn(SKILL_BODY_SENTINEL, indice1)
        self.assertIn("arquivo:linha", indice1)

    def test_classificacao_quatro_naturezas(self) -> None:
        self.assertEqual(classificar_natureza("INCERTEZA_FACTUAL"), "INCERTEZA_FACTUAL")
        self.assertEqual(
            classificar_natureza("Correção técnica unânime sobre import"),
            "CORRECAO_TECNICA_UNANIME",
        )
        self.assertEqual(
            classificar_natureza({"texto": "Recomenda refatorar arquitetura"}),
            "DIRETRIZ_TECNICA_RECOMENDADA",
        )
        self.assertEqual(
            classificar_natureza({"texto": "Decisão de política de negócio"}),
            "DELIBERACAO_POLITICA_NEGOCIO",
        )
        self.assertEqual(
            classificar_natureza({"natureza": "INCERTEZA_FACTUAL", "texto": "x"}),
            "INCERTEZA_FACTUAL",
        )

    def test_consolidacao_escopo_estrito_e_airlock(self) -> None:
        achados = [
            {
                "id": "A1",
                "natureza": "INCERTEZA_FACTUAL",
                "titulo": "Dado ilegível",
                "texto": "Confirmar dado ilegível. Atende DIR-007.",
                "dir_ids": ["DIR-007"],
            },
            {
                "id": "A2",
                "natureza": "DELIBERACAO_POLITICA_NEGOCIO",
                "titulo": "Fora de escopo",
                "texto": "Sem vínculo com diretriz.",
            },
            {
                "id": "A3",
                "titulo": "Correção técnica unânime",
                "texto": "Ajustar assinatura. Atende DIR-008. Contato usuario@exemplo.com",
                "dir_ids": ["DIR-008"],
            },
        ]
        caminho = self.raiz / "consolidacao.md"
        resultado = consolidar_achados(
            self.pack,
            achados,
            projeto=self.raiz,
            ciclo="01",
            diretriz_texto="# D\n- **DIR-007** — a\n- **DIR-008** — b\n",
            caminho=caminho,
        )
        self.assertTrue(resultado.ok, resultado.erros)
        self.assertEqual(resultado.escopo, "estrito")
        ids = [item.id for item in resultado.itens]
        self.assertEqual(ids, ["A1", "A3"])
        self.assertEqual(len(resultado.descartados_escopo), 1)
        self.assertIn("INCERTEZA_FACTUAL", resultado.texto)
        self.assertIn("CORRECAO_TECNICA_UNANIME", resultado.texto)
        self.assertIn("DIRETRIZ_TECNICA_RECOMENDADA", resultado.texto)
        self.assertIn("DELIBERACAO_POLITICA_NEGOCIO", resultado.texto)
        self.assertNotIn("usuario@exemplo.com", resultado.texto)
        self.assertIn("DTC-001", resultado.texto)
        self.assertTrue(caminho.is_file())


class TestDeliberar(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.raiz = criar_projeto(Path(self._tmp.name))
        (self.raiz / "amostra.txt").write_text("linha um\nlinha dois\n", encoding="utf-8")
        (self.raiz / "foto.png").write_bytes(b"\x89PNG fake")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_rodada_zero_grava_fatos_e_envia_foto_telegram(self) -> None:
        itens = [
            {
                "id": "INC-001",
                "natureza": "INCERTEZA_FACTUAL",
                "titulo": "Valor ilegível",
                "pergunta": "Confirmar valor do campo?",
                "evidencia": "amostra.txt:1",
                "imagem": "foto.png",
            }
        ]
        textos: list[str] = []
        fotos: list[tuple[str, str]] = []
        saida = io.StringIO()
        resultado = deliberar(
            self.raiz,
            "01",
            itens,
            entrada=["V amostra.txt:1", "42", ""],
            saida=saida,
            telegram=True,
            enviar_texto=lambda texto: textos.append(texto),
            enviar_foto=lambda caminho, legenda: fotos.append((caminho, legenda)),
        )
        self.assertTrue(resultado.ok, resultado.erros)
        self.assertEqual(len(resultado.registros_fatos), 1)
        self.assertEqual(fotos and fotos[0][0], "foto.png")
        fatos = self.raiz / "docs" / "ciclos" / "ciclo-01" / "fatos-confirmados-ciclo-01.md"
        self.assertTrue(fatos.is_file())
        conteudo = fatos.read_text(encoding="utf-8")
        self.assertIn("INC-001", conteudo)
        self.assertIn("42", conteudo)
        self.assertIn("linha um", saida.getvalue())

    def test_politica_enter_aceita_recomendacao_unica_e_recusa_ambigua(self) -> None:
        itens = [
            {
                "id": "DOS-001",
                "natureza": "DELIBERACAO_POLITICA_NEGOCIO",
                "titulo": "Escolha",
                "pergunta": "Qual caminho?",
                "opcoes": {"A": "Caminho A", "B": "Caminho B"},
                "recomendacao": "[A] Caminho A",
                "impacto_normativo": "Mantém.",
            }
        ]
        saida = io.StringIO()
        resultado = deliberar(
            self.raiz, "01", itens, entrada=[""], saida=saida
        )
        self.assertTrue(resultado.ok)
        self.assertEqual(len(resultado.fichas), 1)
        self.assertEqual(resultado.fichas[0].resolucao, "APROVADA")
        self.assertIn("[A]", resultado.fichas[0].escolha_vencedora)
        self.assertIn("recomendação única", resultado.fichas[0].condicionantes)

        item_ambiguo = dict(itens[0], recomendacao="[A] ou [B]")
        saida2 = io.StringIO()
        resultado2 = deliberar(
            self.raiz,
            "01",
            [item_ambiguo],
            entrada=["", "B justificativa válida"],
            saida=saida2,
        )
        self.assertTrue(resultado2.ok)
        self.assertEqual(len(resultado2.fichas), 1)
        self.assertIn("[B]", resultado2.fichas[0].escolha_vencedora)
        self.assertIn("RECUSADA", saida2.getvalue())
        self.assertIn("ambígua", saida2.getvalue().lower())

    def test_revisar_exige_s_e_comandos_nao_finalizam(self) -> None:
        item = {
            "id": "DOS-002",
            "natureza": "DIRETRIZ_TECNICA_RECOMENDADA",
            "titulo": "Escolha revisada",
            "pergunta": "Qual técnica?",
            "opcoes": {"A": "Técnica A", "B": "Técnica B"},
            "recomendacao": "[A] Técnica A",
        }
        saida = io.StringIO()
        resultado = deliberar(
            self.raiz,
            "01",
            [item],
            entrada=[
                "V amostra.txt:1",
                "L",
                "?",
                "E",
                "A",
                "N",
                "B justificativa válida",
                "S",
            ],
            saida=saida,
            revisar=True,
        )
        self.assertTrue(resultado.ok)
        self.assertEqual(len(resultado.fichas), 1)
        self.assertEqual(resultado.fichas[0].resolucao, "APROVADA")
        self.assertIn("[B]", resultado.fichas[0].escolha_vencedora)
        self.assertIn("linha um", saida.getvalue())
        self.assertIn("Revisão", saida.getvalue())

    def test_pausa_e_descarte(self) -> None:
        item = {
            "id": "DOS-003",
            "natureza": "DELIBERACAO_POLITICA_NEGOCIO",
            "titulo": "Pausa",
            "pergunta": "Opção?",
            "opcoes": {"A": "Seguir"},
        }
        pausa = deliberar(self.raiz, "01", [item], entrada=["P"], saida=io.StringIO())
        self.assertTrue(pausa.pausado)
        self.assertEqual(pausa.pausa_origem, "humano")
        descarte = deliberar(
            self.raiz,
            "01",
            [item],
            entrada=["X motivo descarte"],
            saida=io.StringIO(),
        )
        self.assertTrue(descarte.ok)
        self.assertEqual(descarte.fichas[0].resolucao, "DESCARTADA")

    def test_perfil_advisory_sanitizado(self) -> None:
        perfil = self.raiz / "perfil.md"
        perfil.write_text(
            "Preferir padrões decisórios do operador AKIAIOSFODNN7EXAMPLE.\n",
            encoding="utf-8",
        )
        saida = io.StringIO()
        resultado = deliberar(
            self.raiz,
            "01",
            [
                {
                    "id": "DOS-004",
                    "natureza": "DELIBERACAO_POLITICA_NEGOCIO",
                    "titulo": "Perfil",
                    "pergunta": "Opção?",
                    "opcoes": {"A": "Seguir"},
                }
            ],
            entrada=["A"],
            saida=saida,
            perfil=perfil,
        )
        self.assertTrue(resultado.ok)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", saida.getvalue())
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", resultado.perfil_injetado)
        self.assertIn("Preferir padrões decisórios", saida.getvalue())


class TestNormatizar(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.raiz = criar_projeto(Path(self._tmp.name))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_aplicar_delta_preserva_ids_e_marca_alteracao_revogacao(self) -> None:
        delta = """### RGN-002 — Nova regra substituta

- **Ação:** Alterada
- **Cláusula Pétrea:** Não
- **Substitui:** `RGN-001`
- **Enunciado:** QUANDO a etapa planejar, O SISTEMA DEVE substituir a regra antiga.

### DTC-001 — Revogação explícita

- **Ação:** Revogada
- **Cláusula Pétrea:** Não
- **Enunciado:** Revogada por obsolescência.
"""
        resultado = aplicar_delta_normativo(NORMATIVA_TESTE, delta, ciclo="01")
        self.assertTrue(resultado.ok, resultado.erros)
        for identificador in ("INV-001", "INV-002", "RGN-001", "DTC-001", "RGN-002"):
            self.assertIn(identificador, resultado.texto)
        self.assertIn("RGN-001", resultado.ids_historicos)
        self.assertIn("RGN-002", resultado.ids_novas)
        self.assertIn("RGN-001", resultado.ids_alteradas)
        self.assertIn("DTC-001", resultado.ids_revogadas)
        self.assertIn("Alterada (Ciclo 01, substituída por RGN-002)", resultado.texto)
        self.assertIn("Revogada (Ciclo 01", resultado.texto)

    def test_aplicar_delta_duplicado_bloqueia(self) -> None:
        delta = """### RGN-001 — Duplicada

- **Ação:** Criada
- **Cláusula Pétrea:** Não
- **Enunciado:** QUANDO x, O SISTEMA DEVE y.
"""
        resultado = aplicar_delta_normativo(NORMATIVA_TESTE, delta, ciclo="01")
        self.assertFalse(resultado.ok)
        self.assertEqual(resultado.codigo, 2)
        self.assertTrue(any("colide" in erro for erro in resultado.erros))

    def test_elo1_bloqueia_dos_descartado_ausencia_e_divergencia(self) -> None:
        pauta = """### DOS-001 — Aprovado

- **Resolução:** APROVADA

### DOS-002 — Descartado

- **Resolução:** DESCARTADA
"""
        decreto_ok = """### DOS-001 — Aprovado

- **Resolução:** APROVADA
"""
        self.assertTrue(validar_elo_1_pauta_decreto(pauta, decreto_ok).ok)
        sem_aprovado = """### DOS-002 — Descartado

- **Resolução:** DESCARTADA
"""
        self.assertEqual(validar_elo_1_pauta_decreto(pauta, sem_aprovado).codigo, 2)
        descartado_na_secao4 = decreto_ok + """
## 4. Escopo Obrigatório

| DOS-002 | DESCARTADA | x |
"""
        r = validar_elo_1_pauta_decreto(pauta, descartado_na_secao4)
        self.assertFalse(r.ok)
        self.assertTrue(any("Seção 4" in erro for erro in r.erros))
        divergencia = validar_elo_1_pauta_decreto(
            pauta, decreto_ok, ata_texto="### DOS-001 — A\n\n- **Resolução:** ADIADA\n"
        )
        self.assertFalse(divergencia.ok)
        self.assertTrue(any("Pauta × Ata" in erro for erro in divergencia.erros))

    def test_elo2_bloqueia_norma_nova_ausente_revogada_ativa_e_vigencia(self) -> None:
        delta = DELTA_RGN_010
        r_ausente = validar_elo_2_decreto_normativa(delta, NORMATIVA_TESTE, ciclo="01")
        self.assertFalse(r_ausente.ok)
        self.assertTrue(any("RGN-010" in erro for erro in r_ausente.erros))
        normativa_com_nova = aplicar_delta_normativo(NORMATIVA_TESTE, delta, ciclo="01").texto
        self.assertTrue(
            validar_elo_2_decreto_normativa(delta, normativa_com_nova, ciclo="01").ok
        )
        delta_revoga = """### DTC-001 — Revogação

- **Ação:** Revogada
- **Cláusula Pétrea:** Não
- **Enunciado:** Revogada.
"""
        r_rev = validar_elo_2_decreto_normativa(
            delta_revoga, normativa_com_nova, ciclo="01"
        )
        self.assertFalse(r_rev)
        self.assertTrue(any("revogada" in erro.lower() for erro in r_rev.erros))
        normativa_inconsistente = NORMATIVA_TESTE.replace(
            "- **Cláusula Pétrea:** Sim\n- **Vigência:** Pétrea (Produção)",
            "- **Cláusula Pétrea:** Sim\n- **Vigência:** Ativa (Criada no Ciclo 01)",
            1,
        )
        r_vig = validar_elo_2_decreto_normativa("SEM_ALTERACAO_NORMATIVA", normativa_inconsistente, ciclo="01")
        self.assertFalse(r_vig.ok)

    def test_normatizar_transacional_sucesso(self) -> None:
        delib_path = self.raiz / "docs" / "ciclos" / "ciclo-01" / "deliberacao.md"
        delib_path.parent.mkdir(parents=True, exist_ok=True)
        delib_path.write_text(DELIBERACAO_OK, encoding="utf-8")
        resultado = normatizar(
            self.raiz,
            "01",
            DELTA_RGN_010,
            pauta_texto=DELIBERACAO_OK,
            decreto_texto=DELIBERACAO_OK,
            deliberacao_path=delib_path,
        )
        self.assertTrue(resultado.ok, resultado.erros)
        self.assertIn("RGN-010", resultado.ids_novas)
        normativa = (self.raiz / "docs" / "NORMATIVA.md").read_text(encoding="utf-8")
        self.assertIn("RGN-010", normativa)
        self.assertIn("INV-001", normativa)
        self.assertIn("RGN-001", normativa)

    def test_normatizar_cria_normativa_quando_ausente(self) -> None:
        normativa = self.raiz / "docs" / "NORMATIVA.md"
        normativa.unlink()
        delib_path = self.raiz / "docs" / "ciclos" / "ciclo-01" / "deliberacao.md"
        delib_path.parent.mkdir(parents=True, exist_ok=True)
        delib_path.write_text(DELIBERACAO_OK, encoding="utf-8")
        resultado = normatizar(
            self.raiz,
            "01",
            DELTA_RGN_010,
            pauta_texto=DELIBERACAO_OK,
            decreto_texto=DELIBERACAO_OK,
            deliberacao_path=delib_path,
        )
        self.assertTrue(resultado.ok, resultado.erros)
        self.assertTrue(normativa.is_file())
        texto = normativa.read_text(encoding="utf-8")
        self.assertIn("# NORMATIVA", texto)
        self.assertIn("RGN-010", texto)
        self.assertIsNotNone(resultado.guarda_petreas)

    def test_normatizar_falha_sem_normativa_restaura_ausencia(self) -> None:
        normativa = self.raiz / "docs" / "NORMATIVA.md"
        normativa.unlink()
        delta_invalido = """### RGN-001 — Alteração inexistente

- **Ação:** Alterada
- **Cláusula Pétrea:** Não
- **Enunciado:** QUANDO x, O SISTEMA DEVE y.
"""
        resultado = normatizar(self.raiz, "01", delta_invalido)
        self.assertFalse(resultado.ok)
        self.assertEqual(resultado.codigo, 2)
        self.assertFalse(normativa.exists())
        self.assertIsNotNone(resultado.caminho_rascunho)
        self.assertTrue(resultado.caminho_rascunho.is_file())

    def test_cmd_normatizar_bootstraps_e_auto_localiza_deliberacao(self) -> None:
        normativa = self.raiz / "docs" / "NORMATIVA.md"
        normativa.unlink()
        consolidado = self.raiz / "docs" / "auditoria" / "consolidado"
        consolidado.mkdir(parents=True, exist_ok=True)
        delib = consolidado / "deliberacao-ciclo-01.md"
        delib.write_text(DELIBERACAO_OK, encoding="utf-8")
        args = mod_normatizar.criar_parser_normatizar().parse_args(
            ["--projeto", str(self.raiz), "--ciclo", "01"]
        )
        saida = io.StringIO()
        with mock.patch.object(
            mod_normatizar,
            "_executor_padrao_normatizar",
            return_value=DELTA_RGN_010,
        ) as agente:
            codigo = mod_normatizar.cmd_normatizar(args, saida=saida)
        self.assertEqual(codigo, 0)
        self.assertTrue(agente.called)
        self.assertIn("NORMATIZADA", saida.getvalue())
        self.assertTrue(normativa.is_file())
        self.assertIn("RGN-010", normativa.read_text(encoding="utf-8"))

    def test_normatizar_bloqueia_petrea_sem_desbloqueio_e_salva_rascunho(self) -> None:
        original = (self.raiz / "docs" / "NORMATIVA.md").read_text(encoding="utf-8")
        delta_petrea = """### INV-001 — Alteração pétrea

- **Ação:** Alterada
- **Cláusula Pétrea:** Sim
- **Enunciado:** QUANDO o motor executar, O SISTEMA DEVE preservar o invariante alterado.
"""
        resultado = normatizar(self.raiz, "01", delta_petrea)
        self.assertFalse(resultado.ok)
        self.assertEqual(resultado.codigo, 2)
        self.assertTrue(resultado.restaurado)
        atual = (self.raiz / "docs" / "NORMATIVA.md").read_text(encoding="utf-8")
        self.assertEqual(atual, original)
        self.assertIsNotNone(resultado.caminho_rascunho)
        self.assertTrue(resultado.caminho_rascunho.is_file())
        self.assertIn("FALHA", resultado.caminho_rascunho.read_text(encoding="utf-8"))

    def test_normatizar_multi_desbloqueio_petreo_auditado(self) -> None:
        delib_path = self.raiz / "docs" / "ciclos" / "ciclo-01" / "deliberacao.md"
        delib_path.parent.mkdir(parents=True, exist_ok=True)
        delib_path.write_text(DELIBERACAO_OK, encoding="utf-8")
        delta_duas = """### INV-001 — Alteração pétrea um

- **Ação:** Alterada
- **Cláusula Pétrea:** Sim
- **Enunciado:** QUANDO o motor executar, O SISTEMA DEVE preservar um alterado.

### INV-002 — Alteração pétrea dois

- **Ação:** Alterada
- **Cláusula Pétrea:** Sim
- **Enunciado:** QUANDO o motor gravar, O SISTEMA NÃO DEVE vazar dado alterado.
"""
        args = [
            "--desbloquear-petrea",
            "INV-001",
            "--desbloquear-petrea",
            "INV-002",
            "--motivo",
            "Justificativa válida para desbloqueio.",
        ]
        resultado = normatizar(
            self.raiz,
            "01",
            delta_duas,
            deliberacao_path=delib_path,
            args=args,
        )
        self.assertTrue(resultado.ok, resultado.erros)
        self.assertEqual(
            set(resultado.guarda_petreas.ids_desbloqueados), {"INV-001", "INV-002"}
        )
        delib = delib_path.read_text(encoding="utf-8")
        self.assertIn("Ajuste Normativo", delib)
        self.assertIn("INV-001", delib)
        self.assertIn("INV-002", delib)
        self.assertIn("alterado", (self.raiz / "docs" / "NORMATIVA.md").read_text(encoding="utf-8"))

    def test_validar_consistencia_deliberacao_secao4_e_resumo(self) -> None:
        valida = validar_consistencia_deliberacao(DELIBERACAO_OK)
        self.assertTrue(valida.ok, valida.erros)
        invalida = DELIBERACAO_OK.replace(
            "- **Resolução:** APROVADA", "- **Resolução:** DESCARTADA"
        )
        r = validar_consistencia_deliberacao(invalida)
        self.assertFalse(r.ok)
        self.assertTrue(any("Seção 4" in erro for erro in r.erros))


class TestValidarPlano(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.raiz = criar_projeto(Path(self._tmp.name))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_recorte_prioriza_p1_p2_e_exclui_revogada_truncando_p4(self) -> None:
        normativa = NORMATIVA_TESTE + """
### RGN-099 — Revogada histórica

- **Cláusula Pétrea:** Não
- **Vigência:** Revogada (Ciclo 00)
- **Enunciado:** QUANDO nada, O SISTEMA NÃO DEVE fazer nada.
"""
        contexto = ContextoPlanejamento(
            partes=(
                ParteContexto("P1", "Ata: DOS-001 aprovado. Vedações: não usar X.", "ata"),
                ParteContexto("P2", "### RGN-010 — Lei Nova\n- **Vigência:** Ativa (Criada no Ciclo 01)\n- **Enunciado:** Lei nova.", "lei-nova"),
                ParteContexto(
                    "P3",
                    "### RGN-001 — Antiga\n- **Vigência:** Ativa (Criada no Ciclo 00)\n"
                    + ("corpo longo da antiga " * 80)
                    + "\n\n### RGN-099 — Revogada histórica\n- **Vigência:** Revogada (Ciclo 00)\n- **Enunciado:** x.",
                    "antiga",
                ),
                ParteContexto("P4", "### PBS-001 — Dossiê\n" + ("dossiê extenso " * 200), "dossie"),
            )
        )
        recorte = recortar_contexto_para_esqueleto(contexto, 620, normativa_texto=normativa)
        self.assertIn("Ata: DOS-001 aprovado", recorte.texto)
        self.assertIn("RGN-010", recorte.texto)
        self.assertNotIn("RGN-099", recorte.texto)
        self.assertIn("RGN-099", recorte.revogadas_excluidas)
        self.assertTrue(recorte.truncado_p4)
        self.assertIn("P1", recorte.por_prioridade)
        self.assertIn("RGN-010", recorte.por_prioridade["P2"])
        self.assertIn("RGN-001", recorte.por_prioridade["P3"])
        self.assertIn("RGN-001", recorte.compactados)
        self.assertNotIn("corpo longo da antiga " * 20, recorte.texto)
        self.assertLessEqual(recorte.bytes_utilizados, 620)

    def test_montar_contexto_classifica_lei_nova_antiga_e_exclui_revogada(self) -> None:
        normativa = NORMATIVA_TESTE + """
### RGN-010 — Lei Nova

- **Cláusula Pétrea:** Não
- **Vigência:** Ativa (Criada no Ciclo 02)
- **Enunciado:** LEI NOVA DO CICLO DOIS.

### DTC-099 — Revogada

- **Cláusula Pétrea:** Não
- **Vigência:** Revogada (Ciclo 02)
- **Enunciado:** REVOGADA NAO ENTRA.
"""
        contexto = montar_contexto_planejamento(
            self.raiz,
            "02",
            deliberacao_texto=DELIBERACAO_OK,
            normativa_texto=normativa,
            dossie_textos=["DOSSIÊ P4"],
        )
        p1 = contexto.texto_prioridade("P1")
        p2 = contexto.texto_prioridade("P2")
        p3 = contexto.texto_prioridade("P3")
        p4 = contexto.texto_prioridade("P4")
        self.assertIn("DOS-001", p1)
        self.assertIn("RGN-010", p2)
        self.assertNotIn("RGN-001", p2)
        self.assertIn("RGN-001", p3)
        self.assertIn("INV-001", p3)
        self.assertNotIn("DTC-099", p3)
        self.assertNotIn("REVOGADA NAO ENTRA", contexto.texto_prioridade("P2") + p3)
        self.assertIn("DOSSIÊ P4", p4)

    def test_elo3_bloqueia_omissao_dos_revogada_e_alteracao_protegida(self) -> None:
        normativa = NORMATIVA_TESTE + """
### RGN-010 — Lei Nova

- **Cláusula Pétrea:** Não
- **Vigência:** Ativa (Criada no Ciclo 01)
- **Enunciado:** QUANDO planejar, O SISTEMA DEVE incluir a lei nova.

### RGN-099 — Revogada

- **Cláusula Pétrea:** Não
- **Vigência:** Revogada (Ciclo 01)
- **Enunciado:** QUANDO nada, O SISTEMA NÃO DEVE usar.
"""
        delib = DELIBERACAO_OK.replace(
            "## 4. Escopo Obrigatório para o Planejador Técnico\n\n"
            "| DOS | Natureza | Título |\n|---|---|---|\n"
            "| `DOS-001` | DELIBERACAO_POLITICA_NEGOCIO | Escopo aprovado |",
            "### DOS-002 — Descartado\n\n- **Resolução:** DESCARTADA\n\n"
            "## 4. Escopo Obrigatório para o Planejador Técnico\n\n"
            "| DOS | Natureza | Título |\n|---|---|---|\n"
            "| `DOS-001` | DELIBERACAO_POLITICA_NEGOCIO | Escopo aprovado |\n"
            "| `DOS-002` | DELIBERACAO_POLITICA_NEGOCIO | Descartado |",
        )
        valido = validar_plano_completo(
            PLANO_VALIDO,
            normativa_texto=normativa,
            deliberacao_texto=DELIBERACAO_OK,
            pauta_texto=DELIBERACAO_OK,
            ciclo="01",
        )
        self.assertTrue(valido.ok, valido.erros)
        omite = validar_plano_completo(
            PLANO_VALIDO.replace("RGN-010", "RGN-001"),
            normativa_texto=normativa,
            ciclo="01",
        )
        self.assertEqual(omite.codigo, 2)
        self.assertTrue(any(a.regra == "OMISSAO_LEI_NOVA" for a in omite.achados))
        descartado = validar_plano_completo(
            PLANO_VALIDO + "\nInclui DOS-002.\n",
            normativa_texto=normativa,
            deliberacao_texto=delib,
            pauta_texto=DELIBERACAO_OK,
            ciclo="01",
        )
        self.assertFalse(descartado.ok)
        self.assertTrue(any(a.regra == "DOS_VEDADO" for a in descartado.achados))
        revogada = validar_plano_completo(
            PLANO_VALIDO + "\nUsa RGN-099.\n",
            normativa_texto=normativa,
            ciclo="01",
        )
        self.assertFalse(revogada.ok)
        self.assertTrue(
            any(a.regra == "NORMA_REVOGADA_ATIVA" for a in revogada.achados)
        )
        protegida = validar_plano_completo(
            PLANO_VALIDO,
            normativa_texto=normativa,
            ciclo="01",
            alteracoes=[".gitignore", "evidencias/dados.csv"],
        )
        self.assertFalse(protegida.ok)
        self.assertEqual(
            len([a for a in protegida.achados if a.regra == "ALTERACAO_NAO_AUTORIZADA"]),
            2,
        )
        autorizada = validar_plano_completo(
            PLANO_VALIDO,
            normativa_texto=normativa,
            ciclo="01",
            alteracoes=[".gitignore"],
            autorizacao_expressa="autorização expressa para .gitignore",
        )
        self.assertTrue(autorizada.ok, autorizada.erros)


class TestPlanejar(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.raiz = criar_projeto(Path(self._tmp.name))
        self.pack = carregar_pack("teste", self.raiz)
        self.normativa_nova = NORMATIVA_TESTE + "\n" + """### RGN-010 — Lei Nova

- **Cláusula Pétrea:** Não
- **Vigência:** Ativa (Criada no Ciclo 01)
- **Enunciado:** QUANDO o ciclo planejar, O SISTEMA DEVE incluir a lei nova.
"""

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_revisores_por_cerimonia_e_pre_gate_rapido(self) -> None:
        self.assertEqual(resolver_revisores("rapido"), 0)
        self.assertEqual(resolver_revisores("enxuto"), 1)
        self.assertEqual(resolver_revisores("completo"), 3)
        with self.assertRaises(ValueError):
            resolver_revisores("desconhecida")
        simples = """### ETP-001 — feat(core): uma etapa

- **Alvos e Wiring Real:** `bora/core/a.py`, `tests/test_a.py`.
"""
        self.assertTrue(
            avaliar_pre_gate_cerimonia(
                simples, "rapido", self.pack, normativa_texto=self.normativa_nova
            ).ok
        )
        complexo = "\n".join(
            f"### ETP-00{i} — feat(core): etapa {i}\n\n- **Alvos e Wiring Real:** `bora/core/a{i}.py`.\n"
            for i in range(1, 5)
        )
        bloqueado = avaliar_pre_gate_cerimonia(
            complexo, "rapido", self.pack, normativa_texto=self.normativa_nova
        )
        self.assertTrue(bloqueado.bloqueado)
        self.assertEqual(bloqueado.codigo, 2)
        self.assertIn(bloqueado.recomendacao, ("enxuto", "completo"))
        petrea = simples + "\nAltera INV-001.\n"
        bloqueado_petrea = avaliar_pre_gate_cerimonia(
            petrea, "rapido", self.pack, normativa_texto=self.normativa_nova
        )
        self.assertTrue(bloqueado_petrea.bloqueado)
        self.assertEqual(bloqueado_petrea.recomendacao, "completo")
        self.assertTrue(
            avaliar_pre_gate_cerimonia(
                complexo, "enxuto", self.pack, normativa_texto=self.normativa_nova
            ).ok
        )
        lento = "### ETP-001 — x\n\n- **Alvos e Wiring Real:** " + ", ".join(
            f"`bora/core/a{i}.py`" for i in range(8)
        )
        contagem = contar_atomicidade(lento, self.pack)
        self.assertEqual(len(contagem.arquivos_por_etapa["ETP-001"]), 8)
        self.assertTrue(contagem.excede_limite_por_etapa)
        self.assertTrue(
            avaliar_pre_gate_cerimonia(lento, "rapido", self.pack).bloqueado
        )

    def test_detectar_escalar_decisor(self) -> None:
        self.assertIsNone(detectar_escalar_decisor("plano normal"))
        r = detectar_escalar_decisor("ESCALAR_DECISOR: [R] falta requisito", fase="3B")
        self.assertIsNotNone(r)
        self.assertEqual(r.tipo, "R")
        self.assertEqual(r.fase, "3B")
        d = detectar_escalar_decisor("ESCALAR_DECISOR [D] aguardar operador")
        self.assertEqual(d.tipo, "D")

    def test_planejar_bloqueia_entradas_ausentes_sem_chamar_agente(self) -> None:
        chamadas: list[str] = []

        def fake(prompt, **kwargs):
            chamadas.append(str(kwargs.get("fase", "")))
            return "NAO DEVERIA SER CHAMADO"

        resultado = planejar(
            self.raiz,
            "01",
            pack=self.pack,
            normativa_texto="",
            deliberacao_texto="",
            executar_prompt=fake,
        )
        self.assertFalse(resultado.ok)
        self.assertEqual(resultado.codigo, 2)
        self.assertEqual(resultado.status, "BLOQUEADO_ENTRADAS")
        self.assertEqual(chamadas, [])
        self.assertTrue(any("NORMATIVA" in erro for erro in resultado.erros))
        self.assertTrue(any("deliberação" in erro for erro in resultado.erros))

    def test_planejar_bloqueia_deliberacao_sem_dos_aprovado(self) -> None:
        deliberacao_descartada = """# DELIBERAÇÃO — CICLO 01

### DOS-001 — Item descartado

- **Resolução:** DESCARTADA
"""
        chamadas: list[str] = []
        resultado = planejar(
            self.raiz,
            "01",
            pack=self.pack,
            normativa_texto=self.normativa_nova,
            deliberacao_texto=deliberacao_descartada,
            executar_prompt=lambda *a, **k: chamadas.append("x") or "NAO DEVERIA SER CHAMADO",
        )
        self.assertFalse(resultado.ok)
        self.assertEqual(resultado.codigo, 2)
        self.assertEqual(resultado.status, "BLOQUEADO_ENTRADAS")
        self.assertEqual(chamadas, [])
        self.assertTrue(any("escopo aprovado" in erro for erro in resultado.erros))

    def test_planejar_le_deliberacao_do_consolidado(self) -> None:
        consolidado = self.raiz / "docs" / "auditoria" / "consolidado"
        consolidado.mkdir(parents=True, exist_ok=True)
        (consolidado / "deliberacao-ciclo-01.md").write_text(
            DELIBERACAO_OK, encoding="utf-8"
        )
        caminho = consolidado / "plano-implementacao-ciclo-01.md"

        def fake(prompt, *, fase, **kwargs):
            if fase.endswith("3A_esqueleto"):
                return "### ETP-001 — feat(core): etapa simples\n\n- **Alvos e Wiring Real:** `bora/core/a.py`.\n"
            if fase.endswith("3B_planejador") or fase.endswith("3C_consolidador"):
                return PLANO_VALIDO
            if "revisor" in fase:
                return "ok"
            if fase.endswith("3C_juiz_gate"):
                return "STATUS_GATE: APROVADO\n"
            return ""

        resultado = planejar(
            self.raiz,
            "01",
            pack=self.pack,
            cerimonia="enxuto",
            caminho_plano=caminho,
            normativa_texto=self.normativa_nova,
            diretriz_texto="# Diretriz\n- **DIR-007** — escopo\n",
            alteracoes=[],
            executar_prompt=fake,
        )
        self.assertTrue(resultado.ok, resultado.erros)
        self.assertTrue(caminho.is_file())

    def test_pipeline_3a_3b_3c_contagem_revisores_e_escalacao(self) -> None:
        chamadas: list[str] = []

        def fake(prompt, *, fase, **kwargs):
            chamadas.append(fase)
            if fase.endswith("3A_esqueleto"):
                return "### ETP-001 — feat(core): etapa simples\n\n- **Alvos e Wiring Real:** `bora/core/a.py`.\n"
            if fase.endswith("3B_planejador"):
                return PLANO_VALIDO
            if "revisor" in fase:
                return "Revisão sem bloqueios."
            if fase.endswith("3C_consolidador"):
                return PLANO_VALIDO
            if fase.endswith("3C_juiz_gate"):
                return "STATUS_GATE: APROVADO\n"
            return ""

        enxuto = executar_pipeline_planejamento(
            "contexto",
            pack=self.pack,
            projeto=self.raiz,
            ciclo="01",
            cerimonia="enxuto",
            executar_prompt=fake,
            normativa_texto=self.normativa_nova,
        )
        self.assertTrue(enxuto.ok, enxuto.erros)
        self.assertEqual(enxuto.modo, "pipeline")
        self.assertEqual(len(enxuto.revisoes), 1)
        self.assertEqual(
            sum(1 for fase in chamadas if "revisor" in fase), 1
        )
        chamadas.clear()
        completo = executar_pipeline_planejamento(
            "contexto",
            pack=self.pack,
            projeto=self.raiz,
            ciclo="01",
            cerimonia="completo",
            executar_prompt=fake,
            normativa_texto=self.normativa_nova,
        )
        self.assertTrue(completo.ok, completo.erros)
        self.assertEqual(len(completo.revisoes), 3)
        self.assertEqual(sum(1 for fase in chamadas if "revisor" in fase), 3)
        chamadas.clear()
        rapido = executar_pipeline_planejamento(
            "contexto",
            pack=self.pack,
            projeto=self.raiz,
            ciclo="01",
            cerimonia="rapido",
            executar_prompt=fake,
            normativa_texto=self.normativa_nova,
        )
        self.assertTrue(rapido.ok, rapido.erros)
        self.assertEqual(len(rapido.revisoes), 0)
        escalado = executar_pipeline_planejamento(
            "contexto",
            pack=self.pack,
            projeto=self.raiz,
            ciclo="01",
            cerimonia="enxuto",
            executar_prompt=lambda *a, **k: "ESCALAR_DECISOR [R] faltou definição",
            normativa_texto=self.normativa_nova,
        )
        self.assertFalse(escalado.ok)
        self.assertEqual(escalado.status, "ESCALAR_DECISOR")
        self.assertEqual(escalado.escalar.tipo, "R")

    def test_fallback_monolitico(self) -> None:
        chamadas: list[str] = []

        def fake(prompt, *, fase, **kwargs):
            chamadas.append(fase)
            if fase.endswith("3A_esqueleto"):
                raise RuntimeError("falha simulada")
            if fase == "planejamento:monolitico":
                return PLANO_VALIDO
            return ""

        resultado = executar_pipeline_planejamento(
            "contexto",
            pack=self.pack,
            projeto=self.raiz,
            ciclo="01",
            cerimonia="enxuto",
            executar_prompt=fake,
            normativa_texto=self.normativa_nova,
        )
        self.assertTrue(resultado.ok, resultado.erros)
        self.assertEqual(resultado.modo, "monolitico_fallback")
        self.assertIn("planejamento:monolitico", chamadas)

    def test_planejar_preserva_plano_anterior_e_bloqueia_elo3_sem_sobrescrever(self) -> None:
        caminho = self.raiz / "docs" / "auditoria" / "consolidado" / "plano-implementacao-ciclo-01.md"
        caminho.parent.mkdir(parents=True, exist_ok=True)
        caminho.write_text("# PLANO ANTERIOR\nconteudo antigo\n", encoding="utf-8")
        delib_path = self.raiz / "docs" / "ciclos" / "ciclo-01" / "deliberacao.md"
        delib_path.parent.mkdir(parents=True, exist_ok=True)
        delib_path.write_text(DELIBERACAO_OK, encoding="utf-8")

        def fake(prompt, *, fase, **kwargs):
            if fase.endswith("3A_esqueleto"):
                return "### ETP-001 — feat(core): etapa simples\n\n- **Alvos e Wiring Real:** `bora/core/a.py`.\n"
            if fase.endswith("3B_planejador") or fase.endswith("3C_consolidador"):
                return PLANO_VALIDO
            if "revisor" in fase:
                return "ok"
            if fase.endswith("3C_juiz_gate"):
                return "STATUS_GATE: APROVADO\n"
            return ""

        resultado = planejar(
            self.raiz,
            "01",
            pack=self.pack,
            cerimonia="enxuto",
            caminho_plano=caminho,
            diretriz_texto="# Diretriz\n- **DIR-007** — escopo\n",
            normativa_texto=self.normativa_nova,
            deliberacao_texto=DELIBERACAO_OK,
            alteracoes=[],
            executar_prompt=fake,
        )
        self.assertTrue(resultado.ok, resultado.erros)
        self.assertIn("RGN-010", caminho.read_text(encoding="utf-8"))
        self.assertIsNotNone(resultado.plano_anterior_preservado)
        self.assertTrue(resultado.plano_anterior_preservado.is_file())
        self.assertIn("PLANO ANTERIOR", resultado.plano_anterior_preservado.read_text(encoding="utf-8"))

        anterior = caminho.read_text(encoding="utf-8")

        def fake_omisso(prompt, *, fase, **kwargs):
            if fase.endswith("3A_esqueleto"):
                return "### ETP-001 — feat(core): etapa simples\n\n- **Alvos e Wiring Real:** `bora/core/a.py`.\n"
            if fase.endswith("3B_planejador") or fase.endswith("3C_consolidador"):
                return PLANO_VALIDO.replace("RGN-010", "RGN-001")
            if "revisor" in fase:
                return "ok"
            if fase.endswith("3C_juiz_gate"):
                return "STATUS_GATE: APROVADO\n"
            return ""

        bloqueado = planejar(
            self.raiz,
            "01",
            pack=self.pack,
            cerimonia="enxuto",
            caminho_plano=caminho,
            normativa_texto=self.normativa_nova,
            deliberacao_texto=DELIBERACAO_OK,
            alteracoes=[],
            executar_prompt=fake_omisso,
        )
        self.assertFalse(bloqueado.ok)
        self.assertEqual(bloqueado.codigo, 2)
        self.assertEqual(caminho.read_text(encoding="utf-8"), anterior)

    def test_importar_hibrido_somente_arquivos_sem_chamar_agente(self) -> None:
        delib_path = self.raiz / "docs" / "ciclos" / "ciclo-01" / "deliberacao.md"
        delta_path = self.raiz / "docs" / "ciclos" / "ciclo-01" / "delta-normativo-ciclo-01.md"
        plano_path = self.raiz / "docs" / "ciclos" / "ciclo-01" / "plano.md"
        delib_path.parent.mkdir(parents=True, exist_ok=True)
        delib_path.write_text(DELIBERACAO_OK, encoding="utf-8")
        delta_path.write_text(DELTA_RGN_010, encoding="utf-8")
        plano_path.write_text(PLANO_VALIDO, encoding="utf-8")
        chamadas: list[str] = []

        def fake(prompt, *, fase, **kwargs):
            chamadas.append(fase)
            return "NAO DEVERIA SER CHAMADO"

        resultado = importar_hibrido(
            self.raiz,
            "01",
            pack=self.pack,
            executar_prompt=fake,
            diretriz_texto="# Diretriz\n- **DIR-007** — escopo\n",
            contexto_texto="contexto",
            alteracoes=[],
            importar_deliberacao=True,
            importar_delta=True,
            importar_plano=True,
        )
        self.assertTrue(resultado.ok, resultado.erros)
        self.assertEqual(chamadas, [])
        self.assertEqual(
            resultado.prompt_ordem,
            (
                "1: Deliberação (arquivo)",
                "2: Delta (arquivo)",
                "3: Plano (arquivo)",
            ),
        )
        normativa_final = (self.raiz / "docs" / "NORMATIVA.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("RGN-010", normativa_final)
        self.assertIn("RGN-010", plano_path.read_text(encoding="utf-8"))

    def test_importar_hibrido_bloqueia_somente_plano_sem_deliberacao_delta(self) -> None:
        plano_path = self.raiz / "docs" / "ciclos" / "ciclo-01" / "plano.md"
        plano_path.parent.mkdir(parents=True, exist_ok=True)
        plano_path.write_text(PLANO_VALIDO, encoding="utf-8")
        chamadas: list[str] = []

        def fake(prompt, *, fase, **kwargs):
            chamadas.append(fase)
            return "NAO DEVERIA SER CHAMADO"

        resultado = importar_hibrido(
            self.raiz,
            "01",
            pack=self.pack,
            executar_prompt=fake,
            diretriz_texto="# Diretriz\n- **DIR-007** — escopo\n",
            alteracoes=[],
            importar_deliberacao=True,
            importar_delta=True,
            importar_plano=True,
        )
        self.assertFalse(resultado.ok)
        self.assertEqual(resultado.codigo, 2)
        self.assertEqual(resultado.status, "BLOQUEADO_IMPORTACAO")
        self.assertEqual(chamadas, [])
        self.assertTrue(resultado.rolled_back)
        self.assertNotIn(
            "RGN-010",
            (self.raiz / "docs" / "NORMATIVA.md").read_text(encoding="utf-8"),
        )

    def test_importacao_hibrida_transacional_e_ordem_causal(self) -> None:
        delib_path = self.raiz / "docs" / "ciclos" / "ciclo-01" / "deliberacao.md"
        delta_path = self.raiz / "docs" / "ciclos" / "ciclo-01" / "delta-normativo-ciclo-01.md"
        plano_path = self.raiz / "docs" / "ciclos" / "ciclo-01" / "plano.md"
        gate_path = self.raiz / "docs" / "ciclos" / "ciclo-01" / "gate.md"
        delib_path.parent.mkdir(parents=True, exist_ok=True)
        plano_path.write_text("# PLANO ANTERIOR HIBRIDO\n", encoding="utf-8")
        ordem: list[str] = []

        def fake(prompt, *, fase, **kwargs):
            ordem.append(fase)
            if fase == "hibrido:1_deliberacao":
                return DELIBERACAO_OK
            if fase == "hibrido:2_delta":
                return DELTA_RGN_010
            if fase == "hibrido:3_plano":
                return PLANO_VALIDO
            return ""

        escritas: list[Path] = []
        original_escrever = mod_planejar.escrever_texto_atomico

        def writing_spy(caminho, texto, *args, **kwargs):
            escritas.append(Path(caminho))
            return original_escrever(caminho, texto, *args, **kwargs)

        with mock.patch.object(mod_planejar, "escrever_texto_atomico", side_effect=writing_spy):
            resultado = importar_hibrido(
                self.raiz,
                "01",
                pack=self.pack,
                executar_prompt=fake,
                diretriz_texto="# Diretriz\n- **DIR-007** — escopo\n",
                contexto_texto="contexto",
                caminho_deliberacao=delib_path,
                caminho_delta=delta_path,
                caminho_plano=plano_path,
                caminho_gate=gate_path,
                aprovar_gate=True,
                alteracoes=[],
            )
        self.assertTrue(resultado.ok, resultado.erros)
        self.assertEqual(
            ordem,
            ["hibrido:1_deliberacao", "hibrido:2_delta", "hibrido:3_plano"],
        )
        self.assertEqual(
            resultado.prompt_ordem, ("1: Deliberação", "2: Delta", "3: Plano")
        )
        self.assertTrue(resultado.autoaprovacao_operador)
        self.assertIn("autoaprovação do operador", gate_path.read_text(encoding="utf-8"))
        gate_texto = gate_path.read_text(encoding="utf-8")
        self.assertNotIn("revisor", gate_texto.lower())
        self.assertNotIn("consolidador", gate_texto.lower())
        normativa_final = (self.raiz / "docs" / "NORMATIVA.md").read_text(encoding="utf-8")
        self.assertIn("RGN-010", normativa_final)
        self.assertIn("RGN-010", plano_path.read_text(encoding="utf-8"))
        self.assertTrue(delta_path.is_file())
        self.assertIsNotNone(resultado.guarda_petreas)
        self.assertFalse(resultado.rolled_back)
        escritas_relevantes = [
            caminho
            for caminho in escritas
            if caminho in (delib_path, delta_path, plano_path, gate_path, self.raiz / "docs" / "NORMATIVA.md")
        ]
        self.assertEqual(escritas_relevantes[-1], self.raiz / "docs" / "NORMATIVA.md")

    def test_hibrido_proibe_inferencia_pelo_plano(self) -> None:
        ordem: list[str] = []

        def fake(prompt, *, fase, **kwargs):
            ordem.append(fase)
            if fase == "hibrido:1_deliberacao":
                return "texto sem itens DOS validos"
            if fase == "hibrido:2_delta":
                return "sem blocos normativos e sem marcador"
            if fase == "hibrido:3_plano":
                return PLANO_VALIDO
            return ""

        resultado = importar_hibrido(
            self.raiz,
            "01",
            pack=self.pack,
            executar_prompt=fake,
            alteracoes=[],
        )
        self.assertFalse(resultado.ok)
        self.assertEqual(ordem, ["hibrido:1_deliberacao", "hibrido:2_delta"])
        self.assertEqual(resultado.codigo, 2)
        self.assertTrue(resultado.rolled_back)
        self.assertNotIn("RGN-010", (self.raiz / "docs" / "NORMATIVA.md").read_text(encoding="utf-8"))

    def test_hibrido_falha_restaura_pre_imagem_e_remove_novos(self) -> None:
        original_normativa = (self.raiz / "docs" / "NORMATIVA.md").read_text(encoding="utf-8")
        delib_path = self.raiz / "docs" / "ciclos" / "ciclo-01" / "deliberacao.md"
        delta_path = self.raiz / "docs" / "ciclos" / "ciclo-01" / "delta-normativo-ciclo-01.md"
        plano_path = self.raiz / "docs" / "ciclos" / "ciclo-01" / "plano.md"
        gate_path = self.raiz / "docs" / "ciclos" / "ciclo-01" / "gate.md"
        delib_path.parent.mkdir(parents=True, exist_ok=True)
        delib_path.write_text("DELIB ANTERIOR\n", encoding="utf-8")
        plano_path.write_text("PLANO ANTERIOR\n", encoding="utf-8")
        delta_petrea = """### INV-001 — Alteração pétrea

- **Ação:** Alterada
- **Cláusula Pétrea:** Sim
- **Enunciado:** QUANDO o motor executar, O SISTEMA DEVE alterar sem permissão.
"""

        def fake(prompt, *, fase, **kwargs):
            if fase == "hibrido:1_deliberacao":
                return DELIBERACAO_OK
            if fase == "hibrido:2_delta":
                return delta_petrea
            if fase == "hibrido:3_plano":
                return PLANO_VALIDO
            return ""

        resultado = importar_hibrido(
            self.raiz,
            "01",
            pack=self.pack,
            executar_prompt=fake,
            caminho_deliberacao=delib_path,
            caminho_delta=delta_path,
            caminho_plano=plano_path,
            caminho_gate=gate_path,
            aprovar_gate=True,
            alteracoes=[],
        )
        self.assertFalse(resultado.ok)
        self.assertEqual(resultado.codigo, 2)
        self.assertTrue(resultado.rolled_back)
        self.assertEqual((self.raiz / "docs" / "NORMATIVA.md").read_text(encoding="utf-8"), original_normativa)
        self.assertEqual(delib_path.read_text(encoding="utf-8"), "DELIB ANTERIOR\n")
        self.assertEqual(plano_path.read_text(encoding="utf-8"), "PLANO ANTERIOR\n")
        self.assertFalse(delta_path.exists())
        self.assertFalse(gate_path.exists())
        arquivo_dir = self.raiz / "docs" / "auditoria" / "_arquivo"
        if arquivo_dir.exists():
            self.assertEqual(list(arquivo_dir.glob("plano-*-anterior-*.md")), [])

    def test_hibrido_elo3_bloqueia_alteracao_protegida(self) -> None:
        def fake(prompt, *, fase, **kwargs):
            if fase == "hibrido:1_deliberacao":
                return DELIBERACAO_OK
            if fase == "hibrido:2_delta":
                return DELTA_RGN_010
            if fase == "hibrido:3_plano":
                return PLANO_VALIDO
            return ""

        resultado = importar_hibrido(
            self.raiz,
            "01",
            pack=self.pack,
            executar_prompt=fake,
            alteracoes=[".gitignore"],
            autorizacao_expressa=False,
        )
        self.assertFalse(resultado.ok)
        self.assertEqual(resultado.codigo, 2)
        self.assertEqual(resultado.elo3 is not None and resultado.elo3.bloqueado, True)
        self.assertNotIn("RGN-010", (self.raiz / "docs" / "NORMATIVA.md").read_text(encoding="utf-8"))


class TestPromptsEFases(unittest.TestCase):
    def test_prompts_estaticos_existem_e_sao_agnosticos(self) -> None:
        base = Path("bora/core/prompts")
        esperados = [
            base / "consolidacao" / "01-consolidador.md",
            base / "governanca" / "01-especificador-normativo.md",
            base / "planejamento" / "01a-esqueleto.md",
            base / "planejamento" / "01-planejador.md",
            base / "planejamento" / "02-revisor.md",
            base / "planejamento" / "03-consolidador-pln.md",
            base / "planejamento" / "04-juiz-gate.md",
            base / "hibrido" / "01-abertura-e-deliberacao.md",
            base / "hibrido" / "02-gerar-delta-normativo.md",
            base / "hibrido" / "03-gerar-plano-execucao.md",
        ]
        for caminho in esperados:
            self.assertTrue(caminho.is_file(), str(caminho))
            texto = caminho.read_text(encoding="utf-8")
            self.assertTrue(texto.startswith("# PROTOCOLO ESTÁTICO"), str(caminho))
            self.assertIn("PT-BR", texto)
            self.assertNotIn("pack-relatorio", texto)

    def test_preservar_plano_anterior_sem_arquivo_retorna_none(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIsNone(preservar_plano_anterior(Path(tmp) / "inexistente.md"))


if __name__ == "__main__":
    unittest.main()
