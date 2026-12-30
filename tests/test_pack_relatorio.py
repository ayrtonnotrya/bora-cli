"""Testes do pack-relatorio piloto, sensores determinísticos e fluxo CTN-012."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime
from pathlib import Path
from unittest import mock

from bora.cli import main
from bora.core.config import ConfigProjeto
from bora.core.eval_pack import avaliar_pack_deterministico
from bora.core.packs import carregar_pack

RAIZ_REPO = Path(__file__).resolve().parents[1]
PACK_DIR = RAIZ_REPO / "bora" / "packs" / "relatorio"
FIXTURE_EXEMPLO = RAIZ_REPO / "fixtures" / "relatorio_exemplo"
SENSORES_DIR = PACK_DIR / "sensores"

CAMPOS_DTC001_SENSOR = (
    "schema_version",
    "origem",
    "hash_referencia",
    "timestamp_iso_local",
    "selo",
    "status",
    "metricas",
    "detalhes",
    "fis",
)


def _rodar_cli(argv: list[str]) -> tuple[int, str, str]:
    saida = io.StringIO()
    erro = io.StringIO()
    with redirect_stdout(saida), redirect_stderr(erro):
        codigo = main(argv)
    return codigo, saida.getvalue(), erro.getvalue()


def _sha256(caminho: Path) -> str:
    return hashlib.sha256(caminho.read_bytes()).hexdigest()


def _rodar_sensor(
    nome: str,
    projeto: Path,
    *,
    evidencias: str = "evidencias",
    ciclo: str = "01",
) -> tuple[int, dict, str]:
    script = SENSORES_DIR / f"{nome}.py"
    processo = subprocess.run(
        [
            sys.executable,
            str(script),
            "--projeto",
            str(projeto),
            "--evidencias",
            evidencias,
            "--ciclo",
            ciclo,
            "--diff",
            "",
        ],
        cwd=str(projeto),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    dados = json.loads(processo.stdout) if processo.stdout.strip() else {}
    return processo.returncode, dados, processo.stderr


def _relatorio_minimo(linha_resultados: str = "Resultado consolidado.") -> str:
    return f"""# Relatório de Teste

## Resumo Executivo

Resumo objetivo do período.

## Escopo e Metodologia

A Tabela 1 apresenta os indicadores consolidados.

| Indicador | Valor |
|---|---:|
| A | 10 |

## Resultados

{linha_resultados}

## Referências

- Anexo A — Notas de campo.

## Anexo A — Notas de campo

Registro das premissas adotadas.
"""


def _carregar_modulo_sensor(nome: str):
    caminho = SENSORES_DIR / f"{nome}.py"
    spec = importlib.util.spec_from_file_location(f"sensor_{nome}", caminho)
    modulo = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(modulo)
    return modulo


def _fotografia_diretorio(base: Path) -> dict[str, str]:
    fotografia: dict[str, str] = {}
    for caminho in sorted(base.rglob("*")):
        if caminho.is_file():
            rel = caminho.relative_to(base).as_posix()
            fotografia[rel] = _sha256(caminho)
    return fotografia


class TestPackRelatorioManifesto(unittest.TestCase):
    def test_pack_toml_valida_configuracao_e_sensores_embutidos(self) -> None:
        codigo, saida, erro = _rodar_cli(["pack", "validar", "relatorio"])
        self.assertEqual(codigo, 0, saida + erro)
        self.assertIn("PACK VALIDO", saida)

        pack = carregar_pack("relatorio", RAIZ_REPO)
        self.assertTrue(pack.ok, pack.erros)
        self.assertTrue(pack.embutido)
        self.assertEqual(pack.cerimonia_padrao, "enxuto")
        self.assertEqual(
            list(pack.sujeitos_ears),
            ["O RELATÓRIO", "O LAUDO", "O SISTEMA"],
        )
        self.assertEqual(len(pack.lentes), 4)
        self.assertEqual(len(pack.revisores), 1)
        self.assertEqual(len(pack.verificadores), 2)

        siglas = {str(lente.get("sigla")) for lente in pack.lentes}
        self.assertEqual(len(siglas), 4)
        for sigla in siglas:
            self.assertRegex(sigla, r"^[A-Z]{3}-\d{3}$")
        placeholders = {
            str(item)
            for lente in pack.lentes
            for item in (lente.get("placeholders") or [])
        }
        self.assertEqual(len(placeholders), 4)
        for item in placeholders:
            self.assertRegex(item, r"^\{SIGLA_[A-Z0-9_]+\}$")

        extensoes = set(pack.extensoes_producao)
        for necessaria in (".md", ".typ", ".csv", ".json", ".svg", ".pdf"):
            self.assertIn(necessaria, extensoes)

        self.assertFalse(ConfigProjeto().dominio.permitir_scripts_pack)
        self.assertEqual(len(pack.sensores), 2)
        scripts = set()
        for sensor in pack.sensores:
            script_rel = str(sensor["script"])
            self.assertFalse(Path(script_rel).is_absolute())
            scripts.add(script_rel)
            caminho_real = PACK_DIR / script_rel
            self.assertTrue(caminho_real.is_file())
            self.assertEqual(sensor["sha256_declarado"], _sha256(caminho_real))
            self.assertTrue(sensor["hash_verificado"])
            self.assertEqual(
                Path(sensor["script_path"]).resolve(),
                caminho_real.resolve(),
            )
            self.assertFalse(sensor["embutido"] is False)
        self.assertEqual(
            scripts,
            {
                "sensores/paridade_dados.py",
                "sensores/citacoes_estrutura.py",
            },
        )

        self.assertEqual(len(pack.skills), 1)
        skill = pack.skills[0]
        self.assertEqual(skill.name, "relatorio-auditavel")
        self.assertTrue(skill.description.split())

    def test_prompts_e_skill_em_ptbr_e_agnosticos_de_projeto(self) -> None:
        arquivos = sorted((PACK_DIR / "prompts").rglob("*.md"))
        self.assertEqual(len(arquivos), 7)
        arquivos.append(PACK_DIR / "skills" / "relatorio-auditavel" / "SKILL.md")
        proibidos = (
            "indicadores_trimestrais",
            "notas_campo",
            "Norte",
            "Sul",
            "bora-cli",
            "bora/core",
            "ETP-",
            "148500",
        )
        marcadores_ptbr = ("relatório", "dados", "evidência", "verific", "audit")
        for arquivo in arquivos:
            texto = arquivo.read_text(encoding="utf-8")
            self.assertGreater(len(texto.strip()), 80, arquivo)
            minusculo = texto.lower()
            self.assertTrue(
                any(marcador in minusculo for marcador in marcadores_ptbr),
                arquivo,
            )
            for proibido in proibidos:
                self.assertNotIn(proibido, texto, f"{arquivo}: {proibido}")


class TestEvalDeterministico(unittest.TestCase):
    def test_eval_cli_retorna_0_com_limpa_aprovada_e_defeitos_bloqueados(self) -> None:
        codigo, saida, erro = _rodar_cli(
            ["eval", "--deterministico", "--pack", "relatorio"]
        )
        self.assertEqual(codigo, 0, saida + erro)
        self.assertIn("EVAL: LIMPO", saida)

        resultado = avaliar_pack_deterministico("relatorio", projeto=RAIZ_REPO)
        self.assertTrue(resultado.ok, resultado.erro)
        self.assertEqual(resultado.codigo, 0)
        self.assertIsNotNone(resultado.limpa)
        self.assertTrue(resultado.limpa.corresponde)
        self.assertEqual(resultado.limpa.status, "LIMPO")

        nomes = {defeito.nome for defeito in resultado.defeitos}
        self.assertEqual(
            nomes,
            {
                "dado_fabricado",
                "numero_divergente",
                "placeholder_residual",
                "svg_overflow",
            },
        )
        for defeito in resultado.defeitos:
            self.assertTrue(defeito.corresponde, defeito.motivos)
            self.assertTrue(defeito.bloqueado, defeito.nome)
            self.assertEqual(defeito.status, "BLOQUEADO")
        svg = next(item for item in resultado.defeitos if item.nome == "svg_overflow")
        self.assertIn("CANVAS_OVERFLOW", svg.sinais)
        self.assertFalse((PACK_DIR / "fixtures_eval" / ".git").exists())
        self.assertFalse((PACK_DIR / "fixtures_eval" / "limpa" / ".bora.toml").exists())

    def test_sensores_emitem_contrato_dtc001_com_timestamp_com_offset(self) -> None:
        limpa = PACK_DIR / "fixtures_eval" / "limpa"
        for nome in ("paridade_dados", "citacoes_estrutura"):
            codigo, dados, stderr = _rodar_sensor(nome, limpa)
            self.assertEqual(codigo, 0, stderr)
            for campo in CAMPOS_DTC001_SENSOR:
                self.assertIn(campo, dados, nome)
            self.assertEqual(dados["schema_version"], 1)
            self.assertTrue(str(dados["origem"]).strip())
            self.assertIsInstance(dados["hash_referencia"], str)
            parseado = datetime.fromisoformat(dados["timestamp_iso_local"])
            self.assertIsNotNone(parseado.utcoffset())
            self.assertEqual(dados["status"], "APROVADO")
            self.assertIsInstance(dados["metricas"], dict)
            self.assertIsInstance(dados["detalhes"], list)
            self.assertEqual(dados["fis"], [])

    def test_paridade_dados_bloqueia_divergencia_com_evidencia_arquivo_linha(self) -> None:
        fixture = PACK_DIR / "fixtures_eval" / "defeitos" / "numero_divergente"
        codigo, dados, stderr = _rodar_sensor("paridade_dados", fixture)
        self.assertEqual(codigo, 0, stderr)
        self.assertEqual(dados["status"], "BLOQUEADO")
        self.assertGreaterEqual(dados["metricas"]["divergencias"], 1)
        self.assertTrue(dados["fis"])
        achado = dados["fis"][0]
        self.assertEqual(achado["codigo"], "DIVERGENCIA_NUMERICA")
        self.assertRegex(achado["evidencia"], r"^modelo/relatorio\.md:\d+$")
        self.assertIn("dados.csv#2:receita_brl", " ".join(dados["detalhes"]))

    def test_citacoes_estrutura_bloqueia_secoes_placeholders_referencias_e_fabricacao(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = Path(tmp)
            modelo = projeto / "modelo"
            modelo.mkdir()
            relatorio = modelo / "relatorio.md"

            relatorio.write_text(
                _relatorio_minimo().replace("## Resultados", "## Conclusão"),
                encoding="utf-8",
            )
            _, dados, _ = _rodar_sensor("citacoes_estrutura", projeto)
            self.assertEqual(dados["status"], "BLOQUEADO")
            self.assertTrue(
                any(item["codigo"] == "SECAO_OBRIGATORIA_AUSENTE" for item in dados["fis"])
            )

            relatorio.write_text(
                _relatorio_minimo("Resultado consolidado. TODO revisar."),
                encoding="utf-8",
            )
            _, dados, _ = _rodar_sensor("citacoes_estrutura", projeto)
            self.assertEqual(dados["status"], "BLOQUEADO")
            self.assertTrue(
                any(item["codigo"] == "PLACEHOLDER_RESIDUAL" for item in dados["fis"])
            )

            texto_sem_tabela = _relatorio_minimo().replace(
                "| Indicador | Valor |\n|---|---:|\n| A | 10 |\n", ""
            ).replace("Tabela 1", "Tabela 9")
            relatorio.write_text(texto_sem_tabela, encoding="utf-8")
            _, dados, _ = _rodar_sensor("citacoes_estrutura", projeto)
            self.assertEqual(dados["status"], "BLOQUEADO")
            self.assertTrue(
                any(
                    item["codigo"] == "REFERENCIA_TABELA_QUEBRADA"
                    for item in dados["fis"]
                )
            )

            linha_incerta = (
                "Custo adicional apurado: R$ 12.400,00 (INCERTEZA_FACTUAL INC-001)."
            )
            relatorio.write_text(
                _relatorio_minimo(linha_incerta), encoding="utf-8"
            )
            _, dados, _ = _rodar_sensor("citacoes_estrutura", projeto)
            self.assertEqual(dados["status"], "BLOQUEADO")
            self.assertTrue(
                any(item["codigo"] == "FABRICACAO_EVIDENCIA" for item in dados["fis"])
            )

            fatos = (
                projeto
                / "docs"
                / "ciclos"
                / "ciclo-01"
                / "fatos-confirmados-ciclo-01.md"
            )
            fatos.parent.mkdir(parents=True)
            fatos.write_text(
                "# FATOS CONFIRMADOS — CICLO 01\n\n"
                "### INC-001 — Confirmação factual\n\n"
                "- **Valor confirmado:** R$ 12.400,00\n",
                encoding="utf-8",
            )
            _, dados, _ = _rodar_sensor("citacoes_estrutura", projeto)
            self.assertEqual(dados["status"], "APROVADO", dados["fis"])

    def test_adaptadores_opcionais_degradam_para_ferramenta_ausente(self) -> None:
        modulo = _carregar_modulo_sensor("citacoes_estrutura")
        with mock.patch.object(modulo.shutil, "which", return_value=None):
            estado = modulo.verificar_ferramenta_opcional("typst")
            self.assertEqual(estado["status"], "FERRAMENTA_AUSENTE")
            self.assertFalse(estado["disponivel"])
            for ferramenta in ("typst", "pandoc"):
                render = modulo.adaptador_renderizacao(
                    ferramenta, "entrada.typ", "saida.pdf"
                )
                self.assertEqual(render["status"], "FERRAMENTA_AUSENTE")
            estilo = modulo.adaptador_estilo_vale("modelo/relatorio.md")
            self.assertEqual(estilo["status"], "FERRAMENTA_AUSENTE")
        sem_ferramenta = modulo.verificar_ferramenta_opcional(
            "binario-inexistente-bora-teste"
        )
        self.assertEqual(sem_ferramenta["status"], "FERRAMENTA_AUSENTE")


class TestFluxoCTN012(unittest.TestCase):
    def test_divergencia_bloqueia_e_fluxo_corrigido_init_doctor_validar_retorna_0(
        self,
    ) -> None:
        self.assertTrue(
            (FIXTURE_EXEMPLO / "evidencias" / "indicadores_trimestrais.csv").is_file()
        )
        self.assertTrue(
            (FIXTURE_EXEMPLO / "evidencias" / "notas_campo.md").is_file()
        )
        self.assertTrue(
            (FIXTURE_EXEMPLO / "modelo" / "relatorio.md").is_file()
        )
        fotografia_antes = _fotografia_diretorio(FIXTURE_EXEMPLO)
        self.assertFalse(
            any(
                caminho.name == ".git"
                for caminho in (FIXTURE_EXEMPLO).rglob("*")
            )
        )

        with tempfile.TemporaryDirectory() as tmp:
            copia = Path(tmp) / "relatorio_exemplo"
            shutil.copytree(FIXTURE_EXEMPLO, copia)

            codigo, dados, stderr = _rodar_sensor("paridade_dados", copia)
            self.assertEqual(codigo, 0, stderr)
            self.assertEqual(dados["status"], "BLOQUEADO")
            achado = next(
                item
                for item in dados["fis"]
                if item["codigo"] == "DIVERGENCIA_NUMERICA"
            )
            evidencia = achado["evidencia"]
            self.assertRegex(evidencia, r"^modelo/relatorio\.md:\d+$")
            self.assertIn(
                "indicadores_trimestrais.csv#2:receita_brl",
                " ".join(dados["detalhes"]),
            )

            relatorio = copia / "modelo" / "relatorio.md"
            texto = relatorio.read_text(encoding="utf-8")
            self.assertIn(
                "R$ 158.500,00 <!-- fonte: indicadores_trimestrais.csv#2:receita_brl -->",
                texto,
            )
            texto_corrigido = texto.replace(
                "R$ 158.500,00 <!-- fonte: indicadores_trimestrais.csv#2:receita_brl -->",
                "R$ 148.500,00 <!-- fonte: indicadores_trimestrais.csv#2:receita_brl -->",
            )
            relatorio.write_text(texto_corrigido, encoding="utf-8")

            codigo, dados, stderr = _rodar_sensor("paridade_dados", copia)
            self.assertEqual(codigo, 0, stderr)
            self.assertEqual(dados["status"], "APROVADO", dados["fis"])
            self.assertEqual(dados["fis"], [])

            codigo_init, saida_init, erro_init = _rodar_cli(
                [
                    "init",
                    "--pack",
                    "relatorio",
                    "--projeto",
                    str(copia),
                    "--auto-git",
                ]
            )
            self.assertEqual(codigo_init, 0, saida_init + erro_init)
            self.assertTrue((copia / ".git").is_dir())

            codigo_doctor, saida_doctor, erro_doctor = _rodar_cli(
                ["doctor", "--projeto", str(copia)]
            )
            self.assertEqual(codigo_doctor, 0, saida_doctor + erro_doctor)

            codigo_validar, saida_validar, erro_validar = _rodar_cli(
                ["validar", "--projeto", str(copia)]
            )
            self.assertEqual(codigo_validar, 0, saida_validar + erro_validar)

        fotografia_depois = _fotografia_diretorio(FIXTURE_EXEMPLO)
        self.assertEqual(fotografia_antes, fotografia_depois)
        self.assertFalse(any(caminho.name == ".git" for caminho in FIXTURE_EXEMPLO.rglob("*")))
        self.assertFalse((FIXTURE_EXEMPLO / ".bora.toml").exists())
        self.assertFalse((FIXTURE_EXEMPLO / ".gitignore").exists())


if __name__ == "__main__":
    unittest.main()
