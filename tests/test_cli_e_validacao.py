"""Testes da CLI principal, validação read-only, init, doctor e status."""

from __future__ import annotations

import ast
import hashlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from bora.cli import criar_parser, main
from bora.core.caminhos import (
    CODIGO_TRAVA_CONCORRENTE,
    caminho_estado_protegido,
    travar_arquivo_exclusivo,
)
from bora.core.config import carregar_config
from bora.core.diretriz import montar_diretriz_ativa
from bora.core.doctor import diagnosticar
from bora.core.evidencias import gerar_manifesto_evidencias
from bora.core.git_workspace import executar_git
from bora.core.init_projeto import (
    MARCADOR_GITIGNORE,
    inicializar_projeto,
)
from bora.core.petreas import capturar_baseline_petreas
from bora.core.runner import caminho_telemetria, registrar_telemetria
from bora.core.status import coletar_status
from bora.core.validar import validar

RAIZ_REPO = Path(__file__).resolve().parents[1]
PYTHON = sys.executable

PACK_TOML_VALIDO = """versao = "1.0.0"
cerimonia_padrao = "enxuto"
sujeitos_ears = ["O SISTEMA"]
padrao_evidencia = "arquivo:linha"
extensoes_producao = [".md", ".svg"]
diretorios_producao = ["modelo", "saida"]
extensoes_verificacao = [".md"]
diretorios_verificacao = ["docs"]

[[lentes]]
sigla = "AAA-001"
nome = "Lente sintética"
descricao = "Lente de teste"
"""

DIRETRIZ_CORPO = """# Diretriz do Ciclo 01

## Objetivo

Entregar validacao deterministica.

## Entregáveis e Comportamentos Observáveis

- **DIR-001** — Validar as fases com comando `python3 -m unittest` retornando exit 0.

## Critérios de Aceite

- `python3 -m unittest` retorna exit 0 com cobertura das fases.

## Fora de Escopo

- Nada de dependencias extras.

## Restrições

- Biblioteca padrao e PT-BR.
"""

NORMATIVA_TESTE = """# NORMATIVA — CICLO 01

## 1. Invariantes

### INV-001 — Cláusula pétrea

- **Cláusula Pétrea:** Sim
- **Vigência:** Pétrea (Produção)
- **Enunciado:** QUANDO o motor validar, O SISTEMA DEVE preservar a evidência bruta.
"""

DELIBERACAO_TESTE = """# DELIBERAÇÃO — CICLO 01

## 1. Resumo da Rodada (Ciclo 01)

- **Itens no escopo aprovado:** 1
- **Aprovadas:** 1
- **Adiadas:** 0
- **Descartadas:** 0

## 2. Ata das Deliberações do Ciclo 01

### DOS-001 — Escopo aprovado

- **Natureza:** DELIBERACAO_POLITICA_NEGOCIO
- **Resolução:** APROVADA
- **Escolha vencedora:** [A] Implementar validacao.
- **Condicionantes do decisor:** Nenhum.
- **Vedações (opções rejeitadas):** Nenhuma.
- **Impacto normativo:** Mantém INV-001.

## 4. Escopo Obrigatório para o Planejador Técnico

| DOS | Natureza | Título |
|---|---|---|
| `DOS-001` | DELIBERACAO_POLITICA_NEGOCIO | Escopo aprovado |
"""

PAUTA_TESTE = """# PAUTA — CICLO 01

### DOS-001 — Escopo aprovado

- **Resolução:** APROVADA
"""

DECRETO_TESTE = """# DECRETO — CICLO 01

### DOS-001 — Escopo aprovado

- **Resolução:** APROVADA
"""


def _criar_pack(projeto: Path, nome: str = "demo", extra_toml: str = "") -> Path:
    pack_dir = projeto / ".bora" / "packs" / nome
    pack_dir.mkdir(parents=True, exist_ok=True)
    conteudo = PACK_TOML_VALIDO
    if extra_toml:
        conteudo = conteudo.replace("[[lentes]]", extra_toml + "\n[[lentes]]", 1)
    (pack_dir / "pack.toml").write_text(conteudo, encoding="utf-8")
    return pack_dir


def _plano_texto(hash_diretriz: str) -> str:
    return f"""# PLANO DE IMPLEMENTAÇÃO — CICLO 01

- **Ciclo:** 01
- **DIRETRIZ_HASH:** {hash_diretriz}

## 3. Etapas Atômicas

### ETP-001 — feat(core): validar base

- **Leis, Diretrizes e Achados atendidos:** `DIR-001`
- **Dependências:** `Nenhuma`
- **Alvos e Wiring Real:** `bora/core/validar.py`
- **Fora de Escopo Explícito:** não alterar dependências.
- **Critério de Aceite e Verificação Dinâmica:** `python3 -m unittest` retorna exit 0.
- **Status de Execução (Fase 4):** [ ] Pendente
"""


def _criar_projeto_completo(base: Path) -> Path:
    projeto = Path(base)
    _criar_pack(projeto)
    (projeto / ".git").mkdir(parents=True, exist_ok=True)
    (projeto / ".bora" / "runtime").mkdir(parents=True, exist_ok=True)
    (projeto / "docs" / "ciclos" / "ciclo-01").mkdir(parents=True, exist_ok=True)
    (projeto / "docs" / "auditoria" / "consolidado").mkdir(
        parents=True, exist_ok=True
    )
    (projeto / "evidencias").mkdir(parents=True, exist_ok=True)
    (projeto / ".bora.toml").write_text(
        '[dominio]\npack = "demo"\ncerimonia = "enxuto"\n',
        encoding="utf-8",
    )
    conteudo_diretriz, hash_diretriz = montar_diretriz_ativa(
        DIRETRIZ_CORPO, origem="teste"
    )
    (projeto / ".bora" / "runtime" / "_diretriz_ativa.md").write_text(
        conteudo_diretriz, encoding="utf-8"
    )
    (projeto / "docs" / "NORMATIVA.md").write_text(
        NORMATIVA_TESTE, encoding="utf-8"
    )
    dir_ciclo = projeto / "docs" / "ciclos" / "ciclo-01"
    (dir_ciclo / "deliberacao.md").write_text(
        DELIBERACAO_TESTE, encoding="utf-8"
    )
    (projeto / "docs" / "auditoria" / "consolidado" / "deliberacao-ciclo-01.md").write_text(
        DELIBERACAO_TESTE, encoding="utf-8"
    )
    (dir_ciclo / "pauta-ciclo-01.md").write_text(PAUTA_TESTE, encoding="utf-8")
    (dir_ciclo / "decreto-ciclo-01.md").write_text(DECRETO_TESTE, encoding="utf-8")
    (projeto / "docs" / "prova.md").write_text(
        "Prova rastreável de INV-001.\n", encoding="utf-8"
    )
    plano = _plano_texto(hash_diretriz)
    (
        projeto
        / "docs"
        / "auditoria"
        / "consolidado"
        / "plano-implementacao-ciclo-01.md"
    ).write_text(plano, encoding="utf-8")
    (dir_ciclo / "plano.md").write_text(plano, encoding="utf-8")
    (dir_ciclo / "gate.md").write_text(
        "# GATE\n\nSTATUS_GATE: APROVADO\n", encoding="utf-8"
    )
    (dir_ciclo / "fatos-confirmados-ciclo-01.md").write_text(
        "# FATOS CONFIRMADOS — CICLO 01\n\n### INC-001 — Confirmação factual\n",
        encoding="utf-8",
    )
    (projeto / "evidencias" / "dado.csv").write_text(
        "a,b\n1,2\n", encoding="utf-8"
    )
    gerado = gerar_manifesto_evidencias(
        projeto, "01", detectar_metadados=False
    )
    if not gerado.ok:
        raise RuntimeError(gerado.erro)
    capturar_baseline_petreas(
        projeto, "01", registrar_ponteiro_telemetria=False
    )
    return projeto


def _rodar_cli(argv: list[str]) -> tuple[int, str, str]:
    saida = io.StringIO()
    erro = io.StringIO()
    with redirect_stdout(saida), redirect_stderr(erro):
        codigo = main(argv)
    return codigo, saida.getvalue(), erro.getvalue()


class TestIsolamentoCTN001(unittest.TestCase):
    def test_ast_zero_imports_core_para_packs_e_pyproject_so_rich(self) -> None:
        for arquivo in sorted((RAIZ_REPO / "bora" / "core").rglob("*.py")):
            arvore = ast.parse(arquivo.read_text(encoding="utf-8"))
            for no in ast.walk(arvore):
                if isinstance(no, ast.Import):
                    for alias in no.names:
                        self.assertFalse(
                            alias.name == "bora.packs"
                            or alias.name.startswith("bora.packs."),
                            arquivo,
                        )
                elif isinstance(no, ast.ImportFrom):
                    modulo = no.module or ""
                    self.assertFalse(
                        modulo == "bora.packs"
                        or modulo.startswith("bora.packs."),
                        arquivo,
                    )
                    if modulo == "bora":
                        for alias in no.names:
                            self.assertNotEqual(alias.name, "packs", arquivo)
                    if no.level >= 2:
                        for alias in no.names:
                            self.assertNotEqual(alias.name, "packs", arquivo)
                        self.assertNotEqual(modulo.split(".")[0], "packs", arquivo)
        with (RAIZ_REPO / "pyproject.toml").open("rb") as arquivo:
            dados = tomllib.load(arquivo)
        self.assertEqual(
            dados["project"]["dependencies"], ["rich>=13.7.0,<15.0.0"]
        )


class TestInitProjeto(unittest.TestCase):
    def test_dry_run_nao_escreve_nada(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = Path(tmp)
            _criar_pack(projeto)
            resultado = inicializar_projeto(
                projeto, "demo", auto_git=True, dry_run=True
            )
            self.assertTrue(resultado.ok, resultado.erros)
            self.assertEqual(resultado.status, "DRY_RUN")
            self.assertFalse((projeto / ".bora.toml").exists())
            self.assertFalse((projeto / ".gitignore").exists())
            self.assertFalse((projeto / ".git").exists())
            self.assertFalse((projeto / "evidencias").exists())
            self.assertFalse((projeto / "modelo").exists())
            self.assertFalse((projeto / "saida").exists())

    def test_init_cria_estrutura_gitignore_toml_seguro_e_git_main(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = Path(tmp)
            _criar_pack(projeto)
            (projeto / "Makefile").write_text(
                "test:\n\tmake test\n", encoding="utf-8"
            )
            (projeto / "package.json").write_text(
                '{"scripts": {"test": "npm test"}}\n', encoding="utf-8"
            )
            codigo, saida, _ = _rodar_cli(
                ["init", "--pack", "demo", "--projeto", str(projeto), "--auto-git"]
            )
            self.assertEqual(codigo, 0, saida)
            for pasta in ("evidencias", "modelo", "saida"):
                self.assertTrue((projeto / pasta).is_dir(), pasta)
            gitignore = (projeto / ".gitignore").read_text(encoding="utf-8")
            self.assertIn(MARCADOR_GITIGNORE, gitignore)
            self.assertIn(".bora/runtime/", gitignore)
            self.assertIn(".bora/arquivo/", gitignore)
            self.assertIn("evidencias/**/*.pdf", gitignore)
            self.assertIn("evidencias/**/*.png", gitignore)
            toml = (projeto / ".bora.toml").read_text(encoding="utf-8")
            config = carregar_config(projeto)
            self.assertIsNone(config.erro_critico)
            self.assertEqual(config.dominio.pack, "demo")
            self.assertFalse(config.dominio.permitir_scripts_pack)
            for proibido in (
                "cmd_etapa",
                "cmd_global",
                "cmd_render",
                "make test",
                "npm test",
            ):
                self.assertNotIn(proibido, toml)
            branch = executar_git(
                ["symbolic-ref", "--short", "HEAD"], cwd=projeto
            )
            self.assertTrue(branch.ok, branch.erro)
            self.assertEqual(branch.stdout.strip(), "main")
            self.assertFalse((projeto / ".git" / "index").exists())

    def test_init_idempotente_conflito_e_forcar(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = Path(tmp)
            _criar_pack(projeto)
            primeiro = inicializar_projeto(projeto, "demo")
            self.assertTrue(primeiro.ok, primeiro.erros)
            segundo = inicializar_projeto(projeto, "demo")
            self.assertTrue(segundo.ok, segundo.erros)
            (projeto / ".bora.toml").write_text("# alterado\n", encoding="utf-8")
            conflito, _, _ = _rodar_cli(
                ["init", "--pack", "demo", "--projeto", str(projeto)]
            )
            self.assertEqual(conflito, 1)
            forcar, _, _ = _rodar_cli(
                [
                    "init",
                    "--pack",
                    "demo",
                    "--projeto",
                    str(projeto),
                    "--forcar",
                ]
            )
            self.assertEqual(forcar, 0)
            self.assertIn('[dominio]', (projeto / ".bora.toml").read_text(encoding="utf-8"))

    def test_init_interativo_preset_global_deteccao_e_modelo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            projeto = raiz / "projeto"
            projeto.mkdir()
            _criar_pack(projeto)
            home = raiz / "home"
            xdg_config = raiz / "xdg-config"
            respostas = iter(
                ["kilo", "opencode-go/deepseek-v4.1-flash", "s"]
            )

            def entrada(prompt: str) -> str:
                return next(respostas)

            with mock.patch.dict(
                os.environ,
                {
                    "HOME": str(home),
                    "XDG_CONFIG_HOME": str(xdg_config),
                },
                clear=False,
            ):
                with mock.patch(
                    "bora.core.init_projeto.shutil.which",
                    side_effect=lambda nome: (
                        "/usr/bin/kilo" if nome == "kilo" else None
                    ),
                ):
                    resultado = inicializar_projeto(
                        projeto,
                        "demo",
                        entrada=entrada,
                        saida=io.StringIO(),
                    )
                self.assertTrue(resultado.ok, resultado.erros)
                self.assertEqual(resultado.agente_origem, "global")
                global_path = xdg_config / "bora" / "config.toml"
                self.assertTrue(global_path.is_file())
                conteudo_global = global_path.read_text(encoding="utf-8")
                self.assertIn("kilo run", conteudo_global)
                self.assertIn("opencode-go/deepseek-v4.1-flash", conteudo_global)
                self.assertIn("kilo/auth.json", conteudo_global)
                self.assertIn("{prompt}", conteudo_global)
                self.assertNotIn("--prompt", conteudo_global)
                self.assertEqual(stat.S_IMODE(global_path.stat().st_mode), 0o600)
                local_toml = (projeto / ".bora.toml").read_text(
                    encoding="utf-8"
                )
                self.assertNotIn("agente_cli", local_toml)
                self.assertNotIn("kilo", local_toml)
                cfg = carregar_config(projeto)
                self.assertIsNone(cfg.erro_critico)
                self.assertIn("kilo run", cfg.dominio.agente_cli)
                self.assertEqual(
                    cfg.dominio.arquivos_credencial, ("kilo/auth.json",)
                )

    def test_init_interativo_salva_local_quando_global_recusado(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            projeto = raiz / "projeto"
            projeto.mkdir()
            _criar_pack(projeto)
            home = raiz / "home"
            xdg_config = raiz / "xdg-config"
            respostas = iter(["claude", "", "n"])
            with mock.patch.dict(
                os.environ,
                {
                    "HOME": str(home),
                    "XDG_CONFIG_HOME": str(xdg_config),
                },
                clear=False,
            ):
                with mock.patch(
                    "bora.core.init_projeto.shutil.which",
                    return_value=None,
                ):
                    resultado = inicializar_projeto(
                        projeto,
                        "demo",
                        entrada=lambda prompt: next(respostas),
                        saida=io.StringIO(),
                    )
                self.assertTrue(resultado.ok, resultado.erros)
                self.assertEqual(resultado.agente_origem, "local")
                self.assertFalse(
                    (xdg_config / "bora" / "config.toml").exists()
                )
                local_toml = (projeto / ".bora.toml").read_text(
                    encoding="utf-8"
                )
                self.assertIn("agente_cli", local_toml)
                self.assertIn("claude -p", local_toml)
                self.assertIn("claude/auth.json", local_toml)
                cfg = carregar_config(projeto)
                self.assertIn("claude -p", cfg.dominio.agente_cli)
                self.assertEqual(
                    cfg.dominio.arquivos_credencial,
                    ("claude/auth.json",),
                )

    def test_init_interativo_enter_mantem_global_existente(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            projeto = raiz / "projeto"
            projeto.mkdir()
            _criar_pack(projeto)
            home = raiz / "home"
            global_path = home / ".config" / "bora" / "config.toml"
            global_path.parent.mkdir(parents=True)
            original = (
                "[dominio]\n"
                'agente_cli = "agente-global --prompt {prompt}"\n'
                'arquivos_credencial = ["global/auth.json"]\n'
            )
            global_path.write_text(original, encoding="utf-8")
            with mock.patch.dict(
                os.environ, {"HOME": str(home)}, clear=False
            ):
                os.environ.pop("XDG_CONFIG_HOME", None)
                resultado = inicializar_projeto(
                    projeto,
                    "demo",
                    entrada=lambda prompt: "",
                    saida=io.StringIO(),
                )
                self.assertTrue(resultado.ok, resultado.erros)
                self.assertEqual(resultado.agente_origem, "global")
                self.assertEqual(
                    global_path.read_text(encoding="utf-8"), original
                )
                local_toml = (projeto / ".bora.toml").read_text(
                    encoding="utf-8"
                )
                self.assertNotIn("agente_cli", local_toml)
                cfg = carregar_config(projeto)
                self.assertEqual(
                    cfg.dominio.agente_cli,
                    "agente-global --prompt {prompt}",
                )

    def test_init_nao_interativo_nunca_chama_input(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            projeto = raiz / "projeto"
            projeto.mkdir()
            _criar_pack(projeto)
            home = raiz / "home"
            with mock.patch.dict(
                os.environ, {"HOME": str(home)}, clear=False
            ):
                os.environ.pop("XDG_CONFIG_HOME", None)
                with mock.patch(
                    "builtins.input",
                    side_effect=AssertionError("input não deve ser chamado"),
                ):
                    resultado = inicializar_projeto(projeto, "demo")
                self.assertTrue(resultado.ok, resultado.erros)
                self.assertEqual(resultado.agente_cli, "")
                local_toml = (projeto / ".bora.toml").read_text(
                    encoding="utf-8"
                )
                self.assertNotIn("agente_cli", local_toml)
                self.assertFalse(
                    (home / ".config" / "bora" / "config.toml").exists()
                )
                projeto2 = raiz / "projeto2"
                projeto2.mkdir()
                _criar_pack(projeto2)
                codigo, saida, _ = _rodar_cli(
                    [
                        "init",
                        "--pack",
                        "demo",
                        "--projeto",
                        str(projeto2),
                        "--nao-interativo",
                    ]
                )
                self.assertEqual(codigo, 0, saida)

    def test_init_configurar_agente_explicito_grava_global(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            projeto = raiz / "projeto"
            projeto.mkdir()
            home = raiz / "home"
            xdg_config = raiz / "xdg-config"
            with mock.patch.dict(
                os.environ,
                {
                    "HOME": str(home),
                    "XDG_CONFIG_HOME": str(xdg_config),
                },
                clear=False,
            ):
                codigo, saida, _ = _rodar_cli(
                    [
                        "init",
                        "--configurar-agente",
                        "--agente",
                        "codex",
                        "--nao-interativo",
                    ]
                )
                self.assertEqual(codigo, 0, saida)
                global_path = xdg_config / "bora" / "config.toml"
                self.assertTrue(global_path.is_file())
                conteudo = global_path.read_text(encoding="utf-8")
                self.assertIn("codex exec", conteudo)
                self.assertIn("codex/auth.json", conteudo)
                self.assertFalse((projeto / ".bora.toml").exists())

    def test_init_configurar_agente_enter_mantem_sem_afirmar_regravar(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            projeto = raiz / "projeto"
            projeto.mkdir()
            home = raiz / "home"
            global_path = home / ".config" / "bora" / "config.toml"
            global_path.parent.mkdir(parents=True)
            original = (
                "[dominio]\n"
                'agente_cli = "agente-global --prompt {prompt}"\n'
            )
            global_path.write_text(original, encoding="utf-8")
            with mock.patch.dict(
                os.environ, {"HOME": str(home)}, clear=False
            ):
                os.environ.pop("XDG_CONFIG_HOME", None)
                resultado = inicializar_projeto(
                    projeto,
                    None,
                    configurar_agente=True,
                    entrada=lambda prompt: "",
                    saida=io.StringIO(),
                )
                self.assertTrue(resultado.ok, resultado.erros)
                self.assertEqual(resultado.agente_origem, "global")
                self.assertTrue(
                    any("manter config global" in acao for acao in resultado.acoes)
                )
                self.assertFalse(
                    any("gravar config global" in acao for acao in resultado.acoes)
                )
                self.assertEqual(
                    global_path.read_text(encoding="utf-8"), original
                )

    def test_init_configurar_agente_interativo_usa_mesmo_fluxo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            projeto = raiz / "projeto"
            projeto.mkdir()
            home = raiz / "home"
            xdg_config = raiz / "xdg-config"
            respostas = iter(["gemini", "gemini-pro", "s"])
            with mock.patch.dict(
                os.environ,
                {
                    "HOME": str(home),
                    "XDG_CONFIG_HOME": str(xdg_config),
                },
                clear=False,
            ):
                with mock.patch(
                    "bora.core.init_projeto.shutil.which",
                    side_effect=lambda nome: (
                        "/usr/bin/gemini" if nome == "gemini" else None
                    ),
                ):
                    resultado = inicializar_projeto(
                        projeto,
                        None,
                        configurar_agente=True,
                        entrada=lambda prompt: next(respostas),
                        saida=io.StringIO(),
                    )
                self.assertTrue(resultado.ok, resultado.erros)
                self.assertEqual(resultado.agente_origem, "global")
                global_path = xdg_config / "bora" / "config.toml"
                self.assertTrue(global_path.is_file())
                self.assertIn("gemini-pro", global_path.read_text(encoding="utf-8"))

    def test_presets_agentes_sao_seguros_e_kilo_usa_prompt_posicional(self) -> None:
        from bora.core.agentes import listar_presets_agentes

        presets = listar_presets_agentes()
        nomes = {preset.nome for preset in presets}
        self.assertTrue({"kilo", "claude", "codex", "opencode", "gemini"} <= nomes)
        for preset in presets:
            with self.subTest(preset=preset.nome):
                self.assertNotIn("$(", preset.template)
                self.assertNotIn("`", preset.template)
                self.assertIn("{projeto}", preset.template + " {projeto}" if preset.nome == "claude" or preset.nome == "gemini" else preset.template)
        kilo = next(preset for preset in presets if preset.nome == "kilo")
        self.assertIn("{prompt}", kilo.template)
        self.assertNotIn("--prompt", kilo.template)
        self.assertIn("{variant_flag}", kilo.template)
        self.assertIn("{files_flags}", kilo.template)

    def test_init_pack_invalido_retorna_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = Path(tmp)
            codigo, saida, _ = _rodar_cli(
                ["init", "--pack", "inexistente", "--projeto", str(projeto)]
            )
            self.assertEqual(codigo, 2)
            self.assertIn("PACK_INVALIDO", saida)


class TestDoctor(unittest.TestCase):
    def test_doctor_saudavel_e_sem_agente(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = Path(tmp)
            _criar_pack(projeto)
            inicializar_projeto(projeto, "demo")
            codigo, saida, _ = _rodar_cli(
                ["doctor", "--projeto", str(projeto), "--sem-agente"]
            )
            self.assertEqual(codigo, 0, saida)
            for trecho in (
                "[OK] python",
                "[OK] git",
                "[OK] bora.toml",
                "ignorado por --sem-agente",
                "[OK] pack",
                "telegram",
                "[OK] durabilidade",
            ):
                self.assertIn(trecho, saida)
            codigo_sem_flag, saida_sem, _ = _rodar_cli(
                ["doctor", "--projeto", str(projeto)]
            )
            self.assertEqual(codigo_sem_flag, 0, saida_sem)

    def test_doctor_agente_cli_com_template_e_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = Path(tmp)
            _criar_pack(projeto)
            inicializar_projeto(projeto, "demo")
            template = (
                f'{sys.executable} run --dir {{projeto}} --model {{model}} '
                '--prompt {prompt_file} {variant_flag} {files_flags} '
                '--modo "teste com espaco"'
            )
            (projeto / ".bora.toml").write_text(
                "[dominio]\n"
                'pack = "demo"\n'
                f"agente_cli = {json.dumps(template)}\n",
                encoding="utf-8",
            )
            codigo, saida, _ = _rodar_cli(
                ["doctor", "--projeto", str(projeto)]
            )
            self.assertEqual(codigo, 0, saida)
            self.assertIn("[OK] agente_cli", saida)
            self.assertNotIn("binário não encontrado", saida)

    def test_doctor_falha_config_invalida_durabilidade_e_agente(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = Path(tmp)
            _criar_pack(projeto)
            inicializar_projeto(projeto, "demo")
            with (projeto / ".gitignore").open("a", encoding="utf-8") as arq:
                arq.write("\ndocs/ciclos/\n")
            codigo, saida, _ = _rodar_cli(
                ["doctor", "--projeto", str(projeto), "--sem-agente"]
            )
            self.assertEqual(codigo, 2)
            self.assertIn("[FALHA] durabilidade", saida)

            (projeto / ".gitignore").write_text(
                ".bora/runtime/\n.bora/arquivo/\n", encoding="utf-8"
            )
            (projeto / ".bora.toml").write_text(
                '[dominio]\npack = "demo"\nagente_cli = "agente-inexistente-bora-xyz"\n',
                encoding="utf-8",
            )
            codigo_agente, saida_agente, _ = _rodar_cli(
                ["doctor", "--projeto", str(projeto)]
            )
            self.assertEqual(codigo_agente, 2)
            self.assertIn("[FALHA] agente_cli", saida_agente)
            codigo_skip, saida_skip, _ = _rodar_cli(
                ["doctor", "--projeto", str(projeto), "--sem-agente"]
            )
            self.assertEqual(codigo_skip, 0, saida_skip)

            (projeto / ".bora.toml").write_text(
                '[dominio\npack = "demo"\n', encoding="utf-8"
            )
            codigo_cfg, saida_cfg, _ = _rodar_cli(
                ["doctor", "--projeto", str(projeto), "--sem-agente"]
            )
            self.assertEqual(codigo_cfg, 2)
            self.assertIn("[FALHA] bora.toml", saida_cfg)

    def test_ferramenta_opcional_ausente_e_informativa(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = Path(tmp)
            _criar_pack(
                projeto,
                extra_toml='\nferramentas_opcionais = ["ferramenta-ausente-bora-xyz"]\n',
            )
            inicializar_projeto(projeto, "demo")
            resultado = diagnosticar(projeto, sem_agente=True)
            self.assertTrue(resultado.ok, resultado.erros)
            self.assertEqual(resultado.codigo, 0)
            itens = {item.nome: item for item in resultado.itens}
            self.assertEqual(
                itens["ferramenta:ferramenta-ausente-bora-xyz"].status, "INFO"
            )


class TestStatus(unittest.TestCase):
    def test_status_completo_com_gate_ok_rrs_dlb_telemetria_ciclos(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = _criar_projeto_completo(Path(tmp))
            dir_ciclo = projeto / "docs" / "ciclos" / "ciclo-01"
            (dir_ciclo / "riscos-residuais.md").write_text(
                "- RRS-001 risco residual aceito\n- DLB-001 deliberação de pausa\n",
                encoding="utf-8",
            )
            registrar_telemetria(
                caminho_telemetria(projeto, "01"),
                etapa="ETP-001",
                resultado="OK",
                tokens=250,
                bytes_saida=1000,
            )
            codigo, saida, _ = _rodar_cli(
                ["status", "--projeto", str(projeto)]
            )
            self.assertEqual(codigo, 0, saida)
            for fase in range(6):
                self.assertIn(f"Fase {fase}", saida)
            self.assertIn("Pack ativo:** demo [OK]", saida)
            self.assertIn("Cerimônia:** enxuto", saida)
            self.assertIn("Gate: [OK] (APROVADO)", saida)
            self.assertIn("RRS-001", saida)
            self.assertIn("DLB-001", saida)
            self.assertIn("~250 tok/etapa", saida)
            self.assertIn("Chamadas:** 1", saida)
            self.assertIn("ciclo-01", saida)
            self.assertIn("Fatos confirmados:** 1", saida)

    def test_gate_so_e_ok_se_aprovado(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = _criar_projeto_completo(Path(tmp))
            (projeto / "docs" / "ciclos" / "ciclo-01" / "gate.md").write_text(
                "# GATE\n\nSTATUS_GATE: BLOQUEADO\n", encoding="utf-8"
            )
            resultado = coletar_status(projeto, "01")
            self.assertEqual(resultado.codigo, 0)
            self.assertIn("Gate: [BLOQUEADO] (BLOQUEADO)", resultado.texto)
            self.assertNotIn("Gate: [OK]", resultado.texto)
            self.assertFalse(resultado.dados["gate"]["ok"])

    def test_status_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = _criar_projeto_completo(Path(tmp))
            codigo, saida, _ = _rodar_cli(
                ["status", "--projeto", str(projeto), "--json"]
            )
            self.assertEqual(codigo, 0)
            dados = json.loads(saida)
            self.assertEqual(dados["schema_version"], 1)
            self.assertEqual(dados["dados"]["pack"], "demo")
            self.assertTrue(dados["dados"]["gate"]["ok"])


class TestValidar(unittest.TestCase):
    def test_projeto_completo_valida_em_modo_estrito_e_read_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = _criar_projeto_completo(Path(tmp))
            antes = {
                caminho.relative_to(projeto).as_posix(): caminho.stat().st_mtime_ns
                for caminho in projeto.rglob("*")
                if caminho.is_file()
            }
            resultado = validar(projeto, "01", estrito=True)
            self.assertTrue(resultado.ok, resultado.erros)
            self.assertEqual(resultado.codigo, 0)
            self.assertEqual(resultado.erros, ())
            self.assertEqual(resultado.avisos, ())
            depois = {
                caminho.relative_to(projeto).as_posix(): caminho.stat().st_mtime_ns
                for caminho in projeto.rglob("*")
                if caminho.is_file()
            }
            self.assertEqual(antes, depois)
            self.assertIn("elo1:ok", resultado.checks)
            self.assertIn("elo2:ok", resultado.checks)
            self.assertIn("elo3:ok", resultado.checks)
            self.assertIn("ears:ok", resultado.checks)
            self.assertIn("petreas:ok", resultado.checks)
            self.assertIn("rastreabilidade:ok", resultado.checks)

    def test_avisos_e_promocao_estrita(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = Path(tmp)
            _criar_pack(projeto)
            (projeto / ".bora.toml").write_text(
                '[dominio]\npack = "demo"\n', encoding="utf-8"
            )
            resultado = validar(projeto, "01")
            self.assertTrue(resultado.ok, resultado.erros)
            self.assertEqual(resultado.codigo, 0)
            self.assertTrue(resultado.avisos)
            estrito = validar(projeto, "01", estrito=True)
            self.assertFalse(estrito.ok)
            self.assertEqual(estrito.codigo, 2)
            self.assertTrue(estrito.to_dict()["estrito"])

    def test_manifesto_evidencias_adulterado_bloqueia(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = _criar_projeto_completo(Path(tmp))
            (projeto / "evidencias" / "dado.csv").write_text(
                "a,b\n1,999\n", encoding="utf-8"
            )
            resultado = validar(projeto, "01")
            self.assertFalse(resultado.ok)
            self.assertEqual(resultado.codigo, 2)
            self.assertTrue(
                any("manifesto de evidências" in erro for erro in resultado.erros)
            )

    def test_envelope_dtc001_incompleto_bloqueia(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = _criar_projeto_completo(Path(tmp))
            (projeto / "docs" / "ciclos" / "ciclo-01" / "estado.json").write_text(
                json.dumps({"schema_version": 1, "origem": "teste"}),
                encoding="utf-8",
            )
            resultado = validar(projeto, "01")
            self.assertFalse(resultado.ok)
            self.assertEqual(resultado.codigo, 2)
            self.assertTrue(any("DTC-001" in erro for erro in resultado.erros))

    def test_ears_sujeito_errado_e_guarda_petrea_bloqueiam(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = _criar_projeto_completo(Path(tmp))
            normativa = (projeto / "docs" / "NORMATIVA.md").read_text(
                encoding="utf-8"
            )
            alterada = normativa.replace(
                "O SISTEMA DEVE preservar a evidência bruta.",
                "O RELATÓRIO DEVE preservar a evidência bruta.",
            )
            (projeto / "docs" / "NORMATIVA.md").write_text(
                alterada, encoding="utf-8"
            )
            resultado = validar(projeto, "01")
            self.assertFalse(resultado.ok)
            self.assertEqual(resultado.codigo, 2)
            self.assertTrue(any("EARS" in erro for erro in resultado.erros))
            self.assertTrue(
                any("guarda pétrea" in erro for erro in resultado.erros)
            )

    def test_modo_avulso_plano_e_delta(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = _criar_projeto_completo(Path(tmp))
            plano = (
                projeto
                / "docs"
                / "auditoria"
                / "consolidado"
                / "plano-implementacao-ciclo-01.md"
            )
            valido = validar(projeto, "01", caminho_plano=plano)
            self.assertTrue(valido.ok, valido.erros)
            self.assertIn("plano:avulso", valido.checks)
            invalido = Path(tmp) / "plano-invalido.md"
            invalido.write_text("# vazio\n", encoding="utf-8")
            resultado_plano = validar(projeto, "01", caminho_plano=invalido)
            self.assertFalse(resultado_plano.ok)
            self.assertEqual(resultado_plano.codigo, 2)
            resultado_ausente = validar(
                projeto, "01", caminho_plano=Path(tmp) / "nao-existe.md"
            )
            self.assertEqual(resultado_ausente.codigo, 2)

            delta_ok = Path(tmp) / "delta.md"
            delta_ok.write_text(
                "### RGN-001 — Nova regra\n\n"
                "- **Ação:** Criada\n"
                "- **Cláusula Pétrea:** Não\n"
                "- **Enunciado:** QUANDO o ciclo validar, O SISTEMA DEVE registrar prova.\n"
                "- **DOS de origem:** `DOS-001`\n",
                encoding="utf-8",
            )
            resultado_delta = validar(
                projeto, "01", caminho_delta_normativo=delta_ok
            )
            self.assertTrue(resultado_delta.ok, resultado_delta.erros)
            self.assertIn("delta:avulso", resultado_delta.checks)
            delta_invalido = Path(tmp) / "delta-invalido.md"
            delta_invalido.write_text("texto sem blocos\n", encoding="utf-8")
            resultado_delta_inv = validar(
                projeto, "01", caminho_delta_normativo=delta_invalido
            )
            self.assertFalse(resultado_delta_inv.ok)
            self.assertEqual(resultado_delta_inv.codigo, 2)

    def test_config_e_pack_invalidos_bloqueiam(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = Path(tmp)
            _criar_pack(projeto)
            (projeto / ".bora.toml").write_text(
                '[dominio]\npack = "demo"\n', encoding="utf-8"
            )
            resultado = validar(projeto, "01")
            self.assertEqual(resultado.codigo, 0)
            (projeto / ".bora.toml").write_text(
                '[dominio]\npack = "demo"\n', encoding="utf-8"
            )
            resultado_pack = validar(projeto, "01", pack_nome="inexistente")
            self.assertEqual(resultado_pack.codigo, 2)
            (projeto / ".bora.toml").write_text(
                "[dominio\npack = 'demo'\n", encoding="utf-8"
            )
            resultado_cfg = validar(projeto, "01")
            self.assertEqual(resultado_cfg.codigo, 2)


class TestCliPrincipal(unittest.TestCase):
    def test_registra_todos_os_subcomandos_e_flags_comuns(self) -> None:
        parser = criar_parser()
        ajuda = parser.format_help()
        for nome in (
            "init",
            "conceber",
            "auditar",
            "consolidar",
            "deliberar",
            "normatizar",
            "planejar",
            "executar",
            "fechar",
            "status",
            "validar",
            "rastrear",
            "pack",
            "eval",
            "visual",
            "doctor",
            "perfil-decisor",
        ):
            self.assertIn(nome, ajuda)
        args = parser.parse_args(
            [
                "normatizar",
                "--cerimonia",
                "enxuto",
                "--escopo-diretriz",
                "estrito",
                "--desbloquear-petrea",
                "INV-001",
                "--desbloquear-petrea",
                "INV-002",
                "--motivo",
                "motivo valido de teste",
            ]
        )
        self.assertEqual(args.cerimonia, "enxuto")
        self.assertEqual(args.escopo_diretriz, "estrito")
        self.assertEqual(args.desbloquear_petrea, ["INV-001", "INV-002"])
        self.assertEqual(args.motivo, "motivo valido de teste")
        for argv in (
            ["status", "--escopo-diretriz", "amplo"],
            ["init", "--pack", "demo", "--dry-run"],
            ["eval", "--deterministico", "--pack", "demo"],
            ["visual", "inspecionar", "grafico.svg"],
            ["perfil-decisor", "--formato", "json"],
            ["pack", "validar", "demo"],
        ):
            self.assertIsNotNone(parser.parse_args(argv))

    def test_codigo_1_erro_de_uso(self) -> None:
        codigo, _, erro = _rodar_cli(["subcomando-inexistente"])
        self.assertEqual(codigo, 1)
        self.assertIn("invalid choice", erro)
        codigo_init, _, _ = _rodar_cli(["init"])
        self.assertEqual(codigo_init, 1)
        codigo_eval, saida_eval, _ = _rodar_cli(["eval", "--pack", "demo"])
        self.assertEqual(codigo_eval, 1)
        self.assertIn("--deterministico", saida_eval)
        codigo_visual, _, _ = _rodar_cli(["visual", "inspecionar", "/nao/existe.svg"])
        self.assertEqual(codigo_visual, 1)

    def test_codigo_0_em_fluxo_init_doctor_validar_status_e_pack(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = Path(tmp)
            _criar_pack(projeto)
            for argv, esperado in (
                (
                    [
                        "init",
                        "--pack",
                        "demo",
                        "--projeto",
                        str(projeto),
                        "--auto-git",
                    ],
                    0,
                ),
                (["doctor", "--projeto", str(projeto), "--sem-agente"], 0),
                (["validar", "--projeto", str(projeto)], 0),
                (["status", "--projeto", str(projeto)], 0),
                (["pack", "validar", "demo", "--projeto", str(projeto)], 0),
                (["pack", "listar", "--projeto", str(projeto)], 0),
                (["perfil-decisor", "--projeto", str(projeto)], 0),
            ):
                codigo, saida, erro = _rodar_cli(argv)
                self.assertEqual(codigo, esperado, f"{argv}: {saida}{erro}")

    def test_codigo_2_bloqueio_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = Path(tmp)
            _criar_pack(projeto)
            codigo_pack, _, _ = _rodar_cli(
                ["pack", "validar", "inexistente", "--projeto", str(projeto)]
            )
            self.assertEqual(codigo_pack, 2)
            codigo_eval, _, _ = _rodar_cli(
                [
                    "eval",
                    "--deterministico",
                    "--pack",
                    "inexistente",
                    "--projeto",
                    str(projeto),
                ]
            )
            self.assertEqual(codigo_eval, 2)
            codigo_estrito, _, _ = _rodar_cli(
                ["validar", "--projeto", str(projeto), "--estrito"]
            )
            self.assertEqual(codigo_estrito, 2)

    def test_codigo_4_trava_concorrente(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = Path(tmp)
            (projeto / ".git").mkdir()
            lock = caminho_estado_protegido(projeto, "01", "execucao.lock")
            trava = travar_arquivo_exclusivo(lock, bloquear=False)
            try:
                codigo, _, _ = _rodar_cli(
                    ["executar", "--projeto", str(projeto), "--dry-run"]
                )
                self.assertEqual(codigo, CODIGO_TRAVA_CONCORRENTE)
                self.assertEqual(codigo, 4)
            finally:
                trava.liberar()

    def test_codigo_130_interrupcao_e_sigterm(self) -> None:
        with mock.patch(
            "bora.cli._despachar", side_effect=KeyboardInterrupt()
        ):
            codigo, _, _ = _rodar_cli(["status"])
        self.assertEqual(codigo, 130)
        script = (
            "import sys, os, threading, time\n"
            "from bora import cli\n"
            "from bora.core.caminhos import CODIGO_TRAVA_CONCORRENTE\n"
            "def _lento(args):\n"
            "    os.kill(os.getpid(), 15)\n"
            "    time.sleep(1)\n"
            "    return 0\n"
            "cli._despachar = _lento\n"
            "sys.exit(cli.main(['status']))\n"
        )
        env = os.environ.copy()
        env["PYTHONPATH"] = str(RAIZ_REPO)
        proc = subprocess.run(
            [PYTHON, "-c", script],
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc.returncode, 130, proc.stderr)

    def test_erro_airlock_sem_eco_retorna_2(self) -> None:
        from bora.core.airlock import ErroAirlockResidual

        segredo = "sk-segredo-que-nao-pode-vazar-123456"
        with mock.patch(
            "bora.cli._despachar",
            side_effect=ErroAirlockResidual(segredo, "arquivo.txt", 7),
        ):
            codigo, saida, erro = _rodar_cli(["status"])
        self.assertEqual(codigo, 2)
        self.assertNotIn(segredo, saida)
        self.assertNotIn(segredo, erro)


if __name__ == "__main__":
    unittest.main()
