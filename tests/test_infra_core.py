"""Testes da fundação de infraestrutura do núcleo (caminhos, config, progresso, terminal)."""

from __future__ import annotations

import ast
import io
import os
import stat
import tempfile
import threading
import time
import tomllib
import unittest
from dataclasses import FrozenInstanceError
from datetime import datetime
from pathlib import Path
from unittest import mock

from bora.core.caminhos import (
    CAMINHOS_CANONICOS,
    CODIGO_TRAVA_CONCORRENTE,
    ArquivoJaTravadoError,
    caminho_estado_protegido,
    escrever_texto_atomico,
    timestamp_iso_local,
    travar_arquivo_exclusivo,
)
from bora.core.config import (
    ConfigProjeto,
    caminho_config_global,
    carregar_config,
    carregar_config_global,
)
from bora.core.progresso import (
    SinalDeVida,
    intervalo_heartbeat,
    ler_ultima_linha_log,
    remover_codigos_ansi,
)
from bora.core.terminal import (
    detectar_modo_terminal,
    renderizar_atalhos,
    renderizar_painel,
    renderizar_sintaxe,
    suporta_cor,
)


class TestCaminhos(unittest.TestCase):
    def test_constantes_canonicas(self) -> None:
        self.assertEqual(CAMINHOS_CANONICOS["runtime"], ".bora/runtime/")
        self.assertEqual(CAMINHOS_CANONICOS["arquivo"], ".bora/arquivo/")
        self.assertEqual(CAMINHOS_CANONICOS["ciclos"], "docs/ciclos/")
        self.assertEqual(CAMINHOS_CANONICOS["normativa"], "docs/NORMATIVA.md")
        self.assertEqual(CAMINHOS_CANONICOS["evidencias"], "evidencias/")
        self.assertEqual(CAMINHOS_CANONICOS["modelo"], "modelo/")
        self.assertEqual(CAMINHOS_CANONICOS["saida"], "saida/")

    def test_escrita_atomica_fsync_replace_e_permissao(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            destino = Path(tmp) / "sub" / "arquivo.txt"
            eventos: list[str] = []
            fsync_real = os.fsync
            replace_real = os.replace

            def fake_fsync(fd: int) -> None:
                eventos.append("fsync")
                fsync_real(fd)

            def fake_replace(src: str, dst: str) -> None:
                eventos.append("replace")
                replace_real(src, dst)

            with mock.patch("bora.core.caminhos.os.fsync", side_effect=fake_fsync):
                with mock.patch(
                    "bora.core.caminhos.os.replace", side_effect=fake_replace
                ):
                    escrever_texto_atomico(destino, "conteúdo durável")

            self.assertEqual(destino.read_text(encoding="utf-8"), "conteúdo durável")
            self.assertEqual(eventos.count("fsync"), 2)
            self.assertEqual(eventos.count("replace"), 1)
            indice_replace = eventos.index("replace")
            self.assertGreater(indice_replace, 0)
            self.assertLess(indice_replace, len(eventos) - 1)
            self.assertEqual(
                stat.S_IMODE(destino.stat().st_mode),
                0o644,
            )
            temporarios = list(destino.parent.glob(".*.tmp"))
            self.assertEqual(temporarios, [])

    def test_trava_concorrente_retorna_codigo_4(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            trava = Path(tmp) / "ciclo.lock"
            primeira = travar_arquivo_exclusivo(trava, bloquear=False)
            try:
                with self.assertRaises(ArquivoJaTravadoError) as ctx:
                    travar_arquivo_exclusivo(trava, bloquear=False)
                self.assertEqual(ctx.exception.codigo, CODIGO_TRAVA_CONCORRENTE)
                self.assertEqual(ctx.exception.codigo, 4)
            finally:
                primeira.liberar()
            segunda = travar_arquivo_exclusivo(trava, bloquear=False)
            with segunda:
                self.assertTrue(segunda.fileno() >= 0)

    def test_trava_bloqueante_com_contexto(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            trava = Path(tmp) / "bloqueante.lock"
            with travar_arquivo_exclusivo(trava, bloquear=True) as handle:
                self.assertEqual(handle.caminho, trava)
            with travar_arquivo_exclusivo(trava, bloquear=True):
                pass

    def test_estado_protegido_git_e_xdg(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = Path(tmp) / "projeto"
            (projeto / ".git").mkdir(parents=True)
            caminho_git = caminho_estado_protegido(projeto, "01", "manifesto.json")
            self.assertEqual(
                caminho_git,
                projeto.resolve()
                / ".git"
                / "bora"
                / "ciclos"
                / "01"
                / "manifesto.json",
            )
            self.assertTrue(str(caminho_git).startswith(str(projeto.resolve())))

            projeto_sem_git = Path(tmp) / "sem-git"
            projeto_sem_git.mkdir()
            xdg = Path(tmp) / "xdg-state"
            with mock.patch.dict(
                os.environ, {"XDG_STATE_HOME": str(xdg)}, clear=False
            ):
                caminho_xdg = caminho_estado_protegido(
                    projeto_sem_git, 2, "estado.json"
                )
            self.assertTrue(str(caminho_xdg).startswith(str(xdg / "bora")))
            self.assertIn("ciclo-02", str(caminho_xdg))
            self.assertNotIn(str(projeto_sem_git.resolve()), str(caminho_xdg))

    def test_estado_protegido_fallback_home(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = Path(tmp) / "projeto"
            projeto.mkdir()
            home = Path(tmp) / "home"
            with mock.patch.dict(
                os.environ, {"HOME": str(home)}, clear=False
            ):
                with mock.patch.dict(os.environ, {}, clear=False):
                    os.environ.pop("XDG_STATE_HOME", None)
                    caminho = caminho_estado_protegido(projeto, "03", "x.json")
            self.assertIn(".local/state/bora", str(caminho))
            self.assertIn("ciclo-03", str(caminho))

    def test_timestamp_iso_local_com_offset(self) -> None:
        valor = timestamp_iso_local()
        parseado = datetime.fromisoformat(valor)
        self.assertIsNotNone(parseado.utcoffset())
        self.assertIn("T", valor)


class TestConfig(unittest.TestCase):
    def _gravar(self, tmp: str, conteudo: str) -> Path:
        caminho = Path(tmp) / ".bora.toml"
        caminho.write_text(conteudo, encoding="utf-8")
        return caminho

    def test_defaults_e_imutabilidade(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = carregar_config(Path(tmp))
            self.assertIsInstance(config, ConfigProjeto)
            self.assertIsNone(config.erro_critico)
            self.assertEqual(config.dominio.vcs, "git")
            self.assertFalse(config.dominio.permitir_scripts_pack)
            self.assertEqual(config.dominio.arquivos_credencial, ())
            self.assertEqual(config.evidencias.diretorios, ("evidencias",))
            self.assertTrue(config.evidencias.imutavel)
            self.assertTrue(config.evidencias.sanitizar_exif)
            self.assertEqual(config.planejamento.max_arquivos_por_etapa, 6)
            self.assertEqual(config.planejamento.orcamento_mapa_bytes, 28000)
            self.assertEqual(config.planejamento.lote_expansao, 3)
            self.assertFalse(config.limites.abortar_no_limite)
            self.assertTrue(config.airlock.sanitizar_padrao)
            self.assertEqual(config.execucao.quorum_verificadores, 2)
            with self.assertRaises(FrozenInstanceError):
                config.dominio.pack = "outro"  # type: ignore[misc]
            with self.assertRaises(FrozenInstanceError):
                config.erro_critico = "x"  # type: ignore[misc]

    def test_parse_completo_das_secoes(self) -> None:
        conteudo = """
[dominio]
pack = "relatorio"
cerimonia = "completo"
vcs = "git"
permitir_scripts_pack = true
agente_cli = "kilo"
arquivos_credencial = ["~/.config/agente/auth.json"]

[evidencias]
diretorios = ["evidencias", "fontes"]
imutavel = true
sanitizar_exif = false

[verificacao]
cmd_etapa = "python3 -m unittest"
cmd_global = "python3 -m unittest discover"
cmd_render = "make render"
repetir = 2

[git]
branch_protegida = ["main", "prod"]
isolar_branch = false
push_auto = true
remoto_permitido = ["origin"]

[conceber]
max_semente_bytes = 1024
max_historico_bytes = 2048

[visual]
rotas = ["/", "/login"]
timeout_pagina = 15

[planejamento]
modo_esqueleto = false
max_arquivos_por_etapa = 4
orcamento_mapa_bytes = 5000
lote_expansao = 2

[limites]
max_chamadas_sessao = 50
timeout_padrao_s = 300
abortar_no_limite = true

[airlock]
sanitizar_padrao = true
ignorar_padroes = ["^Relatório Técnico$"]
ignorar_termos = ["Relatório Técnico"]

[execucao]
quorum_verificadores = 3

[rastreabilidade.mapa]
"seguranca" = "docs/seguranca.md"

[[guardas_custom]]
nome = "guarda-exemplo"
modo = "bloqueante"
"""
        with tempfile.TemporaryDirectory() as tmp:
            config = carregar_config(self._gravar(tmp, conteudo))
            self.assertIsNone(config.erro_critico, config.erro_critico)
            self.assertEqual(config.dominio.pack, "relatorio")
            self.assertEqual(config.dominio.cerimonia, "completo")
            self.assertTrue(config.dominio.permitir_scripts_pack)
            self.assertEqual(config.dominio.agente_cli, "kilo")
            self.assertEqual(
                config.dominio.arquivos_credencial, ("~/.config/agente/auth.json",)
            )
            self.assertEqual(config.evidencias.diretorios, ("evidencias", "fontes"))
            self.assertFalse(config.evidencias.sanitizar_exif)
            self.assertEqual(config.verificacao.cmd_etapa, "python3 -m unittest")
            self.assertEqual(config.verificacao.repetir, 2)
            self.assertEqual(config.git.branch_protegida, ("main", "prod"))
            self.assertFalse(config.git.isolar_branch)
            self.assertTrue(config.git.push_auto)
            self.assertEqual(config.git.remoto_permitido, ("origin",))
            self.assertEqual(config.conceber.max_semente_bytes, 1024)
            self.assertEqual(config.visual.rotas, ("/", "/login"))
            self.assertEqual(config.visual.timeout_pagina, 15)
            self.assertFalse(config.planejamento.modo_esqueleto)
            self.assertEqual(config.planejamento.max_arquivos_por_etapa, 4)
            self.assertTrue(config.limites.abortar_no_limite)
            self.assertEqual(config.airlock.ignorar_termos, ("Relatório Técnico",))
            self.assertEqual(
                config.airlock.ignorar_padroes, ("^Relatório Técnico$",)
            )
            self.assertEqual(config.execucao.quorum_verificadores, 3)
            self.assertEqual(
                dict(config.rastreabilidade.mapa),
                {"seguranca": "docs/seguranca.md"},
            )
            self.assertEqual(len(config.guardas_custom), 1)
            self.assertEqual(config.guardas_custom[0]["nome"], "guarda-exemplo")

    def test_caminho_config_global_xdg_e_fallback_home(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            home = raiz / "home"
            xdg = raiz / "xdg-config"
            with mock.patch.dict(
                os.environ,
                {"HOME": str(home), "XDG_CONFIG_HOME": str(xdg)},
                clear=False,
            ):
                self.assertEqual(
                    caminho_config_global(), xdg / "bora" / "config.toml"
                )
            with mock.patch.dict(
                os.environ, {"HOME": str(home)}, clear=False
            ):
                os.environ.pop("XDG_CONFIG_HOME", None)
                self.assertEqual(
                    caminho_config_global(),
                    home / ".config" / "bora" / "config.toml",
                )

    def test_fallback_config_global_apenas_preferencias_agente(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            home = raiz / "home"
            global_path = home / ".config" / "bora" / "config.toml"
            global_path.parent.mkdir(parents=True)
            global_path.write_text(
                "[dominio]\n"
                'agente_cli = "global-agent --flag {prompt}"\n'
                'arquivos_credencial = ["kilo/auth.json"]\n'
                "pack = \"nao-copiar\"\n"
                "[verificacao]\n"
                'cmd_etapa = "comando-perigoso"\n'
                'cmd_render = "render-perigoso"\n',
                encoding="utf-8",
            )
            projeto = raiz / "projeto"
            projeto.mkdir()
            with mock.patch.dict(
                os.environ, {"HOME": str(home)}, clear=False
            ):
                os.environ.pop("XDG_CONFIG_HOME", None)
                cfg = carregar_config(projeto)
                self.assertIsNone(cfg.erro_critico)
                self.assertEqual(
                    cfg.dominio.agente_cli, "global-agent --flag {prompt}"
                )
                self.assertEqual(
                    cfg.dominio.arquivos_credencial, ("kilo/auth.json",)
                )
                self.assertEqual(cfg.dominio.pack, "")
                self.assertIsNone(cfg.verificacao.cmd_etapa)
                self.assertIsNone(cfg.verificacao.cmd_global)
                self.assertIsNone(cfg.verificacao.cmd_render)
                self.assertIsNone(carregar_config_global().erro_critico)
            (projeto / ".bora.toml").write_text(
                "[dominio]\n"
                'agente_cli = "local-agent --flag {prompt}"\n'
                "arquivos_credencial = []\n",
                encoding="utf-8",
            )
            with mock.patch.dict(
                os.environ, {"HOME": str(home)}, clear=False
            ):
                os.environ.pop("XDG_CONFIG_HOME", None)
                cfg_local = carregar_config(projeto)
                self.assertEqual(
                    cfg_local.dominio.agente_cli,
                    "local-agent --flag {prompt}",
                )
                self.assertEqual(cfg_local.dominio.arquivos_credencial, ())
            global_path.write_text(
                "[dominio]\nagente_cli = 123\n", encoding="utf-8"
            )
            with mock.patch.dict(
                os.environ, {"HOME": str(home)}, clear=False
            ):
                os.environ.pop("XDG_CONFIG_HOME", None)
                cfg_invalida = carregar_config(projeto)
                self.assertIsNotNone(cfg_invalida.erro_critico)

    def test_sintaxe_toml_invalida_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = carregar_config(
                self._gravar(tmp, '[dominio]\npack = "sem-fechar\n')
            )
            self.assertIsNotNone(config.erro_critico)

    def test_tipos_invalidos_em_secoes_criticas(self) -> None:
        casos = [
            "[dominio]\npack = 123\n",
            "[dominio]\narquivos_credencial = \"unico\"\n",
            "[evidencias]\ndiretorios = \"evidencias\"\n",
            "[git]\nisolar_branch = \"sim\"\n",
            "[verificacao]\nrepetir = \"duas\"\n",
            "[airlock]\nignorar_termos = \"termo\"\n",
        ]
        for conteudo in casos:
            with self.subTest(conteudo=conteudo):
                with tempfile.TemporaryDirectory() as tmp:
                    config = carregar_config(self._gravar(tmp, conteudo))
                    self.assertIsNotNone(config.erro_critico)

    def test_chave_desconhecida_apenas_aviso(self) -> None:
        conteudo = """
chave_solta = 1

[dominio]
pack = "relatorio"
extra_inexistente = true
"""
        with tempfile.TemporaryDirectory() as tmp:
            config = carregar_config(self._gravar(tmp, conteudo))
            self.assertIsNone(config.erro_critico)
            self.assertTrue(
                any("chave_solta" in aviso for aviso in config.avisos)
            )
            self.assertTrue(
                any("dominio.extra_inexistente" in aviso for aviso in config.avisos)
            )

    def test_allowlist_airlock_rejeita_sensiveis_e_regex_amplas(self) -> None:
        entradas_proibidas = [
            "-----BEGIN PRIVATE KEY-----",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop",
            "AKIAIOSFODNN7EXAMPLE",
            "ghp_abcdefghijklmnopqrstuvwxyz1234567890",
            "sk-abcdefghijklmnopqrstuvwx",
            "AIzaSyA1234567890abcdefghijklmnopqrstuv",
            "xoxb-1234567890-abcdefghijkl",
            "123.456.789-09",
            "12.345.678/0001-95",
            "usuario@exemplo.com",
            "(11) 98765-4321",
        ]
        for entrada in entradas_proibidas:
            with self.subTest(entrada=entrada):
                conteudo = (
                    "[airlock]\n"
                    f'ignorar_termos = ["{entrada}"]\n'
                )
                with tempfile.TemporaryDirectory() as tmp:
                    config = carregar_config(self._gravar(tmp, conteudo))
                    self.assertIsNotNone(config.erro_critico)
                    self.assertNotIn(entrada, config.airlock.ignorar_termos)

    def test_allowlist_airlock_rejeita_padroes_amplos(self) -> None:
        padroes = [".*", ".+", "^.*$", "[A-Za-z]+", r"\d{11}", "a|b", "(?P<x>.*)"]
        for padrao in padroes:
            with self.subTest(padrao=padrao):
                conteudo = (
                    "[airlock]\n"
                    f'ignorar_padroes = ["{padrao.replace(chr(92), chr(92) * 2)}"]\n'
                )
                with tempfile.TemporaryDirectory() as tmp:
                    config = carregar_config(self._gravar(tmp, conteudo))
                    self.assertIsNotNone(config.erro_critico)
                    self.assertNotIn(padrao, config.airlock.ignorar_padroes)

    def test_allowlist_airlock_regex_invalida_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = carregar_config(
                self._gravar(tmp, '[airlock]\nignorar_padroes = ["["]\n')
            )
            self.assertIsNotNone(config.erro_critico)
            self.assertEqual(config.airlock.ignorar_padroes, ())

    def test_guardas_nao_podem_ser_desativados(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = carregar_config(
                self._gravar(
                    tmp,
                    "[airlock]\nsanitizar_padrao = false\n"
                    "[evidencias]\nimutavel = false\n"
                    "[execucao]\nignorar_guardas = true\n",
                )
            )
            self.assertIsNotNone(config.erro_critico)
            self.assertTrue(config.airlock.sanitizar_padrao)
            self.assertTrue(config.evidencias.imutavel)
            self.assertFalse(hasattr(config.execucao, "ignorar_guardas"))
            self.assertTrue(
                any("ignorar_guardas" in aviso for aviso in config.avisos)
            )


class TestProgresso(unittest.TestCase):
    def test_env_intervalo(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("BORA_HEARTBEAT", None)
            self.assertEqual(intervalo_heartbeat(), 30.0)
        with mock.patch.dict(os.environ, {"BORA_HEARTBEAT": "0"}):
            self.assertEqual(intervalo_heartbeat(), 0.0)
            sinal = SinalDeVida()
            self.assertFalse(sinal.ativo)
            sinal.iniciar()
            self.assertIsNone(sinal.thread)
        with mock.patch.dict(os.environ, {"BORA_HEARTBEAT": "invalido"}):
            self.assertEqual(intervalo_heartbeat(), 30.0)

    def test_leitura_ultima_linha_remove_ansi(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "saida.log"
            log.write_text(
                "primeira\n\x1b[31mlinha vermelha\x1b[0m\n   \n\n",
                encoding="utf-8",
            )
            self.assertEqual(ler_ultima_linha_log(log), "linha vermelha")
            self.assertEqual(
                remover_codigos_ansi("\x1b[1;32mok\x1b[0m"), "ok"
            )
            self.assertEqual(ler_ultima_linha_log(Path(tmp) / "ausente.log"), "")

    def test_heartbeat_thread_daemon_e_emissao(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "agente.log"
            log.write_text("linha final \x1b[32mcolorida\x1b[0m\n", encoding="utf-8")
            recebidas: list[str] = []
            evento = threading.Event()

            def callback(mensagem: str) -> None:
                recebidas.append(mensagem)
                evento.set()

            sinal = SinalDeVida(
                caminho_log=log, intervalo_s=0.02, callback=callback
            )
            with sinal as ativo:
                self.assertTrue(ativo.ativo)
                self.assertIsNotNone(ativo.thread)
                self.assertTrue(ativo.thread.daemon)
                self.assertTrue(evento.wait(timeout=2.0))
            sinal.parar()
            self.assertTrue(recebidas)
            self.assertIn("linha final colorida", recebidas[0])
            self.assertNotIn("\x1b", recebidas[0])
            time.sleep(0.05)
            self.assertFalse(sinal.rodando)

    def test_saida_padrao_sem_callback(self) -> None:
        buffer = io.StringIO()
        sinal = SinalDeVida(intervalo_s=0.02, saida=buffer)
        sinal.iniciar()
        time.sleep(0.08)
        sinal.parar()
        self.assertIn("[progresso]", buffer.getvalue())


class TestTerminal(unittest.TestCase):
    def _amb(self) -> dict[str, str]:
        return {"PATH": os.environ.get("PATH", "")}

    def test_plain_sem_ansi(self) -> None:
        buffer = io.StringIO()
        ambiente = self._amb()
        self.assertEqual(detectar_modo_terminal(buffer, ambiente), "plain")
        painel = renderizar_painel(
            "Título", "Conteúdo", modo="plain", stream=buffer
        )
        self.assertNotIn("\x1b[", painel)
        self.assertIn("Título", painel)
        self.assertIn("Conteúdo", painel)
        sintaxe = renderizar_sintaxe(
            "def x():\n    return 1", "python", modo="plain", stream=buffer
        )
        self.assertEqual(sintaxe, "def x():\n    return 1")
        atalhos = renderizar_atalhos(
            {"?": "ajuda", "q": "sair"}, modo="plain", stream=buffer
        )
        self.assertIn("?", atalhos)
        self.assertIn("ajuda", atalhos)
        self.assertNotIn("\x1b[", atalhos)
        self.assertFalse(suporta_cor("plain", buffer, ambiente))

    def test_ansi_respeita_no_color_e_dumb(self) -> None:
        buffer = io.StringIO()
        ambiente = self._amb()
        ambiente["BORA_TERMINAL"] = "ansi"
        self.assertEqual(detectar_modo_terminal(buffer, ambiente), "ansi")
        painel = renderizar_painel(
            "Aviso", "texto", modo="ansi", stream=buffer, ambiente=ambiente
        )
        self.assertIn("\x1b[", painel)
        self.assertTrue(suporta_cor("ansi", buffer, ambiente))
        sintaxe = renderizar_sintaxe(
            "x = 1", "python", modo="ansi", stream=buffer, ambiente=ambiente
        )
        self.assertIn("\x1b[", sintaxe)
        atalhos = renderizar_atalhos(
            [("q", "sair")], modo="ansi", stream=buffer, ambiente=ambiente
        )
        self.assertIn("\x1b[", atalhos)

        ambiente_no_color = dict(ambiente, NO_COLOR="1")
        self.assertEqual(
            detectar_modo_terminal(buffer, ambiente_no_color), "plain"
        )
        self.assertNotIn(
            "\x1b[",
            renderizar_painel(
                "A",
                "B",
                modo="ansi",
                stream=buffer,
                ambiente=ambiente_no_color,
            ),
        )
        ambiente_dumb = dict(ambiente, TERM="dumb")
        self.assertEqual(detectar_modo_terminal(buffer, ambiente_dumb), "plain")

    def test_rich_quando_disponivel_e_tty(self) -> None:
        class FakeTTY(io.StringIO):
            def isatty(self) -> bool:
                return True

        buffer = FakeTTY()
        ambiente = self._amb()
        modo = detectar_modo_terminal(buffer, ambiente)
        if modo != "rich":
            ambiente["BORA_TERMINAL"] = "rich"
            modo = detectar_modo_terminal(buffer, ambiente)
        self.assertEqual(modo, "rich")
        painel = renderizar_painel(
            "Painel Rich",
            "Conteúdo",
            modo="rich",
            stream=buffer,
            ambiente=ambiente,
        )
        self.assertIn("Painel Rich", painel)
        self.assertIn("Conteúdo", painel)
        sintaxe = renderizar_sintaxe(
            "def soma(a, b):\n    return a + b",
            "python",
            modo="rich",
            stream=buffer,
            ambiente=ambiente,
        )
        self.assertIn("soma", sintaxe)
        atalhos = renderizar_atalhos(
            {"V": "ver arquivo", "/pausar": "pausar"},
            modo="rich",
            stream=buffer,
            ambiente=ambiente,
        )
        self.assertIn("pausar", atalhos)

    def test_rich_com_no_color_nao_emite_ansi(self) -> None:
        ambiente = self._amb()
        ambiente.update({"BORA_TERMINAL": "rich", "NO_COLOR": "1"})
        painel = renderizar_painel(
            "Sem cor", "texto", modo="rich", ambiente=ambiente
        )
        self.assertNotIn("\x1b[", painel)
        self.assertIn("Sem cor", painel)


class TestIsolamentoDiretriz(unittest.TestCase):
    def test_core_nao_importa_packs(self) -> None:
        raiz = Path(__file__).resolve().parents[1]
        for arquivo in sorted((raiz / "bora" / "core").rglob("*.py")):
            arvore = ast.parse(arquivo.read_text(encoding="utf-8"))
            for no in ast.walk(arvore):
                if isinstance(no, ast.Import):
                    for alias in no.names:
                        self.assertFalse(
                            alias.name.startswith("bora.packs"),
                            f"{arquivo}: import {alias.name}",
                        )
                elif isinstance(no, ast.ImportFrom):
                    modulo = no.module or ""
                    self.assertFalse(
                        modulo.startswith("bora.packs") or modulo == "packs",
                        f"{arquivo}: from {modulo} import ...",
                    )
                    for alias in no.names:
                        self.assertNotEqual(
                            f"{modulo}.{alias.name}", "bora.packs", arquivo
                        )

    def test_pyproject_mantem_apenas_rich(self) -> None:
        raiz = Path(__file__).resolve().parents[1]
        with (raiz / "pyproject.toml").open("rb") as arquivo:
            dados = tomllib.load(arquivo)
        self.assertEqual(
            dados["project"]["dependencies"], ["rich>=13.7.0,<15.0.0"]
        )


if __name__ == "__main__":
    unittest.main()
