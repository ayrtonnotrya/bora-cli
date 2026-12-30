"""Testes do runner resiliente e do workspace Git restrito."""

from __future__ import annotations

import ast
import json
import os
import signal
import stat
import subprocess
import sys
import tempfile
import time
import tomllib
import unittest
from datetime import datetime
from pathlib import Path
from unittest import mock

from bora.core import git_workspace as mod_git
from bora.core import runner as mod_runner
from bora.core.caminhos import travar_arquivo_exclusivo
from bora.core.git_workspace import (
    ReadOnlyGuard,
    ViolacaoReadOnlyError,
    analisar_status_porcelain,
    arquivos_alterados_entre_diffs,
    caminho_permitido_na_etapa,
    caminhos_alvos,
    capturar_diff,
    commit_atomico,
    detectar_referencias_efemeras,
    estado_read_only,
    executar_git,
    preparar_branch_ciclo,
    reverter_arquivos,
    sanear_referencias_duradouras,
    status_porcelain,
    validar_branch_commit,
    validar_referencias_duradouras,
    verificar_read_only_guard,
)
from bora.core.runner import (
    CODIGO_INTERRUPCAO,
    CODIGO_TIMEOUT,
    DELIMITADOR_DADOS_FECHAMENTO,
    DELIMITADOR_DIRETIVA_FECHAMENTO,
    LIMITE_MAX_ARG_STRLEN_BYTES,
    MARCADOR_TEMPORARIO,
    STATUS_AGENTE_NAO_CONFIGURADO,
    STATUS_FERRAMENTA_AUSENTE,
    STATUS_INTERROMPIDO,
    STATUS_LIMITE_EXCEDIDO,
    STATUS_OK,
    STATUS_TIMEOUT,
    LimiteChamadasSessaoError,
    ambiente_agente,
    caminho_telemetria,
    cercar_dados_nao_confiaveis,
    cercar_diretiva_operador,
    contar_chamadas_telemetria,
    custo_medio_por_etapa,
    executar_agente_cli,
    executar_comando_monitorado,
    executar_ferramenta_opcional,
    formatar_files_flags,
    instalar_handler_sigterm,
    registrar_telemetria,
    sanitizar_egresso_airlock,
)

RAIZ_REPO = Path(__file__).resolve().parents[1]
PYTHON = sys.executable


def _rodar_git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout


def _criar_repo(tmp: Path, *, commit_inicial: bool = True) -> Path:
    repo = tmp / "repo"
    repo.mkdir()
    _rodar_git(repo, "init", "-q", "-b", "main")
    _rodar_git(repo, "config", "user.email", "teste@exemplo.invalid")
    _rodar_git(repo, "config", "user.name", "Teste Bora")
    if commit_inicial:
        (repo / "README.md").write_text("inicial\n", encoding="utf-8")
        _rodar_git(repo, "add", "README.md")
        _rodar_git(repo, "commit", "-qm", "chore: inicial")
    return repo


def _script_aux(tmp: Path, nome: str, conteudo: str) -> Path:
    caminho = tmp / nome
    caminho.write_text(conteudo, encoding="utf-8")
    return caminho


def _env_python() -> dict[str, str]:
    env = os.environ.copy()
    existente = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (
        str(RAIZ_REPO) if not existente else str(RAIZ_REPO) + os.pathsep + existente
    )
    return env


class TestRunnerFerramentaOpcao(unittest.TestCase):
    def test_ferramenta_ausente_nunca_retorna_ok(self) -> None:
        resultado = executar_ferramenta_opcional(
            "ferramenta-inexistente-bora", ["--x"], timeout=2
        )
        self.assertEqual(resultado.status, STATUS_FERRAMENTA_AUSENTE)
        self.assertFalse(resultado.ok)
        self.assertIsNone(resultado.returncode)
        self.assertNotEqual(resultado.status, STATUS_OK)

    def test_ferramenta_presente_usa_shell_false_e_timeout(self) -> None:
        real_run = subprocess.run
        capturado: dict[str, object] = {}

        def fake_run(*args, **kwargs):
            capturado.update(kwargs)
            return real_run(*args, **kwargs)

        with mock.patch(
            "bora.core.runner.subprocess.run", side_effect=fake_run
        ):
            resultado = executar_ferramenta_opcional(
                PYTHON, ["-c", "print('ok')"], timeout=3
            )
        self.assertTrue(resultado.ok)
        self.assertEqual(resultado.status, STATUS_OK)
        self.assertEqual(resultado.stdout.strip(), "ok")
        self.assertIs(capturado.get("shell"), False)
        self.assertIn("timeout", capturado)
        self.assertIsNotNone(capturado.get("timeout"))

    def test_ferramenta_timeout_retorna_124(self) -> None:
        resultado = executar_ferramenta_opcional(
            PYTHON, ["-c", "import time; time.sleep(5)"], timeout=0.2
        )
        self.assertEqual(resultado.status, STATUS_TIMEOUT)
        self.assertEqual(resultado.returncode, CODIGO_TIMEOUT)
        self.assertFalse(resultado.ok)

    def test_ferramenta_codigo_nao_zero_nao_e_ok(self) -> None:
        resultado = executar_ferramenta_opcional(
            PYTHON, ["-c", "import sys; sys.exit(7)"], timeout=3
        )
        self.assertFalse(resultado.ok)
        self.assertEqual(resultado.returncode, 7)


class TestRunnerMonitorado(unittest.TestCase):
    def test_cadeia_e_overrides_iniciais(self) -> None:
        cmd = (
            f"BORA_TESTE=valor {PYTHON} -c "
            f"\"import os; print('A=' + os.environ['BORA_TESTE'])\""
            f" && /bin/echo B"
        )
        resultado = executar_comando_monitorado(cmd, timeout=5)
        self.assertTrue(resultado.ok, resultado.to_dict())
        self.assertIn("A=valor", resultado.stdout)
        self.assertIn("B", resultado.stdout)

    def test_popen_shell_false_e_start_new_session(self) -> None:
        real_popen = subprocess.Popen
        capturado: dict[str, object] = {}

        def fake_popen(*args, **kwargs):
            capturado.update(kwargs)
            return real_popen(*args, **kwargs)

        with mock.patch(
            "bora.core.runner.subprocess.Popen", side_effect=fake_popen
        ):
            resultado = executar_comando_monitorado(
                [PYTHON, "-c", "print('ok')"], timeout=5
            )
        self.assertTrue(resultado.ok)
        self.assertIs(capturado.get("shell"), False)
        self.assertIs(capturado.get("start_new_session"), True)

    def test_timeout_mata_grupo_de_processos_sem_orfaos(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pidfile = Path(tmp) / "pid.txt"
            codigo = (
                "import subprocess, sys, time;"
                "p = subprocess.Popen([sys.executable, '-c', "
                "'import time; time.sleep(30)']);"
                "open(sys.argv[1], 'w').write(str(p.pid));"
                "time.sleep(30)"
            )
            resultado = executar_comando_monitorado(
                [PYTHON, "-c", codigo, str(pidfile)], timeout=0.8
            )
            self.assertEqual(resultado.status, STATUS_TIMEOUT)
            self.assertEqual(resultado.returncode, CODIGO_TIMEOUT)
            for _ in range(20):
                if pidfile.exists() and pidfile.read_text().strip():
                    break
                time.sleep(0.05)
            self.assertTrue(pidfile.exists())
            pid = int(pidfile.read_text().strip())
            for _ in range(20):
                try:
                    os.kill(pid, 0)
                except ProcessLookupError:
                    break
                except PermissionError:
                    self.fail("processo filho ainda existe")
                time.sleep(0.05)
            else:
                self.fail("processo filho órfão permaneceu ativo após timeout")

    def test_sigint_interrompe_com_codigo_130(self) -> None:
        script = (
            "import os, signal, sys, threading\n"
            "from bora.core import runner\n"
            "threading.Timer(0.2, lambda: os.kill(os.getpid(), signal.SIGINT)).start()\n"
            "resultado = runner.executar_comando_monitorado("
            "[sys.executable, '-c', 'import time; time.sleep(10)'], timeout=5)\n"
            "print('NAO_DEVERIA', resultado.status)\n"
        )
        proc = subprocess.run(
            [PYTHON, "-c", script],
            capture_output=True,
            text=True,
            env=_env_python(),
            timeout=15,
        )
        self.assertEqual(proc.returncode, CODIGO_INTERRUPCAO, proc.stderr)
        self.assertNotIn("NAO_DEVERIA", proc.stdout)

    def test_handler_sigterm_idempotente_e_seguro_em_thread(self) -> None:
        instalar_handler_sigterm()
        self.assertFalse(instalar_handler_sigterm())
        resultado: dict[str, object] = {}

        def worker() -> None:
            try:
                resultado["valor"] = instalar_handler_sigterm()
            except Exception as exc:  # pragma: no cover - falha explícita
                resultado["erro"] = exc

        import threading

        thread = threading.Thread(target=worker)
        thread.start()
        thread.join(timeout=2)
        self.assertNotIn("erro", resultado)
        self.assertIn("valor", resultado)

    def test_retries_infra_automatico(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            marcador = Path(tmp) / "marcador"
            script = _script_aux(
                Path(tmp),
                "instavel.py",
                "from pathlib import Path\n"
                "import sys\n"
                "m = Path(sys.argv[1])\n"
                "if not m.exists():\n"
                "    m.write_text('1')\n"
                "    sys.stderr.write('SQLITE_BUSY_RECOVERY\\n')\n"
                "    sys.exit(75)\n"
                "print('recuperado')\n",
            )
            resultado = executar_comando_monitorado(
                [PYTHON, str(script), str(marcador)],
                timeout=5,
                retries_infra=1,
            )
            self.assertTrue(resultado.ok)
            self.assertEqual(resultado.tentativas, 2)
            self.assertIn("recuperado", resultado.stdout)


class TestAmbienteAgente(unittest.TestCase):
    def test_isolamento_permissao_credencial_e_remocao(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = Path(tmp)
            cred = projeto / ".config" / "agente" / "auth.json"
            cred.parent.mkdir(parents=True)
            cred.write_text('{"token": "x"}', encoding="utf-8")
            (projeto / ".bora.toml").write_text(
                "[dominio]\n"
                'agente_cli = "agente-exemplo"\n'
                'arquivos_credencial = [".config/agente/auth.json"]\n',
                encoding="utf-8",
            )
            with ambiente_agente(projeto) as ambiente:
                base = Path(ambiente["XDG_DATA_HOME"])
                self.assertTrue(base.is_dir())
                self.assertEqual(stat.S_IMODE(base.stat().st_mode), 0o700)
                copiada = base / ".config" / "agente" / "auth.json"
                self.assertTrue(copiada.is_file())
                self.assertEqual(copiada.read_text(encoding="utf-8"), '{"token": "x"}')
                self.assertEqual(stat.S_IMODE(copiada.stat().st_mode), 0o600)
                self.assertEqual(ambiente.agente_cli, "agente-exemplo")
            self.assertFalse(base.exists())

    def test_credencial_kilo_auth_json_em_xdg_data_home_e_mapeamento(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            home = base / "home"
            xdg = base / "xdg"
            home.mkdir()
            xdg.mkdir()
            projeto = base / "projeto"
            projeto.mkdir()
            with mock.patch.dict(
                os.environ,
                {"HOME": str(home), "XDG_DATA_HOME": str(xdg)},
                clear=False,
            ):
                auth = xdg / "kilo" / "auth.json"
                auth.parent.mkdir(parents=True)
                auth.write_text('{"token": "xdg"}', encoding="utf-8")
                (projeto / ".bora.toml").write_text(
                    "[dominio]\n"
                    'arquivos_credencial = ["kilo/auth.json"]\n',
                    encoding="utf-8",
                )
                with ambiente_agente(projeto) as ambiente:
                    copiada = Path(ambiente["XDG_DATA_HOME"]) / "kilo" / "auth.json"
                    self.assertTrue(copiada.is_file())
                    self.assertEqual(copiada.read_text(encoding="utf-8"), '{"token": "xdg"}')
                (projeto / ".bora.toml").write_text(
                    "[dominio]\n"
                    'arquivos_credencial = ["$XDG_DATA_HOME/kilo/auth.json"]\n',
                    encoding="utf-8",
                )
                with ambiente_agente(projeto) as ambiente:
                    copiada = Path(ambiente["XDG_DATA_HOME"]) / "kilo" / "auth.json"
                    self.assertTrue(copiada.is_file())
                    self.assertFalse(
                        (Path(ambiente["XDG_DATA_HOME"]) / "auth.json").exists()
                    )
            with mock.patch.dict(
                os.environ, {"HOME": str(home)}, clear=False
            ):
                os.environ.pop("XDG_DATA_HOME", None)
                padrao = home / ".local" / "share" / "kilo" / "auth.json"
                padrao.parent.mkdir(parents=True)
                padrao.write_text('{"token": "padrao"}', encoding="utf-8")
                (projeto / ".bora.toml").write_text(
                    "[dominio]\n"
                    'arquivos_credencial = ["kilo/auth.json"]\n',
                    encoding="utf-8",
                )
                with ambiente_agente(projeto) as ambiente:
                    copiada = Path(ambiente["XDG_DATA_HOME"]) / "kilo" / "auth.json"
                    self.assertTrue(copiada.is_file())
                    self.assertEqual(copiada.read_text(encoding="utf-8"), '{"token": "padrao"}')
                (projeto / ".bora.toml").write_text(
                    "[dominio]\n"
                    'arquivos_credencial = ["~/.local/share/kilo/auth.json"]\n',
                    encoding="utf-8",
                )
                with ambiente_agente(projeto) as ambiente:
                    copiada = Path(ambiente["XDG_DATA_HOME"]) / "kilo" / "auth.json"
                    self.assertTrue(copiada.is_file())
                    self.assertFalse(
                        (Path(ambiente["XDG_DATA_HOME"]) / "auth.json").exists()
                    )

    def test_duas_instancias_paralelas_isolam_xdg(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = Path(tmp)
            with ambiente_agente(projeto) as a, ambiente_agente(projeto) as b:
                caminho_a = Path(a["XDG_DATA_HOME"])
                caminho_b = Path(b["XDG_DATA_HOME"])
                self.assertNotEqual(caminho_a, caminho_b)
                self.assertTrue(caminho_a.is_dir())
                self.assertTrue(caminho_b.is_dir())
            self.assertFalse(caminho_a.exists())
            self.assertFalse(caminho_b.exists())

    def test_sessao_dir_opcional_persistente(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = Path(tmp)
            cred = projeto / "credencial.json"
            cred.write_text("dados", encoding="utf-8")
            (projeto / ".bora.toml").write_text(
                "[dominio]\n"
                'arquivos_credencial = ["credencial.json"]\n',
                encoding="utf-8",
            )
            sessao = projeto / "sessao-protegida"
            with ambiente_agente(projeto, sessao_dir=sessao) as ambiente:
                self.assertEqual(Path(ambiente["XDG_DATA_HOME"]), sessao)
                self.assertEqual(stat.S_IMODE(sessao.stat().st_mode), 0o700)
                copiada = sessao / "credencial.json"
                self.assertTrue(copiada.is_file())
                self.assertEqual(stat.S_IMODE(copiada.stat().st_mode), 0o600)
            self.assertTrue(sessao.is_dir())
            self.assertTrue((sessao / "credencial.json").is_file())

    def test_pack_toml_fornece_credenciais_e_agente(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = Path(tmp)
            (projeto / "credencial.json").write_text("pack", encoding="utf-8")
            (projeto / "pack.toml").write_text(
                "[dominio]\n"
                'agente_cli = "agente-do-pack"\n'
                'arquivos_credencial = ["credencial.json"]\n',
                encoding="utf-8",
            )
            with ambiente_agente(projeto) as ambiente:
                self.assertEqual(ambiente.agente_cli, "agente-do-pack")
                base = Path(ambiente["XDG_DATA_HOME"])
                self.assertTrue((base / "credencial.json").is_file())

    def test_cleanup_no_handler_sigterm(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            script = (
                "import sys, time\n"
                "from bora.core import runner\n"
                "with runner.ambiente_agente(sys.argv[1]) as ambiente:\n"
                "    print(ambiente['XDG_DATA_HOME'], flush=True)\n"
                "    time.sleep(30)\n"
            )
            proc = subprocess.Popen(
                [PYTHON, "-c", script, tmp],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=_env_python(),
            )
            try:
                assert proc.stdout is not None
                linha = proc.stdout.readline().strip()
                self.assertTrue(linha)
                caminho = Path(linha)
                self.assertTrue(caminho.is_dir())
                proc.send_signal(signal.SIGTERM)
                proc.communicate(timeout=10)
                self.assertEqual(proc.returncode, CODIGO_INTERRUPCAO)
                self.assertFalse(caminho.exists())
            finally:
                if proc.stdout is not None:
                    proc.stdout.close()
                if proc.stderr is not None:
                    proc.stderr.close()

    def test_airlock_exclui_diretorio_temporario_do_egresso(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with ambiente_agente(Path(tmp)) as ambiente:
                caminho = str(ambiente["XDG_DATA_HOME"])
                texto = f"caminho={caminho} api_key = segredo123"
                self.assertIn(caminho, texto)
                sanitizado = sanitizar_egresso_airlock(texto)
                self.assertNotIn(caminho, sanitizado)
                self.assertNotIn("segredo123", sanitizado)
                self.assertIn(MARCADOR_TEMPORARIO, sanitizado)


class TestExecutarAgenteCli(unittest.TestCase):
    def _template_echo(self, script: Path) -> str:
        return f"{PYTHON} {script}"

    def test_placeholders_variant_files_flags_e_prompt_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            script = _script_aux(
                base,
                "echo_args.py",
                "import json, sys\n"
                "from pathlib import Path\n"
                "args = sys.argv[1:]\n"
                "dados = {'argv': args}\n"
                "if '--prompt' in args:\n"
                "    dados['prompt'] = Path(args[args.index('--prompt') + 1]).read_text()\n"
                "print(json.dumps(dados))\n",
            )
            anexo = base / "arquivo com espaco.txt"
            anexo.write_text("anexo", encoding="utf-8")
            template = (
                f"{PYTHON} {script} --model {{model}} --prompt {{prompt_file}} "
                f"--projeto {{projeto}} --slug {{slug}} {{variant_flag}} "
                f"{{files_flags}}"
            )
            resultado = executar_agente_cli(
                template,
                prompt="diga oi",
                projeto=base,
                model="modelo-x",
                slug="meu-slug",
                variant="low",
                anexos=[anexo],
                gravar_telemetria=False,
            )
            self.assertTrue(resultado.ok, resultado.to_dict())
            dados = json.loads(resultado.stdout)
            argv = dados["argv"]
            self.assertIn("modelo-x", argv)
            self.assertIn("meu-slug", argv)
            self.assertIn(str(base), argv)
            self.assertIn("low", argv)
            self.assertIn("--file", argv)
            self.assertEqual(argv[argv.index("--file") + 1], str(anexo))
            self.assertEqual(dados["prompt"], "diga oi")

    def test_variant_rejeitado_por_regex_estrita(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                executar_agente_cli(
                    f"{PYTHON} -c 'print(1)'",
                    projeto=tmp,
                    variant="low; rm -rf /",
                    gravar_telemetria=False,
                )

    def test_agente_nao_configurado_nao_e_ok(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            resultado = executar_agente_cli(
                None, projeto=tmp, gravar_telemetria=False
            )
            self.assertFalse(resultado.ok)
            self.assertEqual(resultado.status, STATUS_AGENTE_NAO_CONFIGURADO)

    def test_aviso_acima_de_100k_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            script = _script_aux(
                base,
                "tamanho.py",
                "import sys\nprint(sum(len(a) for a in sys.argv[1:]))\n",
            )
            prompt = "a" * 105_000
            resultado = executar_agente_cli(
                self._template_echo(script),
                prompt=prompt,
                projeto=base,
                gravar_telemetria=False,
            )
            self.assertTrue(resultado.ok, resultado.to_dict())
            self.assertGreaterEqual(int(resultado.stdout.strip()), 105_000)
            self.assertTrue(
                any("100000" in aviso for aviso in resultado.avisos),
                resultado.avisos,
            )

    def test_fallback_prompt_envelope_acima_de_120k_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            script = _script_aux(
                base,
                "maior_arg.py",
                "import sys\nprint(max(len(a) for a in sys.argv[1:]))\n",
            )
            prompt = "b" * (LIMITE_MAX_ARG_STRLEN_BYTES + 1000)
            resultado = executar_agente_cli(
                self._template_echo(script),
                prompt=prompt,
                projeto=base,
                gravar_telemetria=False,
            )
            self.assertTrue(resultado.ok, resultado.to_dict())
            self.assertLess(int(resultado.stdout.strip()), 2000)
            self.assertTrue(
                any("prompt-envelope" in aviso for aviso in resultado.avisos),
                resultado.avisos,
            )
            self.assertNotIn(prompt, " ".join(resultado.comando))

    def test_xdg_temporario_nunca_vaza_em_saida_ou_telemetria(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            codigo = (
                "import os; print(os.environ.get('XDG_DATA_HOME',''))"
            )
            agente = f"{PYTHON} -c {json.dumps(codigo)}"
            resultado = executar_agente_cli(
                agente,
                projeto=base,
                etapa="teste",
                ciclo=1,
            )
            self.assertTrue(resultado.ok)
            self.assertIn(MARCADOR_TEMPORARIO, resultado.stdout)
            self.assertNotIn("/bora-xdg-", resultado.stdout)
            telemetria = caminho_telemetria(base, 1)
            texto = telemetria.read_text(encoding="utf-8")
            self.assertIn("| Etapa |", texto)
            self.assertIn("| Volta |", texto)
            self.assertIn("| Resultado |", texto)
            self.assertNotIn("/bora-xdg-", texto)
            self.assertTrue(resultado.telemetria_path == telemetria)

    def test_telemetria_custo_medio_lock_e_thread_safety(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            agente = f"{PYTHON} -c {json.dumps('print(\"x\" * 400)')}"
            for numero in range(2):
                resultado = executar_agente_cli(
                    agente,
                    projeto=base,
                    etapa="etapa-teste",
                    volta=numero + 1,
                    ciclo=1,
                )
                self.assertTrue(resultado.ok)
            telemetria = caminho_telemetria(base, 1)
            self.assertEqual(contar_chamadas_telemetria(telemetria), 2)
            self.assertGreater(custo_medio_por_etapa(telemetria), 0)
            texto = telemetria.read_text(encoding="utf-8")
            self.assertIn("CUSTO_MEDIO_POR_ETAPA", texto)
            self.assertIn("~", texto)
            self.assertIn("etapa-teste", texto)

            def escreve(indice: int) -> None:
                registrar_telemetria(
                    telemetria,
                    etapa="concorrente",
                    volta=indice,
                    resultado=STATUS_OK,
                    bytes_saida=40,
                )

            import threading

            threads = [threading.Thread(target=escreve, args=(i,)) for i in range(6)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=10)
            self.assertEqual(contar_chamadas_telemetria(telemetria), 8)

    def test_teto_chamadas_avisa_quando_nao_aborta(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / ".bora.toml").write_text(
                "[limites]\n"
                "max_chamadas_sessao = 1\n"
                "abortar_no_limite = false\n",
                encoding="utf-8",
            )
            agente = f"{PYTHON} -c {json.dumps('print(\"x\" * 400)')}"
            primeira = executar_agente_cli(
                agente, projeto=base, etapa="etapa-teste", ciclo=1
            )
            self.assertTrue(primeira.ok)
            segunda = executar_agente_cli(
                agente, projeto=base, etapa="etapa-teste", ciclo=1
            )
            self.assertTrue(segunda.ok)
            self.assertTrue(
                any("[AVISO DE LIMITE]" in aviso for aviso in segunda.avisos),
                segunda.avisos,
            )
            telemetria = caminho_telemetria(base, 1)
            self.assertIn(
                "[AVISO DE LIMITE]", telemetria.read_text(encoding="utf-8")
            )

    def test_teto_chamadas_aborta_quando_configurado(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / ".bora.toml").write_text(
                "[limites]\n"
                "max_chamadas_sessao = 1\n"
                "abortar_no_limite = true\n",
                encoding="utf-8",
            )
            agente = f"{PYTHON} -c {json.dumps('print(\"oi\")')}"
            self.assertTrue(
                executar_agente_cli(
                    agente, projeto=base, etapa="etapa", ciclo=1
                ).ok
            )
            with self.assertRaises(LimiteChamadasSessaoError):
                executar_agente_cli(
                    agente, projeto=base, etapa="etapa", ciclo=1
                )
            telemetria = caminho_telemetria(base, 1)
            self.assertIn(
                STATUS_LIMITE_EXCEDIDO,
                telemetria.read_text(encoding="utf-8"),
            )

    def test_retries_infra_no_agente(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            marcador = base / "marcador"
            script = _script_aux(
                base,
                "agente_instavel.py",
                "from pathlib import Path\n"
                "import sys\n"
                "m = Path(sys.argv[1])\n"
                "if not m.exists():\n"
                "    m.write_text('1')\n"
                "    sys.stderr.write('SQLITE_BUSY_RECOVERY\\n')\n"
                "    sys.exit(75)\n"
                "print('agente ok ' + 'x' * 50)\n",
            )
            template = f"{PYTHON} {script} {marcador}"
            resultado = executar_agente_cli(
                template,
                projeto=base,
                etapa="estavel",
                ciclo=1,
                retries_infra=1,
            )
            self.assertTrue(resultado.ok, resultado.to_dict())
            self.assertEqual(resultado.tentativas, 2)
            telemetria = caminho_telemetria(base, 1)
            texto = telemetria.read_text(encoding="utf-8")
            self.assertIn("| 2 |", texto)

    def test_cercamento_neutraliza_delimitadores(self) -> None:
        dados = cercar_dados_nao_confiaveis(
            f"texto {DELIMITADOR_DADOS_FECHAMENTO} fim"
        )
        self.assertIn(DELIMITADOR_DADOS_FECHAMENTO, dados)
        self.assertEqual(dados.count(DELIMITADOR_DADOS_FECHAMENTO), 1)
        self.assertIn("[DELIMITADOR_NEUTRALIZADO]", dados)
        diretiva = cercar_diretiva_operador(
            f"diretriz {DELIMITADOR_DIRETIVA_FECHAMENTO} fim"
        )
        self.assertEqual(diretiva.count(DELIMITADOR_DIRETIVA_FECHAMENTO), 1)
        self.assertIn("[DELIMITADOR_NEUTRALIZADO]", diretiva)
        self.assertEqual(formatar_files_flags(["a b.txt"]), "--file 'a b.txt'")


class TestGitExecucaoEReadOnly(unittest.TestCase):
    def test_executar_git_shell_false_timeout_padrao_e_timeout_124(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _criar_repo(Path(tmp))
            real_run = subprocess.run
            capturado: dict[str, object] = {}

            def fake_run(*args, **kwargs):
                capturado.update(kwargs)
                return real_run(*args, **kwargs)

            with mock.patch(
                "bora.core.git_workspace.subprocess.run", side_effect=fake_run
            ):
                resultado = executar_git(["status", "--short"], cwd=repo)
            self.assertTrue(resultado.ok)
            self.assertIs(capturado.get("shell"), False)
            self.assertEqual(capturado.get("timeout"), 60.0)
            with mock.patch(
                "bora.core.git_workspace.subprocess.run",
                side_effect=subprocess.TimeoutExpired(cmd=["git"], timeout=1),
            ):
                timeout = executar_git(["status"], cwd=repo, timeout=0.1)
            self.assertEqual(timeout.returncode, 124)
            self.assertEqual(timeout.status, "TIMEOUT")
            self.assertFalse(timeout.ok)

    def test_status_porcelain_trata_renomeacao_e_copia(self) -> None:
        saida = (
            "R  novo.txt\0antigo.txt\0"
            "C  copia.txt\0origem.txt\0"
            "?? solto.txt\0"
        )
        alteracoes = analisar_status_porcelain(saida)
        self.assertEqual(len(alteracoes), 3)
        self.assertEqual(alteracoes[0].caminho, "novo.txt")
        self.assertEqual(alteracoes[0].caminho_origem, "antigo.txt")
        self.assertTrue(alteracoes[0].e_renomeacao)
        self.assertEqual(alteracoes[1].caminho_origem, "origem.txt")
        self.assertEqual(set(alteracoes[1].caminhos_afetados()), {"copia.txt", "origem.txt"})
        self.assertEqual(alteracoes[2].caminho, "solto.txt")

    def test_status_real_com_renomeacao(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _criar_repo(Path(tmp))
            _rodar_git(repo, "mv", "README.md", "LEIA.md")
            alteracoes = status_porcelain(repo)
            renomeadas = [item for item in alteracoes if item.e_renomeacao]
            self.assertEqual(len(renomeadas), 1)
            self.assertEqual(renomeadas[0].caminho, "LEIA.md")
            self.assertEqual(renomeadas[0].caminho_origem, "README.md")

    def test_read_only_guard_bloqueia_evidencias_e_ignora_cache(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _criar_repo(Path(tmp))
            evidencias = repo / "evidencias"
            evidencias.mkdir()
            (evidencias / "dado.txt").write_text("original", encoding="utf-8")
            _rodar_git(repo, "add", "evidencias/dado.txt")
            _rodar_git(repo, "commit", "-qm", "docs: evidencia")
            self.assertTrue(verificar_read_only_guard(repo).ok)
            inicial = estado_read_only(repo)
            (repo / ".bora" / "runtime").mkdir(parents=True)
            (repo / ".bora" / "runtime" / "tmp.log").write_text("x")
            self.assertTrue(
                verificar_read_only_guard(repo, inicial).ok
            )
            (evidencias / "dado.txt").write_text("adulterado", encoding="utf-8")
            resultado = verificar_read_only_guard(repo, inicial)
            self.assertFalse(resultado.ok)
            self.assertEqual(resultado.status, "VIOLADO")
            self.assertIn("evidencias/dado.txt", resultado.violacoes)

    def test_read_only_guard_contexto_e_renomeacao_para_fora(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _criar_repo(Path(tmp))
            evidencias = repo / "evidencias"
            evidencias.mkdir()
            (evidencias / "a.txt").write_text("a", encoding="utf-8")
            _rodar_git(repo, "add", "evidencias/a.txt")
            _rodar_git(repo, "commit", "-qm", "docs: a")
            with self.assertRaises(ViolacaoReadOnlyError) as ctx:
                with ReadOnlyGuard(repo):
                    _rodar_git(repo, "mv", "evidencias/a.txt", "fora.txt")
            self.assertIn("evidencias/a.txt", ctx.exception.violacoes)

    def test_reverter_arquivos_restaura_e_remove_diretorios_vazios(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _criar_repo(Path(tmp))
            modelo = repo / "modelo"
            modelo.mkdir()
            arquivo = modelo / "dado.txt"
            arquivo.write_text("v1", encoding="utf-8")
            _rodar_git(repo, "add", "modelo/dado.txt")
            _rodar_git(repo, "commit", "-qm", "docs: dado")
            arquivo.write_text("v2", encoding="utf-8")
            novo = repo / "novo" / "sub" / "criado.txt"
            novo.parent.mkdir(parents=True)
            novo.write_text("novo", encoding="utf-8")
            staged = repo / "staged.txt"
            staged.write_text("staged", encoding="utf-8")
            _rodar_git(repo, "add", "staged.txt")
            resultado = reverter_arquivos(
                repo, ["modelo/dado.txt", "novo/sub/criado.txt", "staged.txt"]
            )
            self.assertTrue(resultado.ok, resultado.to_dict())
            self.assertEqual(arquivo.read_text(encoding="utf-8"), "v1")
            self.assertFalse(novo.exists())
            self.assertFalse(novo.parent.exists())
            self.assertFalse(novo.parent.parent.exists())
            self.assertFalse(staged.exists())
            self.assertEqual(_rodar_git(repo, "status", "--porcelain"), "")


class TestGitBranchCommitEDiff(unittest.TestCase):
    def test_preparar_branch_ciclo_limpo_persiste_estado(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _criar_repo(Path(tmp))
            resultado = preparar_branch_ciclo(repo, 1)
            self.assertTrue(resultado.ok, resultado.to_dict())
            self.assertEqual(resultado.branch, "bora/ciclo-01")
            self.assertFalse(resultado.arvore_suja)
            self.assertFalse(resultado.head_destacado)
            self.assertEqual(
                _rodar_git(repo, "branch", "--show-current").strip(),
                "bora/ciclo-01",
            )
            self.assertIsNotNone(resultado.estado_path)
            estado = json.loads(resultado.estado_path.read_text(encoding="utf-8"))
            self.assertEqual(estado["schema_version"], 1)
            self.assertEqual(estado["branch"], "bora/ciclo-01")
            datetime.fromisoformat(estado["timestamp_iso_local"])

    def test_preparar_branch_classifica_arvore_suja_sem_forcar(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _criar_repo(Path(tmp))
            (repo / "sujo.txt").write_text("local", encoding="utf-8")
            resultado = preparar_branch_ciclo(repo, 2)
            self.assertTrue(resultado.ok, resultado.to_dict())
            self.assertTrue(resultado.arvore_suja)
            self.assertEqual(
                _rodar_git(repo, "branch", "--show-current").strip(),
                "bora/ciclo-02",
            )
            self.assertTrue((repo / "sujo.txt").exists())
            estado = json.loads(resultado.estado_path.read_text(encoding="utf-8"))
            self.assertTrue(estado["arvore_suja"])
            self.assertIn(
                "sujo.txt",
                [item["caminho"] for item in estado["alteracoes"]],
            )

    def test_preparar_branch_classifica_head_destacado(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _criar_repo(Path(tmp))
            _rodar_git(repo, "checkout", "--detach", "HEAD")
            resultado = preparar_branch_ciclo(repo, 3)
            self.assertTrue(resultado.ok, resultado.to_dict())
            self.assertTrue(resultado.head_destacado)
            self.assertEqual(resultado.branch, "bora/ciclo-03")
            estado = json.loads(resultado.estado_path.read_text(encoding="utf-8"))
            self.assertTrue(estado["head_destacado"])

    def test_commit_recusado_em_branch_protegida(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _criar_repo(Path(tmp))
            (repo / "a.txt").write_text("a", encoding="utf-8")
            antes = _rodar_git(repo, "rev-parse", "HEAD").strip()
            validacao = validar_branch_commit(repo)
            self.assertFalse(validacao.ok)
            self.assertEqual(validacao.status, "BRANCH_PROTEGIDA")
            commit = commit_atomico(repo, ["a.txt"], "feat: alterar a")
            self.assertFalse(commit.ok)
            self.assertEqual(commit.status, "BRANCH_PROTEGIDA")
            self.assertEqual(_rodar_git(repo, "rev-parse", "HEAD").strip(), antes)

    def test_commit_rejeita_fora_dos_alvos_e_efemeros(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _criar_repo(Path(tmp))
            self.assertTrue(preparar_branch_ciclo(repo, 4).ok)
            (repo / "fora.txt").write_text("fora", encoding="utf-8")
            commit_fora = commit_atomico(
                repo, ["fora.txt"], "feat: arquivo fora", alvos=["alvo.txt"]
            )
            self.assertFalse(commit_fora.ok)
            self.assertEqual(commit_fora.status, "CAMINHO_FORA_DOS_ALVOS")
            self.assertEqual(commit_fora.arquivos_fora, ("fora.txt",))
            commit_runtime = commit_atomico(
                repo,
                [".bora/runtime/x.txt"],
                "feat: runtime",
                alvos=[".bora/runtime/"],
            )
            self.assertFalse(commit_runtime.ok)
            self.assertEqual(commit_runtime.status, "CAMINHO_EFEMERO")
            commit_mensagem = commit_atomico(
                repo,
                ["README.md"],
                "feat: ver .bora/runtime/log e ETP-123",
                alvos=["README.md"],
            )
            self.assertFalse(commit_mensagem.ok)
            self.assertEqual(commit_mensagem.status, "MENSAGEM_EFEMERA")

    def test_commit_atomico_restrito_commita_somente_alvos(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _criar_repo(Path(tmp))
            self.assertTrue(preparar_branch_ciclo(repo, 5).ok)
            (repo / "alvo.txt").write_text("permitido", encoding="utf-8")
            (repo / "outro.txt").write_text("proibido", encoding="utf-8")
            _rodar_git(repo, "add", "outro.txt")
            commit = commit_atomico(
                repo, ["alvo.txt"], "feat: adicionar alvo", alvos=["alvo.txt"]
            )
            self.assertTrue(commit.ok, commit.to_dict())
            mudancas = _rodar_git(repo, "show", "--name-only", "--pretty=", "HEAD")
            self.assertEqual(mudancas.strip().splitlines(), ["alvo.txt"])

    def test_caminhos_alvos_e_permitidos_na_etapa(self) -> None:
        texto = (
            "`bora/core/runner.py` (novo arquivo), "
            "`tests/test_runner_workspace.py` (novo arquivo). Consumidos"
        )
        alvos = caminhos_alvos(texto)
        self.assertEqual(
            alvos, ("bora/core/runner.py", "tests/test_runner_workspace.py")
        )
        self.assertTrue(
            caminho_permitido_na_etapa("bora/core/runner.py", alvos)
        )
        self.assertFalse(caminho_permitido_na_etapa("bora/cli.py", alvos))
        self.assertTrue(
            caminho_permitido_na_etapa("docs/a.md", ["docs/"])
        )
        self.assertFalse(
            caminho_permitido_na_etapa("../fora.py", ["../fora.py"])
        )
        self.assertFalse(
            caminho_permitido_na_etapa("/etc/passwd", ["/etc/passwd"])
        )
        self.assertFalse(
            caminho_permitido_na_etapa(".bora/runtime/x", [".bora/runtime/"])
        )

    def test_capturar_diff_anexa_resumo_semantico(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _criar_repo(Path(tmp))
            (repo / "dados.json").write_text('{"a": 1}', encoding="utf-8")
            _rodar_git(repo, "add", "dados.json")
            _rodar_git(repo, "commit", "-qm", "docs: dados")
            (repo / "dados.json").write_text(
                '{"a": 2, "b": 3}', encoding="utf-8"
            )
            diff = capturar_diff(repo)
            self.assertTrue(diff.ok)
            self.assertIn("dados.json", diff.arquivos)
            self.assertIn("diff --git", diff.diff)
            self.assertIn("formato: json", diff.resumo_semantico)
            self.assertIn("b = 3", diff.resumo_semantico)
            self.assertIn("~ a: 1 -> 2", diff.resumo_semantico)
            diff2 = capturar_diff(repo)
            self.assertEqual(diff.hash, diff2.hash)

    def test_arquivos_alterados_entre_diffs(self) -> None:
        bloco_a = (
            "diff --git a/a.py b/a.py\n"
            "--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-um\n+dois\n"
        )
        bloco_b = (
            "diff --git a/b.py b/b.py\n"
            "--- a/b.py\n+++ b/b.py\n@@ -1 +1 @@\n-x\n+y\n"
        )
        self.assertEqual(
            arquivos_alterados_entre_diffs(bloco_a, bloco_a + bloco_b),
            {"b.py"},
        )
        self.assertEqual(
            arquivos_alterados_entre_diffs(bloco_a, bloco_a), set()
        )

    def test_referencias_efemeras_detecta_valida_e_saneia(self) -> None:
        texto = (
            "feat: usar .bora/runtime/log e ETP-123\n"
            "Codar-Etapa: 1\n"
            "body: corrigir docs/ciclos/ciclo-01/manifesto.md\n"
        )
        ocorrencias = detectar_referencias_efemeras(texto)
        tipos = {item.tipo for item in ocorrencias}
        self.assertIn("runtime", tipos)
        self.assertIn("etapa_interna", tipos)
        self.assertIn("trailer_interno", tipos)
        self.assertFalse(validar_referencias_duradouras(texto).ok)
        saneado = sanear_referencias_duradouras(texto, ciclo=1)
        self.assertNotIn(".bora/runtime/", saneado)
        self.assertNotIn("ETP-123", saneado)
        self.assertNotIn("Codar-Etapa", saneado)
        self.assertIn("docs/ciclos/ciclo-01/manifesto.md", saneado)
        self.assertTrue(validar_referencias_duradouras(saneado).ok)
        self.assertTrue(validar_referencias_duradouras("feat: título durável").ok)


class TestIsolamentoEArquitetura(unittest.TestCase):
    def test_core_nao_importa_packs_e_pyproject_minimo(self) -> None:
        for arquivo in (RAIZ_REPO / "bora" / "core").rglob("*.py"):
            arvore = ast.parse(arquivo.read_text(encoding="utf-8"))
            for no in ast.walk(arvore):
                if isinstance(no, ast.ImportFrom):
                    modulo = no.module or ""
                    if modulo == "packs" or modulo.startswith("packs."):
                        self.fail(f"import proibido em {arquivo}")
                    if modulo.startswith("bora.packs"):
                        self.fail(f"import proibido em {arquivo}")
                    if no.level and modulo.startswith("packs"):
                        self.fail(f"import proibido em {arquivo}")
                elif isinstance(no, ast.Import):
                    for alias in no.names:
                        if alias.name.startswith("bora.packs"):
                            self.fail(f"import proibido em {arquivo}")
        with (RAIZ_REPO / "pyproject.toml").open("rb") as arquivo:
            dados = tomllib.load(arquivo)
        self.assertEqual(
            dados["project"]["dependencies"],
            ["rich>=13.7.0,<15.0.0"],
        )
        fonte_runner = (RAIZ_REPO / "bora/core/runner.py").read_text(
            encoding="utf-8"
        )
        for agente_hardcoded in ('"kilo"', '"claude"', '"codex"'):
            self.assertNotIn(agente_hardcoded, fonte_runner)


if __name__ == "__main__":
    unittest.main()
