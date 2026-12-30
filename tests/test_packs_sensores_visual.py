"""Testes de packs, sensores CLI, baseline de métricas, visual e eval (ETP-005)."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import stat
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

from bora.core import packs as mod_packs
from bora.core.config import carregar_config
from bora.core.eval_pack import avaliar_pack_deterministico
from bora.core.evidencias import gerar_manifesto_evidencias
from bora.core.packs import (
    RE_PLACEHOLDER_SIGLA,
    RE_SIGLA,
    carregar_pack,
    descobrir_pack,
    ler_corpo_skill,
    listar_packs,
    validar_pack,
)
from bora.core.pauta import registrar_fato_confirmado
from bora.core.sensores import (
    STATUS_ALERTA,
    STATUS_BLOQUEADO,
    STATUS_FERRAMENTA_AUSENTE,
    STATUS_LIMPO,
    _executar_guardas_custom,
    baseline_metricas_protegida,
    caminho_baseline_metricas,
    executar_sensores_volta,
    guarda_config_bora_toml,
    guarda_fabricacao_evidencia,
    guarda_imutabilidade_evidencias,
    validar_resposta_sensor,
)
from bora.core.visual import (
    MARCADOR_ENVELOPE,
    STATUS_FERRAMENTA_AUSENTE as STATUS_VISUAL_AUSENTE,
    STATUS_QUEBRA,
    atualizar_baseline_visual,
    caminho_baseline_visual,
    inspecionar_pdf,
    inspecionar_svg,
    ler_baseline_visual,
    reter_baselines_visuais,
)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _pack_toml(
    *,
    nome: str = "sintetico",
    versao: str = "1.0.0",
    sensores_extra: str = "",
    lentes_extra: str = "",
    guardas_extra: str = "",
) -> str:
    return f"""
versao = "{versao}"
cerimonia_padrao = "enxuto"
sujeitos_ears = ["O SISTEMA", "O RELATÓRIO"]
padrao_evidencia = "<!-- fonte: arquivo#linha -->"
extensoes_producao = [".md", ".svg"]
diretorios_producao = ["modelo", "saida"]
extensoes_verificacao = [".md", ".svg"]
diretorios_verificacao = ["modelo", "saida"]
cmd_render = "python3 -m render"

[[lentes]]
sigla = "SIN-001"
nome = "Lente Sintética"
descricao = "Verifica {{SIGLA_SIN_001}} no artefato."
placeholders = ["{{SIGLA_SIN_001}}"]
{lentes_extra}

[[revisores]]
nome = "Revisor Único"

[[verificadores]]
nome = "Verificador A"
[[verificadores]]
nome = "Verificador B"
{sensores_extra}
{guardas_extra}
"""


def _criar_skill(pack_dir: Path, nome: str = "skill-teste", corpo: str = "Corpo longo da skill.") -> None:
    skill_dir = pack_dir / "skills" / nome
    skill_dir.mkdir(parents=True, exist_ok=True)
    (skill_dir / "SKILL.md").write_text(
        "---\n"
        f"name: {nome}\n"
        f"description: Descrição curta de {nome}\n"
        "---\n\n"
        f"{corpo}\n",
        encoding="utf-8",
    )


def _criar_sensor_script(pack_dir: Path, rel: str, conteudo: str) -> Path:
    caminho = pack_dir / rel
    caminho.parent.mkdir(parents=True, exist_ok=True)
    caminho.write_text(conteudo, encoding="utf-8")
    return caminho


SENSOR_OK_TEMPLATE = """#!/usr/bin/env python3
import json
import sys

def _arg(nome, padrao=""):
    try:
        return sys.argv[sys.argv.index(nome) + 1]
    except (ValueError, IndexError):
        return padrao

projeto = _arg("--projeto")
valor = 5
try:
    valor = int(open(projeto + "/metricas.txt", encoding="utf-8").read().strip())
except Exception:
    pass
status = "APROVADO"
selo = "STATUS_SINTETICO_LIMPO"
fis = []
try:
    texto = open(projeto + "/modelo/relatorio.md", encoding="utf-8").read()
except Exception:
    texto = ""
if "DIVERGENCIA" in texto:
    status = "BLOQUEADO"
    selo = "STATUS_SENSOR_DIVERGENCIA"
    fis = [{"titulo": "Divergência plantada", "evidencia": "modelo/relatorio.md:1", "exigencia": "Corrigir"}]
if "ALERTA_PLANTADO" in texto and status == "APROVADO":
    status = "ALERTA"
    selo = "STATUS_SENSOR_ALERTA"
    fis = [{"titulo": "Alerta plantado", "evidencia": "modelo/relatorio.md:1", "exigencia": "Avaliar"}]
try:
    with open(projeto + "/invocacoes.txt", "a", encoding="utf-8") as arq:
        arq.write("1\\n")
except Exception:
    pass
print(json.dumps({
    "schema_version": 1,
    "origem": "sintetico:sensor",
    "hash_referencia": "abc123",
    "timestamp_iso_local": "2026-12-30T10:00:00-03:00",
    "selo": selo,
    "status": status,
    "metricas": {"componentes": valor, "divergencias": 0},
    "detalhes": ["saida sintetica"],
    "fis": fis,
}))
"""


GUARDA_OK_TEMPLATE = """#!/usr/bin/env python3
import json
import sys

def _arg(nome, padrao=""):
    try:
        return sys.argv[sys.argv.index(nome) + 1]
    except (ValueError, IndexError):
        return padrao

projeto = _arg("--projeto")
status = "APROVADO"
try:
    status = open(projeto + "/status_guarda.txt", encoding="utf-8").read().strip() or "APROVADO"
except Exception:
    pass
fis = []
if status != "APROVADO":
    fis = [{"titulo": "Condição plantada na guarda", "evidencia": "status_guarda.txt", "exigencia": "Corrigir"}]
try:
    with open(projeto + "/invocacoes_guarda.txt", "a", encoding="utf-8") as arq:
        arq.write("1\\n")
except Exception:
    pass
print(json.dumps({
    "schema_version": 1,
    "origem": "sintetico:guarda_custom",
    "hash_referencia": "abc123",
    "timestamp_iso_local": "2026-12-30T10:00:00-03:00",
    "selo": "STATUS_GUARDA_" + status,
    "status": status,
    "metricas": {"componentes": 1},
    "detalhes": ["guarda executada"],
    "fis": fis,
}))
"""


def _criar_pack_guarda_custom(
    projeto: Path,
    nome: str = "guarda_pack",
    *,
    permitir: bool = False,
    incluir_sha: bool = True,
    sha256: str | None = None,
    modo: str = "consultivo",
    script_rel: str = "guardas/guarda.py",
    script_conteudo: str = GUARDA_OK_TEMPLATE,
    guardas_extra_toml: str = "",
) -> Path:
    pack_dir = projeto / ".bora" / "packs" / nome
    pack_dir.mkdir(parents=True, exist_ok=True)
    script = _criar_sensor_script(pack_dir, script_rel, script_conteudo)
    hash_valor = _sha256(script) if sha256 is None else sha256
    linha_sha = f'\nsha256 = "{hash_valor}"' if incluir_sha else ""
    guardas = (
        "[[guardas_custom]]\n"
        'nome = "guarda_sintetica"\n'
        f'script = "{script_rel}"\n'
        f'modo = "{modo}"{linha_sha}\n'
        f"{guardas_extra_toml}"
    )
    (pack_dir / "pack.toml").write_text(
        _pack_toml(nome=nome, guardas_extra=guardas), encoding="utf-8"
    )
    _criar_skill(pack_dir)
    (projeto / ".bora.toml").write_text(
        "[dominio]\n"
        f'pack = "{nome}"\n'
        f"permitir_scripts_pack = {'true' if permitir else 'false'}\n",
        encoding="utf-8",
    )
    (projeto / "modelo").mkdir(parents=True, exist_ok=True)
    (projeto / "modelo" / "relatorio.md").write_text("Documento limpo.\n", encoding="utf-8")
    return pack_dir


def _criar_projeto_pack(
    projeto: Path,
    nome: str = "sintetico",
    *,
    nome_sensor: str = "sensor_sintetico",
    modo: str = "consultivo",
    script_rel: str = "sensores/sensor.py",
    script_conteudo: str = SENSOR_OK_TEMPLATE,
    permitir: bool = True,
    sha256: str | None = None,
    sensor_extra: str = "",
    lentes_extra: str = "",
) -> Path:
    pack_dir = projeto / ".bora" / "packs" / nome
    pack_dir.mkdir(parents=True, exist_ok=True)
    script = _criar_sensor_script(pack_dir, script_rel, script_conteudo)
    hash_valor = _sha256(script) if sha256 is None else sha256
    sensores = (
        "[[sensores]]\n"
        f'nome = "{nome_sensor}"\n'
        f'script = "{script_rel}"\n'
        f'sha256 = "{hash_valor}"\n'
        f'modo = "{modo}"\n'
        f"{sensor_extra}"
    )
    (pack_dir / "pack.toml").write_text(
        _pack_toml(nome=nome, sensores_extra=sensores, lentes_extra=lentes_extra),
        encoding="utf-8",
    )
    _criar_skill(pack_dir)
    (projeto / ".bora.toml").write_text(
        "[dominio]\n"
        f'pack = "{nome}"\n'
        f"permitir_scripts_pack = {'true' if permitir else 'false'}\n",
        encoding="utf-8",
    )
    (projeto / "modelo").mkdir(parents=True, exist_ok=True)
    (projeto / "modelo" / "relatorio.md").write_text("Documento limpo.\n", encoding="utf-8")
    return pack_dir


class TestPackCarregamento(unittest.TestCase):
    def test_descoberta_precedencia_projeto_usuario(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            projeto = base / "projeto"
            home = base / "home"
            pack_proj = projeto / ".bora" / "packs" / "duplo"
            pack_user = home / ".config" / "bora" / "packs" / "duplo"
            for diretorio in (pack_proj, pack_user):
                diretorio.mkdir(parents=True)
                (diretorio / "pack.toml").write_text(_pack_toml(nome="duplo"), encoding="utf-8")
            encontrado = descobrir_pack("duplo", projeto, home=home)
            self.assertEqual(encontrado.resolve(), pack_proj.resolve())
            pack_proj2 = projeto / ".bora" / "packs" / "duplo"
            import shutil

            shutil.rmtree(pack_proj2)
            encontrado = descobrir_pack("duplo", projeto, home=home)
            self.assertEqual(encontrado.resolve(), pack_user.resolve())
            listados = listar_packs(projeto, home=home)
            self.assertEqual(
                [item["nome"] for item in listados], ["duplo", "relatorio"]
            )
            self.assertEqual(listados[0]["origem"], "usuario")
            self.assertEqual(listados[1]["origem"], "embutido")

    def test_carregar_pack_valido_com_skill_progressive_disclosure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = Path(tmp)
            pack_dir = _criar_projeto_pack(projeto)
            pack = carregar_pack("sintetico", projeto)
            self.assertTrue(pack.ok, pack.erro)
            self.assertEqual(pack.status, "VALIDO")
            self.assertEqual(pack.versao, "1.0.0")
            self.assertEqual(pack.origem, "projeto")
            self.assertFalse(pack.embutido)
            self.assertEqual(list(pack.siglas), ["SIN-001"])
            self.assertIn("{SIGLA_SIN_001}", pack.placeholders)
            self.assertEqual(pack.cerimonia_padrao, "enxuto")
            self.assertEqual(pack.cmd_render, "python3 -m render")
            self.assertEqual(len(pack.revisores), 1)
            self.assertEqual(len(pack.verificadores), 2)
            self.assertEqual(len(pack.sensores), 1)
            sensor = pack.sensores[0]
            self.assertTrue(sensor["hash_verificado"])
            self.assertEqual(Path(sensor["script_path"]).parent.name, "sensores")
            self.assertEqual(len(pack.skills), 1)
            skill = pack.skills[0]
            self.assertEqual(skill.name, "skill-teste")
            self.assertNotIn("Corpo longo", json.dumps(pack.to_dict()))
            self.assertEqual(ler_corpo_skill(skill), "Corpo longo da skill.")
            self.assertEqual(validar_pack("sintetico", projeto).nome, "sintetico")

    def test_rejeita_sigla_duplicada_placeholder_invalido_e_script_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = Path(tmp)
            pack_dir = projeto / ".bora" / "packs" / "invalido"
            pack_dir.mkdir(parents=True)
            (pack_dir / "pack.toml").write_text(
                _pack_toml(
                    nome="invalido",
                    lentes_extra='\n[[lentes]]\nsigla = "SIN-001"\nnome = "Duplicada"\n',
                ),
                encoding="utf-8",
            )
            pack = carregar_pack("invalido", projeto)
            self.assertFalse(pack.ok)
            self.assertTrue(any("duplicada" in erro for erro in pack.erros))

            (pack_dir / "pack.toml").write_text(
                _pack_toml(nome="invalido").replace(
                    'placeholders = ["{SIGLA_SIN_001}"]',
                    'placeholders = ["{SIGLA_errado}"]',
                ),
                encoding="utf-8",
            )
            pack = carregar_pack("invalido", projeto)
            self.assertFalse(pack.ok)
            self.assertTrue(any("placeholder" in erro for erro in pack.erros))

            (pack_dir / "pack.toml").write_text(
                _pack_toml(
                    nome="invalido",
                    sensores_extra='\n[[sensores]]\nnome = "x"\nscript = "../fora.py"\nsha256 = "'
                    + ("a" * 64)
                    + '"\n',
                ),
                encoding="utf-8",
            )
            (projeto / ".bora.toml").write_text("[dominio]\npermitir_scripts_pack = true\n", encoding="utf-8")
            pack = carregar_pack("invalido", projeto)
            self.assertFalse(pack.ok)
            self.assertTrue(any("traversal" in erro or "inválido" in erro for erro in pack.erros))
            self.assertTrue(RE_SIGLA.fullmatch("SIN-001"))
            self.assertTrue(RE_PLACEHOLDER_SIGLA.fullmatch("{SIGLA_SIN_001}"))

    def test_sensor_externo_exige_opt_in_e_hash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = Path(tmp)
            _criar_projeto_pack(projeto, permitir=False)
            pack = carregar_pack("sintetico", projeto)
            self.assertFalse(pack.ok)
            self.assertTrue(any("permitir_scripts_pack" in erro for erro in pack.erros))

            _criar_projeto_pack(projeto, permitir=True, sha256="0" * 64)
            pack = carregar_pack("sintetico", projeto)
            self.assertFalse(pack.ok)
            self.assertTrue(any("sha256 divergente" in erro for erro in pack.erros))

            pack_dir = _criar_projeto_pack(projeto, permitir=True)
            texto = (pack_dir / "pack.toml").read_text(encoding="utf-8")
            texto = texto.replace('sha256 = "', 'cmd = "bash -c x"\nsha256 = "')
            (pack_dir / "pack.toml").write_text(texto, encoding="utf-8")
            pack = carregar_pack("sintetico", projeto)
            self.assertFalse(pack.ok)
            self.assertTrue(any("script" in erro for erro in pack.erros))

    def test_guarda_custom_pack_externo_exige_optin_e_hash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = Path(tmp)
            _criar_pack_guarda_custom(projeto, permitir=False)
            pack = carregar_pack("guarda_pack", projeto)
            self.assertFalse(pack.ok)
            self.assertTrue(
                any(
                    "guardas_custom" in erro and "permitir_scripts_pack" in erro
                    for erro in pack.erros
                )
            )

            _criar_pack_guarda_custom(projeto, permitir=True, incluir_sha=False)
            pack = carregar_pack("guarda_pack", projeto)
            self.assertFalse(pack.ok)
            self.assertTrue(
                any(
                    "guardas_custom" in erro and "sha256" in erro
                    for erro in pack.erros
                )
            )

            _criar_pack_guarda_custom(projeto, permitir=True, sha256="0" * 64)
            pack = carregar_pack("guarda_pack", projeto)
            self.assertFalse(pack.ok)
            self.assertTrue(
                any("sha256 divergente" in erro for erro in pack.erros)
            )

            pack_dir = projeto / ".bora" / "packs" / "guarda_pack"
            (pack_dir / "pack.toml").write_text(
                _pack_toml(
                    nome="guarda_pack",
                    guardas_extra=(
                        "[[guardas_custom]]\n"
                        'nome = "cmd_livre"\n'
                        'cmd = "python3 -c print(1)"\n'
                    ),
                ),
                encoding="utf-8",
            )
            pack = carregar_pack("guarda_pack", projeto)
            self.assertFalse(pack.ok)
            self.assertTrue(
                any("campo não aceito" in erro for erro in pack.erros)
            )

    def test_pack_embutido_dispensa_opt_in_mas_confere_hash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            projeto = base / "projeto"
            projeto.mkdir()
            embutidos = base / "packs_embutidos"
            with mock.patch.object(mod_packs, "DIRETORIO_PACKS_EMBUTIDOS", embutidos):
                pack_dir = embutidos / "embutido"
                pack_dir.mkdir(parents=True)
                script = _criar_sensor_script(pack_dir, "sensores/s.py", SENSOR_OK_TEMPLATE)
                sensores = (
                    "[[sensores]]\n"
                    'nome = "s"\n'
                    'script = "sensores/s.py"\n'
                    f'sha256 = "{_sha256(script)}"\n'
                )
                (pack_dir / "pack.toml").write_text(
                    _pack_toml(nome="embutido", sensores_extra=sensores),
                    encoding="utf-8",
                )
                (projeto / ".bora.toml").write_text("", encoding="utf-8")
                pack = carregar_pack("embutido", projeto)
                self.assertTrue(pack.ok, pack.erro)
                self.assertTrue(pack.embutido)
                self.assertEqual(pack.origem, "embutido")
                self.assertTrue(pack.sensores[0]["hash_verificado"])
                script.write_text(script.read_text(encoding="utf-8") + "\n# alterado\n", encoding="utf-8")
                pack = carregar_pack("embutido", projeto)
                self.assertFalse(pack.ok)
                self.assertTrue(any("sha256" in erro for erro in pack.erros))


class TestSensoresEBaseline(unittest.TestCase):
    def test_contrato_json_valido_e_invalido(self) -> None:
        valido = {
            "schema_version": 1,
            "origem": "x:sensor",
            "hash_referencia": "abc",
            "timestamp_iso_local": "2026-12-30T10:00:00-03:00",
            "selo": "SELO",
            "status": "APROVADO",
            "metricas": {"a": 1},
            "detalhes": ["ok"],
            "fis": [],
        }
        self.assertTrue(validar_resposta_sensor(valido))
        for campo in ("schema_version", "origem", "selo", "metricas", "detalhes", "fis"):
            copia = dict(valido)
            copia.pop(campo)
            self.assertFalse(validar_resposta_sensor(copia))
        copia = dict(valido, status="OK")
        self.assertFalse(validar_resposta_sensor(copia))
        copia = dict(valido, timestamp_iso_local="2026-12-30T10:00:00")
        self.assertFalse(validar_resposta_sensor(copia))
        copia = dict(valido, metricas={"a": "um"})
        self.assertFalse(validar_resposta_sensor(copia))

    def test_executa_sensor_bem_sucedido_e_cache_por_diff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = Path(tmp)
            _criar_projeto_pack(projeto)
            (projeto / "metricas.txt").write_text("5\n", encoding="utf-8")
            primeira = executar_sensores_volta(
                projeto,
                "01",
                diff_hash="diff-1",
                atualizar_baseline=False,
                verificar_baseline=False,
                proteger_config=False,
            )
            self.assertEqual(primeira.status, STATUS_LIMPO)
            self.assertTrue(primeira.ok)
            self.assertFalse(primeira.cache_hit)
            self.assertEqual(len(primeira.resultados), 1)
            self.assertEqual(primeira.resultados[0].selo, "STATUS_SINTETICO_LIMPO")
            self.assertEqual(primeira.resultados[0].metricas["componentes"], 5)
            invocacoes = (projeto / "invocacoes.txt").read_text(encoding="utf-8").count("1")
            self.assertEqual(invocacoes, 1)
            segunda = executar_sensores_volta(
                projeto,
                "01",
                diff_hash="diff-1",
                atualizar_baseline=False,
                verificar_baseline=False,
                proteger_config=False,
            )
            self.assertTrue(segunda.cache_hit)
            self.assertEqual(
                (projeto / "invocacoes.txt").read_text(encoding="utf-8").count("1"),
                1,
            )
            terceira = executar_sensores_volta(
                projeto,
                "01",
                diff_hash="diff-2",
                atualizar_baseline=False,
                verificar_baseline=False,
                proteger_config=False,
            )
            self.assertFalse(terceira.cache_hit)
            self.assertEqual(
                (projeto / "invocacoes.txt").read_text(encoding="utf-8").count("1"),
                2,
            )

    def test_sensor_bloqueado_alerta_estrito_e_ferramenta_ausente(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = Path(tmp)
            _criar_projeto_pack(projeto)
            (projeto / "modelo" / "relatorio.md").write_text("DIVERGENCIA\n", encoding="utf-8")
            resultado = executar_sensores_volta(
                projeto,
                "01",
                usar_cache=False,
                atualizar_baseline=False,
                verificar_baseline=False,
                proteger_config=False,
            )
            self.assertEqual(resultado.status, STATUS_BLOQUEADO)
            self.assertTrue(resultado.bloqueado)
            self.assertEqual(resultado.codigo, 2)
            self.assertTrue(any(fis.startswith("FIS-") for fis in resultado.fis))
            self.assertTrue(
                any(a.get("codigo") == "SENSOR_BLOQUEADO" or "Divergência" in str(a.get("titulo")) for a in resultado.achados)
            )

            (projeto / "modelo" / "relatorio.md").write_text("ALERTA_PLANTADO\n", encoding="utf-8")
            consultivo = executar_sensores_volta(
                projeto,
                "01",
                usar_cache=False,
                atualizar_baseline=False,
                verificar_baseline=False,
                proteger_config=False,
            )
            self.assertEqual(consultivo.status, STATUS_ALERTA)
            self.assertFalse(consultivo.bloqueado)
            estrito = executar_sensores_volta(
                projeto,
                "01",
                estrito=True,
                usar_cache=False,
                atualizar_baseline=False,
                verificar_baseline=False,
                proteger_config=False,
            )
            self.assertEqual(estrito.status, STATUS_BLOQUEADO)
            self.assertTrue(estrito.bloqueado)

            # sensor sem permissão de execução: distingue FERRAMENTA_AUSENTE de LIMPO
            pack_dir = _criar_projeto_pack(
                projeto,
                nome="ausente",
                nome_sensor="ausente",
                script_conteudo="#!/bin/sh\necho '{}'\n",
            )
            script = pack_dir / "sensores" / "sensor.py"
            script.rename(pack_dir / "sensores" / "sensor")
            texto = (pack_dir / "pack.toml").read_text(encoding="utf-8")
            script_renomeado = pack_dir / "sensores" / "sensor"
            texto = texto.replace(
                'script = "sensores/sensor.py"',
                'script = "sensores/sensor"',
            )
            texto = texto.replace(
                texto.split('sha256 = "')[1].split('"')[0],
                _sha256(script_renomeado),
            )
            (pack_dir / "pack.toml").write_text(texto, encoding="utf-8")
            (projeto / ".bora.toml").write_text(
                '[dominio]\npack = "ausente"\npermitir_scripts_pack = true\noverwrite = false\n',
                encoding="utf-8",
            )
            # configuração com chave desconhecida é apenas aviso
            resultado_ausente = executar_sensores_volta(
                projeto,
                "01",
                pack="ausente",
                usar_cache=False,
                atualizar_baseline=False,
                verificar_baseline=False,
                proteger_config=False,
            )
            self.assertEqual(resultado_ausente.status, STATUS_FERRAMENTA_AUSENTE)
            self.assertNotEqual(resultado_ausente.status, STATUS_LIMPO)
            self.assertFalse(resultado_ausente.ok)

    def test_guarda_custom_pack_bloqueia_sem_optin_e_executa_valida(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = Path(tmp)
            _criar_pack_guarda_custom(projeto, permitir=False)
            pack_bruto = carregar_pack("guarda_pack", projeto)
            guardas = list(pack_bruto.manifesto.get("guardas_custom", ()))
            gate = _executar_guardas_custom(
                projeto,
                "01",
                [],
                guardas,
                pack=pack_bruto,
                permitir_scripts_pack=False,
                diff_texto="",
                evidencias_arg="evidencias",
                estrito=False,
                timeout_padrao_s=10.0,
            )
            self.assertEqual(len(gate), 1)
            self.assertTrue(gate[0].bloqueado)
            self.assertEqual(gate[0].achados[0]["codigo"], "GUARDA_PACK_SEM_OPTIN")
            self.assertTrue(all(fis.startswith("FIS-") for fis in gate[0].fis))
            self.assertFalse((projeto / "invocacoes_guarda.txt").exists())

            _criar_pack_guarda_custom(projeto, permitir=True, incluir_sha=False)
            pack_bruto = carregar_pack("guarda_pack", projeto)
            guardas = list(pack_bruto.manifesto.get("guardas_custom", ()))
            sem_hash = _executar_guardas_custom(
                projeto,
                "01",
                [],
                guardas,
                pack=pack_bruto,
                permitir_scripts_pack=True,
                diff_texto="",
                evidencias_arg="evidencias",
                estrito=False,
                timeout_padrao_s=10.0,
            )
            self.assertTrue(sem_hash[0].bloqueado)
            self.assertEqual(
                sem_hash[0].achados[0]["codigo"], "GUARDA_SCRIPT_NAO_AUTORIZADO"
            )
            self.assertIn("sha256", sem_hash[0].erro)
            self.assertFalse((projeto / "invocacoes_guarda.txt").exists())

            _criar_pack_guarda_custom(projeto, permitir=True, sha256="0" * 64)
            pack_bruto = carregar_pack("guarda_pack", projeto)
            guardas = list(pack_bruto.manifesto.get("guardas_custom", ()))
            divergente = _executar_guardas_custom(
                projeto,
                "01",
                [],
                guardas,
                pack=pack_bruto,
                permitir_scripts_pack=True,
                diff_texto="",
                evidencias_arg="evidencias",
                estrito=False,
                timeout_padrao_s=10.0,
            )
            self.assertTrue(divergente[0].bloqueado)
            self.assertEqual(
                divergente[0].achados[0]["codigo"], "GUARDA_SHA256_DIVERGENTE"
            )
            self.assertFalse((projeto / "invocacoes_guarda.txt").exists())

            cmd_livre = _executar_guardas_custom(
                projeto,
                "01",
                [],
                [{"nome": "livre", "cmd": "python3 -c print(1)"}],
                pack=pack_bruto,
                permitir_scripts_pack=True,
                diff_texto="",
                evidencias_arg="evidencias",
                estrito=False,
                timeout_padrao_s=10.0,
            )
            self.assertTrue(cmd_livre[0].bloqueado)
            self.assertEqual(
                cmd_livre[0].achados[0]["codigo"], "GUARDA_SCRIPT_NAO_AUTORIZADO"
            )

            pack_dir = _criar_pack_guarda_custom(
                projeto, permitir=True, modo="consultivo"
            )
            pack = carregar_pack("guarda_pack", projeto)
            self.assertTrue(pack.ok, pack.erro)
            self.assertEqual(len(pack.guardas_custom), 1)
            self.assertTrue(pack.guardas_custom[0]["hash_verificado"])
            (projeto / "status_guarda.txt").write_text("APROVADO\n", encoding="utf-8")
            limpo = executar_sensores_volta(
                projeto,
                "01",
                pack="guarda_pack",
                usar_cache=False,
                atualizar_baseline=False,
                verificar_baseline=False,
                proteger_config=False,
            )
            self.assertEqual(limpo.status, STATUS_LIMPO)
            self.assertEqual(
                (projeto / "invocacoes_guarda.txt").read_text(encoding="utf-8").count("1"),
                1,
            )
            (projeto / "status_guarda.txt").write_text("ALERTA\n", encoding="utf-8")
            consultivo = executar_sensores_volta(
                projeto,
                "01",
                pack="guarda_pack",
                usar_cache=False,
                atualizar_baseline=False,
                verificar_baseline=False,
                proteger_config=False,
            )
            self.assertEqual(consultivo.status, STATUS_ALERTA)
            self.assertFalse(consultivo.bloqueado)
            estrito = executar_sensores_volta(
                projeto,
                "01",
                pack="guarda_pack",
                estrito=True,
                usar_cache=False,
                atualizar_baseline=False,
                verificar_baseline=False,
                proteger_config=False,
            )
            self.assertEqual(estrito.status, STATUS_BLOQUEADO)
            self.assertTrue(estrito.bloqueado)
            self.assertEqual(
                (projeto / "invocacoes_guarda.txt").read_text(encoding="utf-8").count("1"),
                3,
            )
            toml_path = pack_dir / "pack.toml"
            texto = toml_path.read_text(encoding="utf-8").replace(
                'modo = "consultivo"', 'modo = "bloqueante"'
            )
            toml_path.write_text(texto, encoding="utf-8")
            bloqueante = executar_sensores_volta(
                projeto,
                "01",
                pack="guarda_pack",
                usar_cache=False,
                atualizar_baseline=False,
                verificar_baseline=False,
                proteger_config=False,
            )
            self.assertEqual(bloqueante.status, STATUS_BLOQUEADO)
            self.assertTrue(bloqueante.bloqueado)
            self.assertEqual(
                (projeto / "invocacoes_guarda.txt").read_text(encoding="utf-8").count("1"),
                4,
            )

    def test_guarda_custom_pack_embutido_executa_sem_optin_e_confere_hash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            projeto = base / "projeto"
            projeto.mkdir()
            embutidos = base / "packs_embutidos"
            with mock.patch.object(mod_packs, "DIRETORIO_PACKS_EMBUTIDOS", embutidos):
                pack_dir = embutidos / "guarda_embutida"
                pack_dir.mkdir(parents=True)
                script = _criar_sensor_script(
                    pack_dir, "guardas/guarda.py", GUARDA_OK_TEMPLATE
                )
                guardas = (
                    "[[guardas_custom]]\n"
                    'nome = "guarda_embutida"\n'
                    'script = "guardas/guarda.py"\n'
                    f'sha256 = "{_sha256(script)}"\n'
                )
                (pack_dir / "pack.toml").write_text(
                    _pack_toml(nome="guarda_embutida", guardas_extra=guardas),
                    encoding="utf-8",
                )
                (projeto / ".bora.toml").write_text("", encoding="utf-8")
                (projeto / "modelo").mkdir()
                (projeto / "modelo" / "relatorio.md").write_text(
                    "Documento limpo.\n", encoding="utf-8"
                )
                pack = carregar_pack("guarda_embutida", projeto)
                self.assertTrue(pack.ok, pack.erro)
                self.assertTrue(pack.embutido)
                self.assertEqual(len(pack.guardas_custom), 1)
                self.assertTrue(pack.guardas_custom[0]["hash_verificado"])
                resultado = executar_sensores_volta(
                    projeto,
                    "01",
                    pack="guarda_embutida",
                    usar_cache=False,
                    atualizar_baseline=False,
                    verificar_baseline=False,
                    proteger_config=False,
                )
                self.assertEqual(resultado.status, STATUS_LIMPO)
                self.assertEqual(
                    (projeto / "invocacoes_guarda.txt")
                    .read_text(encoding="utf-8")
                    .count("1"),
                    1,
                )
                script.write_text(
                    script.read_text(encoding="utf-8") + "\n# alterado\n",
                    encoding="utf-8",
                )
                pack = carregar_pack("guarda_embutida", projeto)
                self.assertFalse(pack.ok)
                self.assertTrue(
                    any("sha256" in erro for erro in pack.erros)
                )

    def test_baseline_append_only_fail_closed_e_omissao_componente(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = Path(tmp)
            (projeto / ".git").mkdir()
            ausente = baseline_metricas_protegida(projeto, "01")
            self.assertTrue(ausente.bloqueado)
            self.assertTrue(ausente.fis)
            criada = baseline_metricas_protegida(
                projeto, "01", {"componentes": 5, "divergencias": 0}
            )
            self.assertTrue(criada.ok, criada.erro)
            self.assertEqual(criada.status, "BASELINE_CAPTURADA")
            caminho = caminho_baseline_metricas(projeto, "01")
            self.assertIn(".git", str(caminho))
            lida = baseline_metricas_protegida(projeto, "01")
            self.assertTrue(lida.ok)
            self.assertEqual(lida.metricas_atuais["componentes"], 5)
            queda = baseline_metricas_protegida(
                projeto, "01", {"componentes": 4, "divergencias": 0}
            )
            self.assertTrue(queda.bloqueado)
            self.assertIn("componentes", queda.omissoes)
            self.assertTrue(any("OMISSAO_COMPONENTE" in str(a.get("codigo")) or "omissão" in str(a.get("titulo")).lower() for a in queda.envelope.get("achados", []) or [{"titulo": queda.erro or ""}]))
            atualizada = baseline_metricas_protegida(
                projeto, "01", {"componentes": 6, "divergencias": 0}
            )
            self.assertTrue(atualizada.ok)
            self.assertEqual(atualizada.registros, 2)
            caminho.write_text("corrompido\n", encoding="utf-8")
            corrompida = baseline_metricas_protegida(projeto, "01")
            self.assertTrue(corrompida.bloqueado)
            self.assertTrue(corrompida.fis)

    def test_execucao_sensores_detecta_omissao_frente_a_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = Path(tmp)
            _criar_projeto_pack(projeto)
            (projeto / "metricas.txt").write_text("5\n", encoding="utf-8")
            primeira = executar_sensores_volta(
                projeto,
                "01",
                usar_cache=False,
                atualizar_baseline=True,
                verificar_baseline=True,
                proteger_config=False,
            )
            self.assertEqual(primeira.status, STATUS_LIMPO)
            (projeto / "metricas.txt").write_text("3\n", encoding="utf-8")
            segunda = executar_sensores_volta(
                projeto,
                "01",
                usar_cache=False,
                atualizar_baseline=True,
                verificar_baseline=True,
                proteger_config=False,
            )
            self.assertEqual(segunda.status, STATUS_BLOQUEADO)
            self.assertTrue(segunda.bloqueado)
            self.assertTrue(any("OMISSAO" in str(a.get("codigo", "")) or "componente" in str(a.get("titulo", "")).lower() for a in segunda.achados))


class TestGuardasNativos(unittest.TestCase):
    def test_imutabilidade_evidencias_bloqueia_alteracao_e_rejeita_fixtures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = Path(tmp)
            (projeto / ".git").mkdir()
            evidencias = projeto / "evidencias"
            evidencias.mkdir()
            (evidencias / "indicadores.csv").write_text("a,b\n1,2\n", encoding="utf-8")
            manifesto = gerar_manifesto_evidencias(projeto, "01", detectar_metadados=False)
            self.assertTrue(manifesto.ok, manifesto.erro)
            limpo = guarda_imutabilidade_evidencias(projeto, "01", reverter=False)
            self.assertFalse(limpo["bloqueado"])
            (evidencias / "indicadores.csv").write_text("a,b\n1,999\n", encoding="utf-8")
            bloqueado = guarda_imutabilidade_evidencias(projeto, "01", reverter=False)
            self.assertTrue(bloqueado["bloqueado"])
            self.assertTrue(bloqueado["fis"])
            self.assertTrue(
                any(item["codigo"] == "EVIDENCIA_ALTERADA" for item in bloqueado["achados"])
            )
            invalido = guarda_imutabilidade_evidencias(
                projeto, "01", diretorios=("fixtures_eval/evidencias",), reverter=False
            )
            self.assertTrue(invalido["bloqueado"])
            self.assertTrue(
                any(item["codigo"] == "DIRETORIO_EVIDENCIA_INVALIDO" for item in invalido["achados"])
            )

    def test_protecao_bora_toml_restaura_alteracao_nao_autorizada(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = Path(tmp)
            (projeto / ".git").mkdir()
            original = "[dominio]\npack = \"sintetico\"\n"
            (projeto / ".bora.toml").write_text(original, encoding="utf-8")
            primeiro = guarda_config_bora_toml(projeto, "01")
            self.assertFalse(primeiro["bloqueado"])
            (projeto / ".bora.toml").write_text("[dominio]\npack = \"outro\"\n", encoding="utf-8")
            segundo = guarda_config_bora_toml(projeto, "01")
            self.assertTrue(segundo["bloqueado"])
            self.assertTrue(segundo["restaurado"])
            self.assertEqual((projeto / ".bora.toml").read_text(encoding="utf-8"), original)
            (projeto / ".bora.toml").write_text("[dominio]\npack = \"novo\"\n", encoding="utf-8")
            autorizado = guarda_config_bora_toml(projeto, "01", permitir_alteracao=True)
            self.assertFalse(autorizado["bloqueado"])
            self.assertEqual(autorizado["status"], "CONFIG_ATUALIZADA_AUTORIZADA")

    def test_fabricacao_evidencia_bloqueia_e_libera_com_fato_confirmado(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = Path(tmp)
            modelo = projeto / "modelo"
            modelo.mkdir()
            (modelo / "relatorio.md").write_text(
                "O valor obtido foi 42 <!-- INCERTEZA_FACTUAL INC-001 -->\n",
                encoding="utf-8",
            )
            bloqueado = guarda_fabricacao_evidencia(projeto, "01")
            self.assertTrue(bloqueado["bloqueado"])
            self.assertTrue(
                any(item["codigo"] == "FABRICACAO_EVIDENCIA" for item in bloqueado["achados"])
            )
            registrar_fato_confirmado(
                projeto,
                "01",
                id_incerteza="INC-001",
                pergunta="Qual o valor?",
                valor_confirmado="42",
                responsavel="Operador",
            )
            liberado = guarda_fabricacao_evidencia(projeto, "01")
            self.assertFalse(liberado["bloqueado"])
            self.assertEqual(liberado["status"], STATUS_LIMPO)


class TestVisual(unittest.TestCase):
    def test_inspecionar_svg_limpo_overflow_colisao_microfonte_e_envelope(self) -> None:
        limpo = inspecionar_svg(
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100">'
            '<rect x="10" y="10" width="20" height="20"/>'
            '<text x="10" y="50" font-size="12">Ok</text></svg>'
        )
        self.assertTrue(limpo.ok)
        self.assertEqual(limpo.status, STATUS_LIMPO)
        self.assertEqual(limpo.envelope["schema_version"], 1)
        self.assertTrue(limpo.envelope["hash_referencia"])
        self.assertTrue(limpo.envelope["timestamp_iso_local"])
        self.assertEqual(limpo.envelope["status"], STATUS_LIMPO)

        quebra = inspecionar_svg(
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100">'
            '<text x="200" y="20" font-size="4">Fora</text>'
            '<text x="30" y="60" font-size="12">Sobreposto A</text>'
            '<text x="30" y="60" font-size="12">Sobreposto B</text></svg>'
        )
        self.assertFalse(quebra.ok)
        self.assertEqual(quebra.status, STATUS_QUEBRA)
        self.assertEqual(quebra.selo, "STATUS_VISUAL_QUEBRA_GEOMETRICA_CONFIRMADA")
        codigos = {item["codigo"] for item in quebra.problemas}
        self.assertIn("CANVAS_OVERFLOW", codigos)
        self.assertIn("TEXT_COLLISION", codigos)
        self.assertIn("MICRO_FONT", codigos)
        self.assertTrue(all(fis.startswith("FIS-") for fis in quebra.fis))
        self.assertEqual(quebra.envelope["hash_referencia"], hashlib.sha256(
            (
                '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100">'
                '<text x="200" y="20" font-size="4">Fora</text>'
                '<text x="30" y="60" font-size="12">Sobreposto A</text>'
                '<text x="30" y="60" font-size="12">Sobreposto B</text></svg>'
            ).encode("utf-8")
        ).hexdigest())

    def test_renderizacao_png_resvg_ausente_e_presente(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            svg = base / "grafico.svg"
            svg.write_text(
                '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10">'
                '<rect x="1" y="1" width="2" height="2"/></svg>',
                encoding="utf-8",
            )
            vazio = base / "sem_bin"
            vazio.mkdir()
            with mock.patch.dict(os.environ, {"PATH": str(vazio)}):
                ausente = inspecionar_svg(svg, renderizar_png=True)
                self.assertEqual(ausente.ferramentas.get("resvg"), "AUSENTE")
                self.assertEqual(ausente.status, STATUS_LIMPO)
            bin_dir = base / "bin"
            bin_dir.mkdir()
            resvg = bin_dir / "resvg"
            resvg.write_text(
                f"#!{sys.executable}\nimport pathlib, sys\n"
                "pathlib.Path(sys.argv[2]).write_bytes(b'PNG')\n",
                encoding="utf-8",
            )
            resvg.chmod(0o755)
            with mock.patch.dict(
                os.environ,
                {"PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", "")},
            ):
                presente = inspecionar_svg(svg, renderizar_png=True)
                self.assertEqual(presente.ferramentas.get("resvg"), "PRESENTE")

    def _criar_bin_pdf(self, bin_dir: Path, *, pagina2_vazia: bool = False, corte: bool = False) -> None:
        bin_dir.mkdir(parents=True, exist_ok=True)
        pdfinfo = bin_dir / "pdfinfo"
        pdfinfo.write_text(
            f"#!{sys.executable}\n"
            "print('Pages: 2')\n"
            "print('Page size: 612 x 792 pts')\n",
            encoding="utf-8",
        )
        pdfinfo.chmod(0o755)
        texto_p2 = "" if pagina2_vazia else "Segunda pagina"
        bbox = (
            '<html><body><page width="612" height="792"><word xMin="0" yMin="0" xMax="700" yMax="10">x</word></page></body></html>'
            if corte
            else '<html><body><page width="612" height="792"><word xMin="10" yMin="10" xMax="100" yMax="20">x</word></page></body></html>'
        )
        pdftotext = bin_dir / "pdftotext"
        pdftotext.write_text(
            f"#!{sys.executable}\n"
            "import sys\n"
            "if '-bbox' in sys.argv:\n"
            f"    print({bbox!r})\n"
            "    sys.exit(0)\n"
            "try:\n"
            "    conteudo = open(sys.argv[2], encoding='utf-8').read()\n"
            "except Exception:\n"
            "    conteudo = 'Pagina um'\n"
            f"print(conteudo + '\\f' + {texto_p2!r} + '\\f')\n",
            encoding="utf-8",
        )
        pdftotext.chmod(0o755)

    def test_inspecionar_pdf_pagina_vazia_corte_e_ferramenta_ausente(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            pdf = base / "doc.pdf"
            pdf.write_text("%PDF-1.4 conteudo\n", encoding="utf-8")
            vazio = base / "sem_bin"
            vazio.mkdir()
            with mock.patch.dict(os.environ, {"PATH": str(vazio)}):
                ausente = inspecionar_pdf(pdf)
                self.assertEqual(ausente.status, STATUS_VISUAL_AUSENTE)
                self.assertNotEqual(ausente.status, STATUS_LIMPO)
                self.assertFalse(ausente.ok)
            bin_dir = base / "bin_vazio"
            self._criar_bin_pdf(bin_dir, pagina2_vazia=True)
            with mock.patch.dict(os.environ, {"PATH": str(bin_dir)}):
                vazia = inspecionar_pdf(pdf, comparar_baseline=False)
                self.assertEqual(vazia.status, STATUS_QUEBRA)
                self.assertTrue(any(item["codigo"] == "PAGINA_VAZIA" for item in vazia.problemas))
            bin_corte = base / "bin_corte"
            self._criar_bin_pdf(bin_corte, corte=True)
            with mock.patch.dict(os.environ, {"PATH": str(bin_corte)}):
                cortado = inspecionar_pdf(pdf, comparar_baseline=False)
                self.assertEqual(cortado.status, STATUS_QUEBRA)
                self.assertTrue(any(item["codigo"] == "CORTE_ERRO" for item in cortado.problemas))

    def test_baseline_visual_sanitizada_retencao_e_regressao(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = Path(tmp)
            bin_dir = projeto / "bin"
            self._criar_bin_pdf(bin_dir)
            pdf = projeto / "saida" / "relatorio@exemplo.com.pdf"
            pdf.parent.mkdir(parents=True)
            pdf.write_text("%PDF texto original\n", encoding="utf-8")
            with mock.patch.dict(os.environ, {"PATH": str(bin_dir)}):
                resultado = inspecionar_pdf(pdf, comparar_baseline=False)
                self.assertTrue(resultado.ok, resultado.problemas)
                baseline = atualizar_baseline_visual(projeto, "03", resultado)
                self.assertEqual(baseline, caminho_baseline_visual(projeto, "03"))
                conteudo = baseline.read_text(encoding="utf-8")
                self.assertIn(MARCADOR_ENVELOPE, conteudo)
                self.assertNotIn("relatorio@exemplo.com", conteudo)
                self.assertIn("[REDACTED_EMAIL]", conteudo)
                lida = ler_baseline_visual(projeto, "03")
                self.assertEqual(lida["status"], "VALIDO")
                antigo1 = projeto / "docs" / "ciclos" / "ciclo-01" / "radiografia-baseline-ciclo-01.md"
                antigo2 = projeto / "docs" / "ciclos" / "ciclo-02" / "radiografia-baseline-ciclo-02.md"
                for caminho in (antigo1, antigo2):
                    caminho.parent.mkdir(parents=True, exist_ok=True)
                    caminho.write_text("antigo\n", encoding="utf-8")
                removidos = reter_baselines_visuais(projeto, "03")
                self.assertIn(antigo1, removidos)
                self.assertFalse(antigo1.exists())
                self.assertTrue(antigo2.exists())
                pdf.write_text("%PDF texto modificado\n", encoding="utf-8")
                regredido = inspecionar_pdf(
                    pdf, projeto=projeto, ciclo="03", comparar_baseline=True
                )
                self.assertEqual(regredido.status, STATUS_QUEBRA)
                self.assertTrue(any(item["codigo"] == "REGRESSAO_VISUAL" for item in regredido.problemas))


class TestEvalPack(unittest.TestCase):
    def _montar_pack_e_fixtures(
        self, projeto: Path, *extra_defeitos: tuple[str, dict[str, str]]
    ) -> PackCarregado:
        pack_dir = _criar_projeto_pack(projeto)
        fixtures = pack_dir / "fixtures_eval"
        limpa = fixtures / "limpa"
        (limpa / "modelo").mkdir(parents=True)
        (limpa / "evidencias").mkdir(parents=True)
        (limpa / "modelo" / "relatorio.md").write_text("Resultado 10.\n", encoding="utf-8")
        (limpa / "evidencias" / "dados.csv").write_text("k,v\na,10\n", encoding="utf-8")
        (limpa / "esperado.toml").write_text('status = "APROVADO"\n', encoding="utf-8")
        defeitos = fixtures / "defeitos"
        defeitos.mkdir(parents=True)

        casos = [
            (
                "numero_divergente",
                'status = "BLOQUEADO"\nselo = "STATUS_SENSOR_DIVERGENCIA"\n',
                {"modelo/relatorio.md": "DIVERGENCIA\n"},
            ),
            (
                "svg_overflow",
                'status = "BLOQUEADO"\nregra = "CANVAS_OVERFLOW"\n',
                {
                    "saida/grafico.svg": (
                        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100">'
                        '<text x="250" y="20" font-size="12">Fora</text></svg>\n'
                    )
                },
            ),
            (
                "placeholder_residual",
                'status = "BLOQUEADO"\nregra = "PLACEHOLDER_RESIDUAL"\n',
                {"modelo/relatorio.md": "Texto com TBD no meio.\n"},
            ),
            (
                "dado_fabricado",
                'status = "BLOQUEADO"\nregra = "FABRICACAO_EVIDENCIA"\n',
                {"modelo/relatorio.md": "Valor 42 <!-- INCERTEZA_FACTUAL INC-001 -->\n"},
            ),
        ]
        for nome, esperado, arquivos in casos:
            diretorio = defeitos / nome
            (diretorio / "modelo").mkdir(parents=True)
            (diretorio / "esperado.toml").write_text(esperado, encoding="utf-8")
            (diretorio / "modelo" / "relatorio.md").write_text("Comparativo.\n", encoding="utf-8")
            for rel, conteudo in arquivos.items():
                caminho = diretorio / rel
                caminho.parent.mkdir(parents=True, exist_ok=True)
                caminho.write_text(conteudo, encoding="utf-8")
        for nome, arquivos in extra_defeitos:
            diretorio = defeitos / nome
            diretorio.mkdir(parents=True, exist_ok=True)
            for rel, conteudo in arquivos.items():
                caminho = diretorio / rel
                caminho.parent.mkdir(parents=True, exist_ok=True)
                caminho.write_text(conteudo, encoding="utf-8")
        return carregar_pack("sintetico", projeto)

    def test_eval_aprova_limpa_e_bloqueia_todos_os_defeitos(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = Path(tmp)
            pack = self._montar_pack_e_fixtures(projeto)
            self.assertTrue(pack.ok, pack.erro)
            resultado = avaliar_pack_deterministico(pack, pack.diretorio / "fixtures_eval")
            self.assertTrue(resultado.ok, resultado.to_dict())
            self.assertEqual(resultado.codigo, 0)
            self.assertTrue(resultado.limpa.corresponde)
            self.assertEqual(len(resultado.defeitos), 4)
            self.assertFalse(resultado.falsos_negativos)
            self.assertFalse(resultado.falsos_positivos)
            self.assertTrue(all(item.corresponde for item in resultado.defeitos))

    def test_eval_falso_negativo_falso_positivo_e_pack_invalido(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = Path(tmp)
            pack = self._montar_pack_e_fixtures(
                projeto,
                (
                    "defeito_nao_detectado",
                    {"esperado.toml": 'status = "BLOQUEADO"\nselo = "SELO_INEXISTENTE"\n', "modelo/relatorio.md": "limpo\n"},
                ),
            )
            resultado = avaliar_pack_deterministico(pack, pack.diretorio / "fixtures_eval")
            self.assertFalse(resultado.ok)
            self.assertEqual(resultado.codigo, 2)
            self.assertTrue(resultado.falsos_negativos)
        with tempfile.TemporaryDirectory() as tmp:
            projeto = Path(tmp)
            pack = self._montar_pack_e_fixtures(projeto)
            (pack.diretorio / "fixtures_eval" / "limpa" / "modelo" / "relatorio.md").write_text(
                "TBD\n", encoding="utf-8"
            )
            resultado = avaliar_pack_deterministico(pack, pack.diretorio / "fixtures_eval")
            self.assertFalse(resultado.ok)
            self.assertEqual(resultado.codigo, 2)
            self.assertTrue(resultado.falsos_positivos)
        with tempfile.TemporaryDirectory() as tmp:
            projeto = Path(tmp)
            resultado = avaliar_pack_deterministico("inexistente", projeto / "fixtures")
            self.assertFalse(resultado.ok)
            self.assertEqual(resultado.codigo, 2)

    def test_eval_detecta_evidencia_alterada_por_manifesto_local(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = Path(tmp)
            pack = self._montar_pack_e_fixtures(projeto)
            evidencia = pack.diretorio / "fixtures_eval" / "defeitos" / "evidencia_alterada" / "evidencias" / "dados.csv"
            evidencia.parent.mkdir(parents=True)
            evidencia.write_text("k,v\na,999\n", encoding="utf-8")
            manifesto = {
                "schema_version": 1,
                "origem": "teste",
                "hash_referencia": "x",
                "timestamp_iso_local": "2026-12-30T10:00:00-03:00",
                "status": "SELADO",
                "arquivos": {
                    "evidencias/dados.csv": {"sha256": "0" * 64, "tamanho": 1}
                },
            }
            defeito = evidencia.parent.parent
            (defeito / "_manifesto_evidencias.json").write_text(json.dumps(manifesto), encoding="utf-8")
            (defeito / "esperado.toml").write_text(
                'status = "BLOQUEADO"\nregra = "EVIDENCIA_ALTERADA"\n', encoding="utf-8"
            )
            resultado = avaliar_pack_deterministico(pack, pack.diretorio / "fixtures_eval")
            self.assertTrue(resultado.ok, resultado.to_dict())
            self.assertEqual(len(resultado.defeitos), 5)


class TestIsolamentoEstrutural(unittest.TestCase):
    def test_core_nao_importa_packs_e_pyproject_so_rich(self) -> None:
        raiz = Path(__file__).resolve().parents[1]
        for arquivo in sorted((raiz / "bora" / "core").rglob("*.py")):
            arvore = ast.parse(arquivo.read_text(encoding="utf-8"))
            for no in ast.walk(arvore):
                if isinstance(no, ast.Import):
                    for alias in no.names:
                        self.assertFalse(alias.name.startswith("bora.packs"), arquivo)
                elif isinstance(no, ast.ImportFrom):
                    modulo = no.module or ""
                    self.assertFalse(modulo.startswith("bora.packs"), arquivo)
                    for alias in no.names:
                        self.assertNotEqual(f"{modulo}.{alias.name}", "bora.packs", arquivo)
        with (raiz / "pyproject.toml").open("rb") as arquivo:
            dados = tomllib.load(arquivo)
        self.assertEqual(dados["project"]["dependencies"], ["rich>=13.7.0,<15.0.0"])


if __name__ == "__main__":
    unittest.main()
