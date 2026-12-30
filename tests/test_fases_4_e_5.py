"""Testes das Fases 4 e 5: executar, fechar, caderno HTML, manifesto e rastrear."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from bora.core import caderno_html as mod_caderno
from bora.core import ciclos_manifesto as mod_manifesto
from bora.core import executar as mod_executar
from bora.core import fechar as mod_fechar
from bora.core import rastrear as mod_rastrear
from bora.core.caderno_html import gerar_caderno_html
from bora.core.caminhos import (
    CODIGO_TRAVA_CONCORRENTE,
    caminho_estado_protegido,
    travar_arquivo_exclusivo,
)
from bora.core.ciclos_manifesto import (
    preservar_ciclo,
    registrar_commit_etapa,
    verificar_ancora_evidencias,
)
from bora.core.evidencias import (
    caminho_manifesto_evidencias,
    gerar_manifesto_evidencias,
    ler_ancora_manifesto_evidencias,
    verificar_integridade_evidencias,
)
from bora.core.executar import (
    aplicar_circuit_breaker,
    carregar_checkpoint,
    detectar_estagnacao,
    executar_etapa,
    executar_verificadores,
    parse_etapas_plano,
    reconciliar_plano_e_commits,
    resolver_quorum,
    resolver_verificadores,
    validar_pre_requisitos,
)
from bora.core.fechar import (
    APTO_COM_RESSALVAS,
    APTO_PARA_SIGNOFF,
    BLOQUEADO,
    aplicar_trava_epistemologica,
    arquivar_ciclo,
    enviar_previa_telegram,
    executar_verificacao_global,
    fechar,
    publicar_remoto,
    registrar_signoff,
    validar_signoff,
)
from bora.core.rastrear import rastrear

HASH_DIRETRIZ = hashlib.sha256(b"diretriz-ciclo-01-teste").hexdigest()


def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
    )


def _iniciar_git(projeto: Path, *, branch_ciclo: bool = True) -> None:
    _git(projeto, "init", "-b", "main")
    _git(projeto, "config", "user.email", "teste@exemplo.com")
    _git(projeto, "config", "user.name", "Teste")
    _git(projeto, "add", "-A")
    _git(projeto, "commit", "-m", "chore: inicial")
    if branch_ciclo:
        _git(projeto, "checkout", "-b", "bora/ciclo-01")


def _etapa_md(
    etapa_id: str = "ETP-001",
    titulo: str = "feat(core): implementar base",
    *,
    deps: str = "Nenhuma",
    alvos: tuple[str, ...] = ("bora/base.py",),
    status: str = "[ ] Pendente",
    leis: str = "`DIR-001`",
) -> str:
    alvos_txt = ", ".join(f"`{item}`" for item in alvos)
    deps_txt = deps if deps == "Nenhuma" else ", ".join(f"`{x}`" for x in deps.split(","))
    return "\n".join(
        [
            f"### {etapa_id} — {titulo}",
            "",
            f"- **Leis, Diretrizes e Achados atendidos:** {leis}",
            f"- **Dependências:** {deps_txt}",
            f"- **Alvos e Wiring Real:** {alvos_txt} (novo arquivo)",
            "- **Fora de Escopo Explícito:** não alterar arquivos protegidos.",
            "- **Critério de Aceite e Verificação Dinâmica:**",
            "  - comportamento verificável com teste determinístico",
            f"- **Status de Execução (Fase 4):** {status}",
            "",
        ]
    )


def _plano_texto(
    etapas: list[str],
    *,
    hash_diretriz: str = HASH_DIRETRIZ,
    status_gate_line: str | None = None,
) -> str:
    cabecalho = [
        "# PLANO DE IMPLEMENTAÇÃO — CICLO 01",
        "",
        "- **Ciclo:** 01",
        f"- **DIRETRIZ_HASH:** {hash_diretriz}",
        "- **Escopo fechado:** `DIR-001`",
        "",
    ]
    if status_gate_line is not None:
        cabecalho.append(status_gate_line)
    cabecalho.append("## 3. Etapas Atômicas")
    cabecalho.append("")
    return "\n".join(cabecalho + etapas)


def _criar_projeto(
    base: Path,
    *,
    etapas: list[str] | None = None,
    cerimonia: str = "enxuto",
    cmd_etapa: str | None = None,
    cmd_global: str | None = None,
    cmd_render: str | None = None,
    pack: str = "",
    evidencias: dict[str, str] | None = None,
    guardas_custom: str = "",
    git: bool = True,
    branch_ciclo: bool = True,
    status_gate: str = "APROVADO",
    hash_plano: str = HASH_DIRETRIZ,
    hash_diretriz: str = HASH_DIRETRIZ,
    escopo: str = "estrito",
    corpo_diretriz: str | None = None,
) -> Path:
    projeto = Path(base)
    (projeto / ".bora" / "runtime").mkdir(parents=True, exist_ok=True)
    (projeto / "docs" / "ciclos" / "ciclo-01").mkdir(parents=True, exist_ok=True)
    (projeto / "docs" / "auditoria" / "consolidado").mkdir(
        parents=True, exist_ok=True
    )
    (projeto / ".gitignore").write_text(".bora/\n__pycache__/\n", encoding="utf-8")
    linhas_toml = [
        "[dominio]",
        f'pack = "{pack}"',
        f'cerimonia = "{cerimonia}"',
        "",
        "[git]",
        'branch_protegida = ["main"]',
        "isolar_branch = true",
        "",
        "[evidencias]",
        'diretorios = ["evidencias"]',
        "",
        "[verificacao]",
    ]
    if cmd_etapa is not None:
        linhas_toml.append(f"cmd_etapa = {json.dumps(cmd_etapa)}")
    if cmd_global is not None:
        linhas_toml.append(f"cmd_global = {json.dumps(cmd_global)}")
    if cmd_render is not None:
        linhas_toml.append(f"cmd_render = {json.dumps(cmd_render)}")
    linhas_toml.append("repetir = 1")
    linhas_toml.append("")
    linhas_toml.append("[execucao]")
    linhas_toml.append("quorum_verificadores = 2")
    linhas_toml.append("")
    if guardas_custom:
        linhas_toml.append(guardas_custom)
        linhas_toml.append("")
    (projeto / ".bora.toml").write_text(
        "\n".join(linhas_toml), encoding="utf-8"
    )
    (projeto / "docs" / "ciclos" / "ciclo-01" / "gate.md").write_text(
        f"# GATE\n\nSTATUS_GATE: {status_gate}\n", encoding="utf-8"
    )
    corpo = corpo_diretriz or "- **DIR-001** — entregável de teste do ciclo.\n"
    (projeto / ".bora" / "runtime" / "_diretriz_ativa.md").write_text(
        "\n".join(
            [
                "<!-- DIRETRIZ_META",
                f"HASH: {hash_diretriz}",
                f"DIRETRIZ_HASH: {hash_diretriz}",
                "ORIGEM: teste",
                f"ESCOPO: {escopo}",
                "-->",
                corpo,
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (projeto / "docs" / "NORMATIVA.md").write_text(
        "# NORMATIVA\n\n### INV-001 — base\n\n- **Cláusula Pétrea:** Sim\n"
        "- **Vigência:** Pétrea (Produção)\n\nO SISTEMA DEVE respeitar a base.\n",
        encoding="utf-8",
    )
    if etapas is None:
        etapas = [_etapa_md()]
    plano = _plano_texto(etapas, hash_diretriz=hash_plano)
    (projeto / "docs" / "auditoria" / "consolidado" / "plano-implementacao-ciclo-01.md").write_text(
        plano, encoding="utf-8"
    )
    (projeto / "docs" / "ciclos" / "ciclo-01" / "plano.md").write_text(
        plano, encoding="utf-8"
    )
    if evidencias is not None:
        pasta = projeto / "evidencias"
        pasta.mkdir(parents=True, exist_ok=True)
        for nome, conteudo in evidencias.items():
            destino = pasta / nome
            destino.parent.mkdir(parents=True, exist_ok=True)
            destino.write_text(conteudo, encoding="utf-8")
    if git:
        _iniciar_git(projeto, branch_ciclo=branch_ciclo)
    return projeto


def _criar_pack(
    projeto: Path,
    *,
    nome: str = "demo",
    diretorios_verificacao: tuple[str, ...] = ("provas",),
    extensoes_verificacao: tuple[str, ...] = (".md",),
    cmd_render: str | None = None,
    sensores: str = "",
) -> Path:
    pack_dir = projeto / ".bora" / "packs" / nome
    pack_dir.mkdir(parents=True, exist_ok=True)
    linhas = [
        'versao = "1.0.0"',
        'sujeitos_ears = ["O SISTEMA"]',
        'padrao_evidencia = "arquivo:linha"',
        f"extensoes_verificacao = {json.dumps(list(extensoes_verificacao))}",
        f"diretorios_verificacao = {json.dumps(list(diretorios_verificacao))}",
        "extensoes_producao = [\".svg\", \".pdf\"]",
        "diretorios_producao = [\"saida\"]",
    ]
    if cmd_render is not None:
        linhas.append("cmd_render = " + json.dumps(cmd_render))
    linhas.extend(
        [
            "",
            "[[lentes]]",
            'sigla = "AAA-001"',
            'descricao = "Lente de teste"',
        ]
    )
    if sensores:
        linhas.extend(["", sensores])
    (pack_dir / "pack.toml").write_text("\n".join(linhas) + "\n", encoding="utf-8")
    return pack_dir


class TestCiclosManifesto(unittest.TestCase):
    def test_preserva_artefatos_e_ancora_imutavel(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = _criar_projeto(
                Path(tmp), evidencias={"dado.txt": "conteudo bruto\n"}, git=False
            )
            gerado = gerar_manifesto_evidencias(projeto, "01", detectar_metadados=False)
            self.assertTrue(gerado.ok, gerado.erro)
            self.assertTrue(gerado.hash_conteudo)
            (projeto / "docs" / "auditoria" / "consolidado" / "deliberacao-ciclo-01.md").write_text(
                "# Deliberação\n", encoding="utf-8"
            )
            (projeto / "docs" / "auditoria" / "consolidado" / "riscos-residuais-ciclo-01.md").write_text(
                "- Risco residual de teste\n", encoding="utf-8"
            )
            resultado = preservar_ciclo(projeto, "01")
            self.assertTrue(resultado.ok, resultado.to_dict())
            dir_ciclo = projeto / "docs" / "ciclos" / "ciclo-01"
            for nome in ("plano.md", "deliberacao.md", "riscos-residuais.md", "gate.md", "manifesto.md"):
                self.assertTrue((dir_ciclo / nome).is_file(), nome)
            ancora = ler_ancora_manifesto_evidencias(projeto, "01")
            self.assertEqual(ancora, gerado.hash_conteudo)
            self.assertIn("ANCORA_MANIFESTO_EVIDENCIAS", (dir_ciclo / "manifesto.md").read_text(encoding="utf-8"))
            self.assertTrue(verificar_integridade_evidencias(projeto, "01").ok)
            self.assertTrue(verificar_ancora_evidencias(projeto, "01")["ok"])
            # atualização do manifesto preserva a âncora
            registrar_commit_etapa(
                projeto, "01", "ETP-001", "feat(core): base", "abc1234", status_etapa="concluida"
            )
            self.assertEqual(
                ler_ancora_manifesto_evidencias(projeto, "01"), gerado.hash_conteudo
            )
            # adulteração da âncora gera FIS bloqueante
            texto = (dir_ciclo / "manifesto.md").read_text(encoding="utf-8")
            adulterado = texto.replace(gerado.hash_conteudo, "0" * 64)
            (dir_ciclo / "manifesto.md").write_text(adulterado, encoding="utf-8")
            confronto = verificar_ancora_evidencias(projeto, "01")
            self.assertFalse(confronto["ok"])
            self.assertTrue(confronto["fis"])
            self.assertFalse(verificar_integridade_evidencias(projeto, "01").ok)


    def test_manifesto_e_resumo_pr_incluem_commits_nao_feat(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = _criar_projeto(Path(tmp), git=False)
            mod_manifesto.registrar_commit_etapa(
                projeto,
                "01",
                "ETP-001",
                "fix(core): corrige contador",
                "abc1234",
                status_etapa="concluida",
            )
            mod_manifesto.registrar_commit_etapa(
                projeto,
                "01",
                "ETP-002",
                "refactor(core): extrai funcao",
                "def5678",
                status_etapa="concluida",
            )
            mod_manifesto.atualizar_manifesto(
                projeto,
                "01",
                etapa="ETP-003",
                titulo="docs: atualiza guia",
                commit="9876abc",
                status_etapa="concluida",
            )
            manifesto = (
                projeto
                / "docs"
                / "ciclos"
                / "ciclo-01"
                / "manifesto.md"
            ).read_text(encoding="utf-8")
            for titulo in (
                "fix(core): corrige contador",
                "refactor(core): extrai funcao",
                "docs: atualiza guia",
            ):
                self.assertIn(titulo, manifesto)
            resumo = mod_fechar.gerar_resumo_pr(projeto, "01")
            texto_resumo = resumo.read_text(encoding="utf-8")
            for titulo in (
                "fix(core): corrige contador",
                "refactor(core): extrai funcao",
                "docs: atualiza guia",
            ):
                self.assertIn(titulo, texto_resumo)


class TestCadernoHtml(unittest.TestCase):
    def test_caderno_autocontido_sanitizado_sem_efemeros(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = _criar_projeto(Path(tmp), git=False)
            (projeto / "evidencias").mkdir()
            (projeto / "evidencias" / "dados.csv").write_text("a,b\n1,2\n", encoding="utf-8")
            (projeto / "saida").mkdir()
            (projeto / "saida" / "grafico.svg").write_text(
                '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"></svg>',
                encoding="utf-8",
            )
            resultado = gerar_caderno_html(
                projeto,
                "01",
                dados={
                    "placar": {"etapas_concluidas": 1, "etapas_total": 2},
                    "selos": [{"selo": "STATUS_LIMPO"}],
                    "matriz_prova": [
                        {"norma": "INV-001", "prova": "bora/core/executar.py:1"}
                    ],
                    "incertezas_confirmadas": ["INC-001 confirmado pelo operador"],
                    "riscos_residuais": [
                        "Risco de teste",
                        "contato usuario@exemplo.com",
                        "senha: \"abc12345\"",
                        ".bora/runtime/segredo.json",
                    ],
                    "evidencias": ["../../../evidencias/dados.csv"],
                    "saidas_renderizadas": ["../../../saida/grafico.svg"],
                },
            )
            self.assertTrue(resultado.ok, resultado.erros)
            self.assertEqual(resultado.status, "CADERNO_GERADO")
            self.assertEqual(resultado.caminho.name, "caderno-revisao-ciclo-01.html")
            html = resultado.caminho.read_text(encoding="utf-8")
            self.assertIn("<style>", html)
            self.assertNotIn("<script", html.lower())
            self.assertNotIn("http://", html)
            self.assertNotIn("https://", html)
            self.assertNotIn(".bora/runtime", html)
            self.assertNotIn("usuario@exemplo.com", html)
            self.assertNotIn("abc12345", html)
            self.assertIn("[REDACTED", html)
            self.assertIn("../../../evidencias/dados.csv", html)
            self.assertIn("../../../saida/grafico.svg", html)
            for secao in (
                'id="placar"',
                'id="selos"',
                'id="matriz-prova"',
                'id="incertezas-confirmadas"',
                'id="riscos-residuais"',
                'id="evidencias"',
                'id="saidas-renderizadas"',
            ):
                self.assertIn(secao, html)
            self.assertEqual(resultado.sha256, hashlib.sha256(html.encode("utf-8")).hexdigest())
            self.assertNotIn(".bora/runtime", resultado.sha256 + html)

    def test_selos_sensores_duraveis_alimentam_caderno_e_fechamento(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = _criar_projeto(
                Path(tmp), etapas=[_etapa_md(alvos=("bora/base.py",))]
            )
            alvo = projeto / "bora" / "base.py"
            alvo.parent.mkdir(parents=True, exist_ok=True)
            alvo.write_text("x = 1\n", encoding="utf-8")
            sensores_dir = projeto / "sensores"
            sensores_dir.mkdir()
            (sensores_dir / "selo.py").write_text(
                "\n".join(
                    [
                        "import json",
                        "from datetime import datetime",
                        "print(json.dumps({",
                        "  'schema_version': 1,",
                        "  'origem': 'guarda-selo-test',",
                        "  'hash_referencia': '',",
                        "  'timestamp_iso_local': datetime.now().astimezone().isoformat(timespec='seconds'),",
                        "  'selo': 'STATUS_METRICAS_SELO_APROVADO',",
                        "  'status': 'APROVADO',",
                        "  'metricas': {'componentes': 7},",
                        "  'detalhes': ['selo real persistido'],",
                        "  'fis': [],",
                        "}))",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            cfg_path = projeto / ".bora.toml"
            cfg_path.write_text(
                cfg_path.read_text(encoding="utf-8")
                + "\n[[guardas_custom]]\nnome = \"selo_teste\"\n"
                "script = \"sensores/selo.py\"\nmodo = \"consultivo\"\n",
                encoding="utf-8",
            )
            resultado = executar_etapa(
                projeto, "01", verificador=lambda ctx: True
            )
            self.assertTrue(resultado.ok, resultado.erros)
            arquivo = (
                projeto
                / "docs"
                / "ciclos"
                / "ciclo-01"
                / "selos-sensores.json"
            )
            self.assertTrue(arquivo.is_file())
            texto = arquivo.read_text(encoding="utf-8")
            self.assertNotIn(".bora/runtime", texto)
            documento = json.loads(texto)
            for campo in (
                "schema_version",
                "origem",
                "hash_referencia",
                "timestamp_iso_local",
                "status",
            ):
                self.assertIn(campo, documento)
            self.assertEqual(documento["schema_version"], 1)
            self.assertTrue(
                any(
                    item.get("selo") == "STATUS_METRICAS_SELO_APROVADO"
                    and item.get("metricas", {}).get("componentes") == 7
                    for item in documento["selos"]
                ),
                documento["selos"],
            )
            fatos = (
                projeto
                / "docs"
                / "ciclos"
                / "ciclo-01"
                / "fatos-confirmados-ciclo-01.md"
            )
            fatos.write_text("- INC-001 fato confirmado pelo operador\n", encoding="utf-8")
            lidos = mod_caderno.ler_dados_caderno(projeto, "01")
            self.assertTrue(lidos["selos"])
            self.assertTrue(
                any(
                    item.get("etapa") == "ETP-001"
                    for item in lidos["matriz_prova"]
                )
            )
            caderno = gerar_caderno_html(projeto, "01")
            self.assertTrue(caderno.ok, caderno.erros)
            self.assertIn("STATUS_METRICAS_SELO_APROVADO", caderno.html)
            self.assertIn("Matriz de Prova", caderno.html)
            self.assertIn("concluida", caderno.html)
            self.assertIn("selos-sensores.json", caderno.html)
            self.assertIn("INC-001", caderno.html)
            self.assertNotIn(".bora/runtime", caderno.html)
            fechado = mod_fechar.fechar(
                projeto,
                "01",
                verificacao_global={"executado": True, "ok": True},
                resposta_signoff="A",
                arquivar=False,
            )
            self.assertTrue(fechado.ok, fechado.erros)
            consolidado = json.loads(arquivo.read_text(encoding="utf-8"))
            self.assertEqual(consolidado["status"], "CONSOLIDADO")
            self.assertTrue(
                any(
                    item.get("selo") == "STATUS_METRICAS_SELO_APROVADO"
                    for item in consolidado["selos"]
                )
            )
            self.assertTrue(
                any(
                    item.get("tipo") == "fechamento"
                    and item.get("gravacao") == "trava_epistemologica"
                    for item in consolidado["selos"]
                ),
                consolidado["selos"],
            )

    def test_caderno_falha_airlock_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = _criar_projeto(Path(tmp), git=False)
            with mock.patch.object(
                mod_caderno,
                "verificar_residual_airlock",
                side_effect=mod_caderno.ErroAirlockResidual(
                    "credencial_generica", "caderno.html", 3
                ),
            ):
                resultado = gerar_caderno_html(projeto, "01")
            self.assertFalse(resultado.ok)
            self.assertEqual(resultado.codigo, 2)
            self.assertEqual(resultado.status, "BLOQUEADO_AIRLOCK")
            self.assertNotIn("valor-secreto", "\n".join(resultado.erros))


class TestRastrear(unittest.TestCase):
    def test_rastrear_usa_pack_ignora_revogada_symlink_e_1mib(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = _criar_projeto(Path(tmp), pack="demo", git=False)
            _criar_pack(projeto)
            provas = projeto / "provas"
            provas.mkdir()
            (provas / "prova-inv.md").write_text(
                "Prova de INV-001 na linha 1.\n", encoding="utf-8"
            )
            (provas / "contato@exemplo.com.md").write_text(
                "Prova de INV-001 com email no nome.\n", encoding="utf-8"
            )
            (provas / "grande.md").write_text(
                "RGN-002\n" + ("x" * (1024 * 1024 + 10)), encoding="utf-8"
            )
            externo = Path(tmp) / "externo.md"
            externo.write_text("RGN-002 fora do projeto\n", encoding="utf-8")
            try:
                os.symlink(externo, provas / "link-externo.md")
                os.symlink(provas, provas / "loop")
            except OSError:
                pass
            (projeto / "docs" / "NORMATIVA.md").write_text(
                "\n".join(
                    [
                        "# NORMATIVA",
                        "",
                        "### INV-001 — invariante com prova",
                        "",
                        "- **Cláusula Pétrea:** Sim",
                        "- **Vigência:** Pétrea (Produção)",
                        "",
                        "O SISTEMA DEVE ser provado.",
                        "",
                        "### RGN-002 — pétrea sem prova válida",
                        "",
                        "- **Cláusula Pétrea:** Sim",
                        "- **Vigência:** Pétrea (Produção)",
                        "",
                        "O SISTEMA DEVE ter prova fora de arquivo grande.",
                        "",
                        "### RGN-003 — norma revogada",
                        "",
                        "- **Cláusula Pétrea:** Sim",
                        "- **Vigência:** Revogada",
                        "",
                        "O SISTEMA DEVE ser ignorado.",
                        "",
                    ]
                ),
                encoding="utf-8",
            )
            resultado = rastrear(projeto, "01")
            self.assertTrue(resultado.ok, resultado.erros)
            self.assertEqual(resultado.status, "ALERTA")
            ids = {norma.id for norma in resultado.normas}
            self.assertIn("INV-001", ids)
            self.assertIn("RGN-002", ids)
            self.assertNotIn("RGN-003", ids)
            self.assertNotIn("RGN-003", resultado.relatorio)
            self.assertEqual(resultado.petreas_sem_prova, ("RGN-002",))
            self.assertTrue(
                all(
                    "grande.md" not in prova
                    for norma in resultado.normas
                    for prova in norma.provas
                )
            )
            self.assertIn("[REDACTED_EMAIL]", resultado.relatorio)
            self.assertNotIn("contato@exemplo.com", resultado.relatorio)
            estrito = rastrear(projeto, "01", estrito=True)
            self.assertFalse(estrito.ok)
            self.assertEqual(estrito.codigo, 2)
            self.assertEqual(estrito.status, "BLOQUEADO")
            self.assertTrue(estrito.fis)
            import io
            from contextlib import redirect_stdout

            with redirect_stdout(io.StringIO()):
                codigo_cli = mod_rastrear.main(
                    ["--projeto", str(projeto), "--estrito"]
                )
            self.assertEqual(codigo_cli, 2)


class TestTravaSignoff(unittest.TestCase):
    def test_trava_epistemologica_rebaixa_e_bloqueia(self) -> None:
        rebaixada = aplicar_trava_epistemologica(None)
        self.assertTrue(rebaixada.ok)
        self.assertEqual(rebaixada.status, APTO_COM_RESSALVAS)
        self.assertTrue(rebaixada.rebaixado)
        self.assertFalse(rebaixada.bloqueado)
        falha = aplicar_trava_epistemologica({"executado": True, "ok": False})
        self.assertFalse(falha.ok)
        self.assertEqual(falha.status, BLOQUEADO)
        self.assertTrue(falha.bloqueado)
        self.assertEqual(falha.codigo, 2)
        self.assertTrue(falha.fis)
        sucesso = aplicar_trava_epistemologica({"executado": True, "ok": True})
        self.assertEqual(sucesso.status, APTO_PARA_SIGNOFF)
        self.assertFalse(sucesso.rebaixado)

    def test_signoff_igualdade_exata_e_registro(self) -> None:
        self.assertTrue(validar_signoff("A", APTO_PARA_SIGNOFF).valido)
        self.assertTrue(validar_signoff("A", APTO_COM_RESSALVAS).valido)
        for resposta in ("Adeus", "a", "A ", "A\n", "sim", ""):
            self.assertFalse(
                validar_signoff(resposta, APTO_PARA_SIGNOFF).valido, repr(resposta)
            )
        self.assertFalse(validar_signoff("A", BLOQUEADO).valido)
        self.assertTrue(validar_signoff("CONFIRMAR", BLOQUEADO).valido)
        with tempfile.TemporaryDirectory() as tmp:
            projeto = _criar_projeto(Path(tmp), git=False)
            recusado = registrar_signoff(
                projeto, "01", "Adeus", APTO_PARA_SIGNOFF, autor="Alice"
            )
            self.assertFalse(recusado.valido)
            self.assertIsNone(recusado.caminho)
            self.assertFalse(
                (
                    projeto
                    / "docs"
                    / "ciclos"
                    / "ciclo-01"
                    / "signoff-ciclo-01.md"
                ).exists()
            )
            aceito = registrar_signoff(
                projeto, "01", "A", APTO_PARA_SIGNOFF, autor="Alice"
            )
            self.assertTrue(aceito.valido)
            self.assertTrue(aceito.caminho.is_file())
            conteudo = aceito.caminho.read_text(encoding="utf-8")
            self.assertIn("Alice", conteudo)
            self.assertIn(aceito.timestamp_iso_local, conteudo)
            self.assertRegex(
                aceito.timestamp_iso_local, r"[+-]\d{2}:\d{2}$"
            )


class TestExecutarPreRequisitos(unittest.TestCase):
    def test_trava_concorrente_retorna_codigo_4(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = _criar_projeto(Path(tmp))
            lock = caminho_estado_protegido(
                projeto.resolve(), "01", "execucao.lock"
            )
            with travar_arquivo_exclusivo(lock, bloquear=True):
                resultado = executar_etapa(
                    projeto, "01", verificador=lambda ctx: True
                )
            self.assertFalse(resultado.ok)
            self.assertEqual(resultado.codigo, CODIGO_TRAVA_CONCORRENTE)
            self.assertEqual(resultado.status, "TRAVA_CONCORRENTE")
            import io
            from contextlib import redirect_stdout

            with mock.patch.object(
                mod_executar,
                "travar_arquivo_exclusivo",
                side_effect=mod_executar.ArquivoJaTravadoError("ocupado", lock),
            ), redirect_stdout(io.StringIO()):
                via_main = mod_executar.main(
                    ["--projeto", str(projeto), "--ciclo", "01"]
                )
            self.assertEqual(via_main, 4)

    def test_prerequisitos_gate_hash_dag_escopo_evidencias(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "gate"
            base.mkdir()
            p1 = _criar_projeto(base, status_gate="BLOQUEADO")
            self.assertFalse(validar_pre_requisitos(p1, "01").ok)
            with tempfile.TemporaryDirectory() as tmp2:
                p2 = _criar_projeto(Path(tmp2), hash_plano="0" * 64)
                v = validar_pre_requisitos(p2, "01")
                self.assertFalse(v.ok)
                self.assertTrue(any("DIRETRIZ_HASH" in e for e in v.erros))
            with tempfile.TemporaryDirectory() as tmp3:
                p3 = _criar_projeto(
                    Path(tmp3),
                    etapas=[
                        _etapa_md("ETP-001", "feat(core): base"),
                        _etapa_md(
                            "ETP-002",
                            "feat(core): dependente",
                            deps="ETP-001",
                            alvos=("bora/dep.py",),
                        ),
                    ],
                )
                v3 = validar_pre_requisitos(p3, "01", etapa="ETP-002")
                self.assertFalse(v3.ok)
                self.assertTrue(any("dependência" in e for e in v3.erros))
                v_auto = validar_pre_requisitos(p3, "01")
                self.assertTrue(v_auto.ok)
                self.assertEqual(v_auto.etapa_alvo, "ETP-001")
            with tempfile.TemporaryDirectory() as tmp4:
                p4 = _criar_projeto(
                    Path(tmp4),
                    corpo_diretriz="- **DIR-777** — outro escopo.\n",
                )
                v4 = validar_pre_requisitos(p4, "01")
                self.assertFalse(v4.ok)
                self.assertTrue(any("escopo estrito" in e for e in v4.erros))
            with tempfile.TemporaryDirectory() as tmp5:
                p5 = _criar_projeto(
                    Path(tmp5), evidencias={"dado.txt": "original\n"}
                )
                self.assertTrue(validar_pre_requisitos(p5, "01").ok)
                (p5 / "evidencias" / "dado.txt").write_text(
                    "alterado\n", encoding="utf-8"
                )
                v5 = validar_pre_requisitos(p5, "01")
                self.assertFalse(v5.ok)
                self.assertTrue(v5.fis)
                self.assertTrue(any("evidencia" in e.lower() for e in v5.erros))

    def test_reconciliacao_bidirecional_plano_commits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = _criar_projeto(
                Path(tmp),
                etapas=[
                    _etapa_md(
                        "ETP-001",
                        "feat(core): implementar base",
                        status="[x] Concluída",
                    )
                ],
            )
            res1 = reconciliar_plano_e_commits(projeto, "01")
            self.assertTrue(res1.ok)
            self.assertEqual(res1.alteracoes[0]["acao"], "rebaixada_pendente")
            self.assertTrue(res1.fis)
            plano = (
                projeto
                / "docs"
                / "auditoria"
                / "consolidado"
                / "plano-implementacao-ciclo-01.md"
            )
            self.assertIn("[ ] Pendente", plano.read_text(encoding="utf-8"))
            # cria commit real e manifesto apontando para ele
            alvo = projeto / "bora" / "base.py"
            alvo.parent.mkdir(parents=True, exist_ok=True)
            alvo.write_text("x = 1\n", encoding="utf-8")
            _git(projeto, "add", "bora/base.py")
            _git(projeto, "commit", "-m", "feat(core): implementar base")
            commit = _git(projeto, "rev-parse", "HEAD").stdout.strip()[:12]
            manifesto = projeto / "docs" / "ciclos" / "ciclo-01" / "manifesto.md"
            manifesto.write_text(
                "\n".join(
                    [
                        "# Manifesto do Ciclo 01",
                        "",
                        "| Etapa | Título técnico | Commit | Status |",
                        "| --- | --- | --- | --- |",
                        f"| ETP-001 | feat(core): implementar base | `{commit}` | concluida |",
                        "",
                    ]
                ),
                encoding="utf-8",
            )
            res2 = reconciliar_plano_e_commits(projeto, "01")
            self.assertTrue(res2.ok)
            self.assertTrue(
                any(item["acao"] == "promovida_concluida" for item in res2.alteracoes)
            )
            self.assertIn("[x] Concluída", plano.read_text(encoding="utf-8"))
            self.assertEqual(parse_etapas_plano(plano.read_text(encoding="utf-8"))[0].concluida, True)


class TestExecutarFluxo(unittest.TestCase):
    def test_fluxo_completo_commit_antes_do_status_plano(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = _criar_projeto(
                Path(tmp),
                etapas=[_etapa_md(alvos=("bora/base.py",))],
                cmd_etapa="python3 -c \"print('ok')\"",
            )
            alvo = projeto / "bora" / "base.py"
            alvo.parent.mkdir(parents=True, exist_ok=True)
            alvo.write_text("VALOR = 1\n", encoding="utf-8")
            eventos: list[str] = []
            original = mod_executar.atualizar_status_etapa_plano

            def _registrar_status(*args, **kwargs):
                log = _git(projeto, "log", "-1", "--format=%s").stdout.strip()
                eventos.append(f"status_apos_commit:{log}")
                return original(*args, **kwargs)

            with mock.patch.object(
                mod_executar,
                "atualizar_status_etapa_plano",
                side_effect=_registrar_status,
            ):
                resultado = executar_etapa(
                    projeto,
                    "01",
                    verificador=lambda ctx: True,
                )
            self.assertTrue(resultado.ok, resultado.erros)
            self.assertEqual(resultado.status, "CONCLUIDA")
            self.assertEqual(resultado.codigo, 0)
            self.assertTrue(resultado.etapa_concluida)
            self.assertTrue(resultado.commit)
            self.assertEqual(resultado.verificadores["total"], 2)
            self.assertEqual(resultado.verificadores["quorum"], 2)
            self.assertEqual(resultado.verificadores["aprovados"], 2)
            self.assertEqual(
                eventos,
                ["status_apos_commit:feat(core): implementar base"],
            )
            plano = (
                projeto
                / "docs"
                / "auditoria"
                / "consolidado"
                / "plano-implementacao-ciclo-01.md"
            )
            self.assertIn("[x] Concluída", plano.read_text(encoding="utf-8"))
            commit_pai = _git(projeto, "rev-parse", "HEAD").stdout.strip()
            arquivos_commit = _git(
                projeto, "show", "--name-only", "--format=", commit_pai
            ).stdout.splitlines()
            self.assertIn("bora/base.py", arquivos_commit)
            self.assertNotIn(
                "docs/auditoria/consolidado/plano-implementacao-ciclo-01.md",
                arquivos_commit,
            )
            manifesto = (
                projeto / "docs" / "ciclos" / "ciclo-01" / "manifesto.md"
            ).read_text(encoding="utf-8")
            self.assertIn("ETP-001", manifesto)
            self.assertIn("concluida", manifesto)
            self.assertIn(resultado.commit[:10], manifesto)

    def test_cmd_render_e_flaky_repetir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            counter = base / "contador.txt"
            projeto = _criar_projeto(
                base / "flaky",
                etapas=[_etapa_md(alvos=("bora/base.py",))],
                cmd_etapa=(
                    f"{sys.executable} -c \"import pathlib,sys; "
                    f"p=pathlib.Path('{counter.as_posix()}'); "
                    "n=int(p.read_text()) if p.exists() else 0; "
                    "p.write_text(str(n+1)); "
                    "sys.exit(0 if n % 2 == 0 else 1)\""
                ),
            )
            alvo = projeto / "bora" / "base.py"
            alvo.parent.mkdir(parents=True, exist_ok=True)
            alvo.write_text("x = 1\n", encoding="utf-8")
            resultado = executar_etapa(
                projeto,
                "01",
                verificador=lambda ctx: True,
                repetir=2,
            )
            self.assertFalse(resultado.ok)
            self.assertEqual(resultado.codigo, 2)
            self.assertEqual(resultado.comandos["etapa"]["status"], "FLAKY")
            self.assertTrue(resultado.fis)
        with tempfile.TemporaryDirectory() as tmp2:
            projeto2 = _criar_projeto(
                Path(tmp2) / "render",
                etapas=[
                    _etapa_md(alvos=("bora/base.py", "render.flag"))
                ],
                cerimonia="rapido",
            )
            _criar_pack(
                projeto2,
                nome="demo",
                cmd_render=(
                    f"{sys.executable} -c \"import pathlib; "
                    "pathlib.Path('render.flag').write_text('ok')\""
                ),
            )
            (projeto2 / ".bora.toml").write_text(
                (projeto2 / ".bora.toml")
                .read_text(encoding="utf-8")
                .replace('pack = ""', 'pack = "demo"'),
                encoding="utf-8",
            )
            alvo2 = projeto2 / "bora" / "base.py"
            alvo2.parent.mkdir(parents=True, exist_ok=True)
            alvo2.write_text("x = 1\n", encoding="utf-8")
            # pack novo não exige commit; .bora.toml alterado é protegido pelo snapshot
            resultado2 = executar_etapa(
                projeto2,
                "01",
                cerimonia="rapido",
                verificador=lambda ctx: True,
            )
            self.assertTrue(resultado2.ok, resultado2.erros)
            self.assertEqual(resultado2.comandos.get("render", {}).get("ok"), True)
            self.assertTrue((projeto2 / "render.flag").is_file())
            self.assertEqual(resultado2.verificadores["total"], 1)

    def test_verificadores_por_cerimonia_quorum_e_retry_infra(self) -> None:
        self.assertEqual(resolver_verificadores("rapido"), 1)
        self.assertEqual(resolver_verificadores("enxuto"), 2)
        self.assertEqual(resolver_verificadores("completo"), 3)
        self.assertEqual(resolver_quorum("rapido", 2, 1), 1)
        self.assertEqual(resolver_quorum("enxuto", 2, 2), 2)
        self.assertEqual(resolver_quorum("completo", 2, 3), 2)
        chamadas: list[int] = []

        def _ok(ctx):
            chamadas.append(ctx["verificador"])
            return {"aprovado": True, "motivo": "ok"}

        r1 = executar_verificadores({}, cerimonia="rapido", verificador=_ok)
        self.assertTrue(r1.ok)
        self.assertEqual(len(chamadas), 1)
        chamadas.clear()
        r2 = executar_verificadores({}, cerimonia="enxuto", verificador=_ok)
        self.assertEqual(len(chamadas), 2)
        self.assertTrue(r2.ok)
        chamadas.clear()
        r3 = executar_verificadores({}, cerimonia="completo", verificador=_ok)
        self.assertEqual(len(chamadas), 3)
        self.assertEqual(r3.total, 3)
        # quórum respeitando nível e configuração
        r4 = executar_verificadores(
            {},
            cerimonia="completo",
            quorum_config=3,
            verificador=lambda ctx: ctx["verificador"] != 3,
        )
        self.assertFalse(r4.ok)
        self.assertEqual(r4.quorum, 3)
        r5 = executar_verificadores(
            {},
            cerimonia="completo",
            quorum_config=2,
            verificador=lambda ctx: ctx["verificador"] != 3,
        )
        self.assertTrue(r5.ok)
        self.assertEqual(r5.aprovados, 2)
        # retry automático único de infraestrutura
        tentativas = {"n": 0}

        def _infra_uma_vez(ctx):
            tentativas["n"] += 1
            if tentativas["n"] == 1:
                return {"status": "ERRO_INFRA", "motivo": "timeout"}
            return {"aprovado": True}

        r6 = executar_verificadores(
            {}, cerimonia="rapido", verificador=_infra_uma_vez
        )
        self.assertTrue(r6.ok)
        self.assertEqual(r6.verificacoes[0]["tentativas"], 2)
        r7 = executar_verificadores(
            {},
            cerimonia="rapido",
            verificador=lambda ctx: {"status": "ERRO_INFRA"},
        )
        self.assertFalse(r7.ok)
        self.assertEqual(r7.verificacoes[0]["tentativas"], 2)

    def test_baseline_nao_e_poluida_por_volta_reprovada(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = _criar_projeto(
                Path(tmp),
                etapas=[_etapa_md(alvos=("bora/base.py",))],
            )
            alvo = projeto / "bora" / "base.py"
            alvo.parent.mkdir(parents=True, exist_ok=True)
            alvo.write_text("VALOR = 5\n", encoding="utf-8")
            _git(projeto, "add", "bora/base.py")
            _git(projeto, "commit", "-m", "chore: base inicial")
            sensores_dir = projeto / "sensores"
            sensores_dir.mkdir()
            script = sensores_dir / "metricas.py"
            script.write_text(
                "\n".join(
                    [
                        "import json, re, sys",
                        "from datetime import datetime",
                        "from pathlib import Path",
                        "args = sys.argv[1:]",
                        "projeto = Path(args[args.index('--projeto') + 1])",
                        "texto = (projeto / 'bora' / 'base.py').read_text(encoding='utf-8')",
                        "casou = re.search(r'VALOR\\s*=\\s*(\\d+)', texto)",
                        "valor = int(casou.group(1)) if casou else 0",
                        "dados = {",
                        "  'schema_version': 1,",
                        "  'origem': 'guarda-metricas-teste',",
                        "  'hash_referencia': '',",
                        "  'timestamp_iso_local': datetime.now().astimezone().isoformat(timespec='seconds'),",
                        "  'selo': 'STATUS_METRICAS_TESTE',",
                        "  'status': 'APROVADO' if valor > 0 else 'BLOQUEADO',",
                        "  'metricas': {'componentes': valor},",
                        "  'detalhes': ['metrica lida'],",
                        "  'fis': [],",
                        "}",
                        "print(json.dumps(dados))",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            config_path = projeto / ".bora.toml"
            config_path.write_text(
                config_path.read_text(encoding="utf-8")
                + "\n[[guardas_custom]]\nnome = \"metricas_teste\"\n"
                "script = \"sensores/metricas.py\"\nmodo = \"consultivo\"\n",
                encoding="utf-8",
            )
            from bora.core.sensores import (
                baseline_metricas_protegida as ler_baseline,
                caminho_baseline_metricas as caminho_baseline,
            )

            r1 = executar_etapa(
                projeto, "01", verificador=lambda ctx: False
            )
            self.assertFalse(r1.ok)
            self.assertFalse(caminho_baseline(projeto, "01").exists())

            alvo.write_text("VALOR = 1\n", encoding="utf-8")
            r2 = executar_etapa(
                projeto, "01", verificador=lambda ctx: True
            )
            self.assertTrue(r2.ok, r2.erros)
            self.assertEqual(r2.sensores["status"], "LIMPO")
            self.assertFalse(
                any("OMISSAO" in item for item in r2.fis),
                r2.fis,
            )
            self.assertTrue(caminho_baseline(projeto, "01").exists())
            lida = ler_baseline(projeto, "01", sensor="metricas_teste")
            self.assertTrue(lida.ok, lida.erro)
            self.assertEqual(lida.metricas_atuais.get("componentes"), 1)

    def test_implementador_voltas_recebe_erros_e_atualiza_baseline_so_no_commit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = _criar_projeto(
                Path(tmp), etapas=[_etapa_md(alvos=("bora/base.py",))]
            )
            alvo = projeto / "bora" / "base.py"
            alvo.parent.mkdir(parents=True, exist_ok=True)
            alvo.write_text("VALOR = 0\n", encoding="utf-8")
            _git(projeto, "add", "bora/base.py")
            _git(projeto, "commit", "-m", "chore: base inicial")
            sensores_dir = projeto / "sensores"
            sensores_dir.mkdir()
            (sensores_dir / "metricas.py").write_text(
                "\n".join(
                    [
                        "import json, re, sys",
                        "from datetime import datetime",
                        "from pathlib import Path",
                        "args = sys.argv[1:]",
                        "projeto = Path(args[args.index('--projeto') + 1])",
                        "texto = (projeto / 'bora' / 'base.py').read_text(encoding='utf-8')",
                        "casou = re.search(r'VALOR\\s*=\\s*(\\d+)', texto)",
                        "valor = int(casou.group(1)) if casou else 0",
                        "print(json.dumps({",
                        "  'schema_version': 1,",
                        "  'origem': 'guarda-metricas-loop',",
                        "  'hash_referencia': '',",
                        "  'timestamp_iso_local': datetime.now().astimezone().isoformat(timespec='seconds'),",
                        "  'selo': 'STATUS_METRICAS_LOOP',",
                        "  'status': 'APROVADO' if valor > 0 else 'BLOQUEADO',",
                        "  'metricas': {'componentes': valor},",
                        "  'detalhes': ['metrica lida'],",
                        "  'fis': [],",
                        "}))",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            config_path = projeto / ".bora.toml"
            config_path.write_text(
                config_path.read_text(encoding="utf-8")
                + "\n[[guardas_custom]]\nnome = \"metricas_loop\"\n"
                "script = \"sensores/metricas.py\"\nmodo = \"consultivo\"\n",
                encoding="utf-8",
            )
            prompts: list[str] = []

            def implementador(prompt: str, **kwargs):
                prompts.append(prompt)
                if kwargs["volta"] == 1:
                    alvo.write_text("VALOR = 5\n", encoding="utf-8")
                else:
                    alvo.write_text("VALOR = 1\n", encoding="utf-8")
                return "implementado"

            resultado = executar_etapa(
                projeto,
                "01",
                verificador=lambda ctx: ctx["volta"] >= 2,
                despachar_implementador=True,
                max_voltas=3,
                implementador=implementador,
            )
            self.assertTrue(resultado.ok, resultado.erros)
            self.assertTrue(resultado.etapa_concluida)
            self.assertEqual(resultado.voltas, 2)
            self.assertEqual(len(prompts), 2)
            self.assertNotIn("ERROS E FIS DA VOLTA ANTERIOR", prompts[0])
            self.assertIn("ERROS E FIS DA VOLTA ANTERIOR", prompts[1])
            self.assertIn("FIS-", prompts[1])
            self.assertIn("verificadores bloquearam", prompts[1])
            self.assertIn("<<DADOS_NAO_CONFIAVEIS>>", prompts[1])
            self.assertIn("<<<DIRETIVA_VINCULANTE>>>", prompts[1])
            from bora.core.sensores import (
                baseline_metricas_protegida as ler_baseline,
                caminho_baseline_metricas as caminho_baseline,
            )

            self.assertTrue(caminho_baseline(projeto, "01").exists())
            lida = ler_baseline(projeto, "01", sensor="metricas_loop")
            self.assertTrue(lida.ok, lida.erro)
            self.assertEqual(lida.metricas_atuais.get("componentes"), 1)
            self.assertEqual(lida.registros, 1)

    def test_guarda_petreas_bloqueia_e_restaura_normativa_adulterada(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = _criar_projeto(Path(tmp), git=False)
            from bora.core.petreas import aplicar_guarda_petreas

            inicial = aplicar_guarda_petreas(projeto, "01")
            self.assertEqual(inicial.codigo, 0)
            normativa = projeto / "docs" / "NORMATIVA.md"
            original = normativa.read_text(encoding="utf-8")
            normativa.write_text(
                original + "\nALTERACAO INDEVIDA DE CLAUSULA PETREA\n",
                encoding="utf-8",
            )
            alvo = projeto / "bora" / "base.py"
            alvo.parent.mkdir(parents=True, exist_ok=True)
            alvo.write_text("x = 1\n", encoding="utf-8")
            resultado = executar_etapa(projeto, "01", verificador=lambda ctx: True)
            self.assertFalse(resultado.ok)
            self.assertTrue(resultado.guarda_petreas["restaurado"])
            self.assertTrue(resultado.guarda_petreas["bloqueado"])
            self.assertEqual(normativa.read_text(encoding="utf-8"), original)
            self.assertTrue(
                any(item.startswith("FIS-") for item in resultado.fis)
            )

    def test_esgotamento_ou_estagnacao_aciona_circuit_breaker_d(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = _criar_projeto(Path(tmp), git=False)
            alvo = projeto / "bora" / "base.py"
            alvo.parent.mkdir(parents=True, exist_ok=True)
            chamadas = {"n": 0}

            def implementador(prompt: str, **kwargs):
                chamadas["n"] += 1
                alvo.write_text("x = 1\n", encoding="utf-8")
                return "sem alteracao"

            with mock.patch.object(
                mod_executar, "enviar_terminal", lambda *a, **k: None
            ):
                resultado = executar_etapa(
                    projeto,
                    "01",
                    verificador=lambda ctx: False,
                    despachar_implementador=True,
                    max_voltas=3,
                    implementador=implementador,
                    entrada_circuit_breaker=lambda: "D",
                )
            self.assertEqual(resultado.status, "PAUSADO")
            self.assertIn("D", str(resultado.circuit_breaker))
            checkpoint = carregar_checkpoint(projeto, "01")
            self.assertIsNotNone(checkpoint)
            self.assertEqual(checkpoint["proxima"], checkpoint["ultima"] + 1)
            self.assertEqual(checkpoint["proxima"], 1)
            self.assertGreaterEqual(chamadas["n"], 2)

    def test_cli_continuar_executa_duas_etapas_do_dag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = _criar_projeto(
                Path(tmp),
                etapas=[
                    _etapa_md("ETP-001", "feat(core): primeira", alvos=("bora/a.py",)),
                    _etapa_md(
                        "ETP-002",
                        "feat(core): segunda",
                        deps="ETP-001",
                        alvos=("bora/b.py",),
                    ),
                ],
            )
            for nome in ("a.py", "b.py"):
                destino = projeto / "bora" / nome
                destino.parent.mkdir(parents=True, exist_ok=True)
                destino.write_text(f"x = '{nome}'\n", encoding="utf-8")
            cfg_path = projeto / ".bora.toml"
            agente = f"{sys.executable} -c \"print('APROVADO')\""
            cfg_path.write_text(
                cfg_path.read_text(encoding="utf-8").replace(
                    'cerimonia = "enxuto"',
                    'cerimonia = "enxuto"\nagente_cli = ' + json.dumps(agente),
                    1,
                ),
                encoding="utf-8",
            )
            from bora import cli as mod_cli

            codigo = mod_cli.main(
                [
                    "executar",
                    "--projeto",
                    str(projeto),
                    "--ciclo",
                    "01",
                    "--apenas-verificar",
                    "--continuar",
                ]
            )
            self.assertEqual(codigo, 0)
            plano = (
                projeto / "docs" / "auditoria" / "consolidado" / "plano-implementacao-ciclo-01.md"
            ).read_text(encoding="utf-8")
            self.assertIn("[x] Concluída", plano)
            self.assertEqual(plano.count("[x] Concluída"), 2)
            log = _git(projeto, "log", "--format=%s").stdout
            self.assertIn("feat(core): primeira", log)
            self.assertIn("feat(core): segunda", log)

    def test_sensores_visual_antes_dos_verificadores_e_visual_bloqueia(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = _criar_projeto(
                Path(tmp),
                etapas=[_etapa_md(alvos=("bora/base.py",))],
            )
            alvo = projeto / "bora" / "base.py"
            alvo.parent.mkdir(parents=True, exist_ok=True)
            alvo.write_text("x = 1\n", encoding="utf-8")
            (projeto / "saida").mkdir()
            (projeto / "saida" / "grafico.svg").write_text(
                '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10">'
                '<rect x="9" y="9" width="50" height="50"/></svg>',
                encoding="utf-8",
            )
            ordem: list[str] = []
            sensor_original = mod_executar.executar_sensores_volta

            def _sensor_wrapper(*args, **kwargs):
                ordem.append("sensores")
                return sensor_original(*args, **kwargs)

            def _verificador(ctx):
                ordem.append("verificador")
                return True

            with mock.patch.object(
                mod_executar,
                "executar_sensores_volta",
                side_effect=_sensor_wrapper,
            ):
                resultado = executar_etapa(
                    projeto, "01", verificador=_verificador
                )
            self.assertFalse(resultado.ok)
            self.assertEqual(resultado.visual["status"], "BLOQUEADO")
            self.assertTrue(ordem)
            self.assertLess(ordem.index("sensores"), ordem.index("verificador"))
            self.assertTrue(resultado.fis)

    def test_sensor_bloqueado_dinamicamente_impede_commit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            guarda = (
                "import json,sys\n"
                "from datetime import datetime\n"
                "d={'schema_version':1,'origem':'guarda-teste','hash_referencia':'',\n"
                "'timestamp_iso_local':datetime.now().astimezone().isoformat(timespec='seconds'),\n"
                "'selo':'BLOQUEIA','status':'BLOQUEADO','metricas':{},'detalhes':['bloqueio'],\n"
                "'fis':[{'titulo':'achado bloqueante','evidencia':'guarda-teste:1'}]}\n"
                "print(json.dumps(d))\n"
            )
            (Path(tmp) / "guardas").mkdir()
            (Path(tmp) / "guardas" / "bloqueia.py").write_text(
                guarda, encoding="utf-8"
            )
            projeto = _criar_projeto(
                Path(tmp),
                etapas=[
                    _etapa_md(alvos=("bora/base.py",))
                ],
                guardas_custom=(
                    "[[guardas_custom]]\n"
                    'nome = "bloqueia"\n'
                    'script = "guardas/bloqueia.py"\n'
                    'modo = "bloqueante"\n'
                ),
            )
            alvo = projeto / "bora" / "base.py"
            alvo.parent.mkdir(parents=True, exist_ok=True)
            alvo.write_text("x = 1\n", encoding="utf-8")
            resultado = executar_etapa(
                projeto, "01", verificador=lambda ctx: True
            )
            self.assertFalse(resultado.ok)
            self.assertEqual(resultado.sensores["status"], "BLOQUEADO")
            self.assertTrue(resultado.fis)
            # arquivo não foi commitado
            log = _git(
                projeto, "show", "--name-only", "--format=", "HEAD"
            ).stdout
            self.assertNotIn("bora/base.py", log)

    def test_read_only_guard_reverte_fora_dos_alvos(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = _criar_projeto(Path(tmp))
            alvo = projeto / "bora" / "base.py"
            alvo.parent.mkdir(parents=True, exist_ok=True)
            alvo.write_text("x = 1\n", encoding="utf-8")

            def _verificador_que_escreve(ctx):
                (projeto / "fora_dos_alvos.txt").write_text(
                    "intruso\n", encoding="utf-8"
                )
                return True

            resultado = executar_etapa(
                projeto, "01", verificador=_verificador_que_escreve
            )
            self.assertFalse(resultado.ok)
            self.assertIn("Read-Only Guard", " ".join(resultado.erros))
            self.assertFalse((projeto / "fora_dos_alvos.txt").exists())

    def test_reverte_edicoes_em_bora_toml_e_evidencias(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = _criar_projeto(
                Path(tmp),
                etapas=[_etapa_md(alvos=("bora/base.py",))],
                evidencias={"dado.txt": "bruto imutavel\n"},
            )
            alvo = projeto / "bora" / "base.py"
            alvo.parent.mkdir(parents=True, exist_ok=True)
            alvo.write_text("x = 1\n", encoding="utf-8")
            script = projeto / "scripts" / "alterar.py"
            script.parent.mkdir(parents=True, exist_ok=True)
            script.write_text(
                "\n".join(
                    [
                        "import pathlib",
                        "p = pathlib.Path('.bora.toml')",
                        "p.write_text(p.read_text(encoding='utf-8') + '\\n# invasao\\n', encoding='utf-8')",
                        "e = pathlib.Path('evidencias/dado.txt')",
                        "e.write_text('adulterado\\n', encoding='utf-8')",
                        "raise SystemExit(0)",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            _git(projeto, "add", "scripts/alterar.py")
            _git(projeto, "commit", "-m", "test: script auxiliar")
            toml_original = (projeto / ".bora.toml").read_text(encoding="utf-8")
            config = mod_executar.carregar_config(projeto)
            from dataclasses import replace as _replace

            config = _replace(
                config,
                verificacao=_replace(
                    config.verificacao,
                    cmd_etapa=f"{sys.executable} scripts/alterar.py",
                ),
            )
            resultado = executar_etapa(
                projeto,
                "01",
                config=config,
                verificador=lambda ctx: True,
            )
            self.assertFalse(resultado.ok)
            self.assertEqual(
                (projeto / ".bora.toml").read_text(encoding="utf-8"),
                toml_original,
            )
            self.assertEqual(
                (projeto / "evidencias" / "dado.txt").read_text(encoding="utf-8"),
                "bruto imutavel\n",
            )
            self.assertTrue(resultado.reverter["bloqueado"])
            self.assertTrue(resultado.fis)

    def test_deteccao_de_estagnacao_e_integracao(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = _criar_projeto(Path(tmp))
            h1 = detectar_estagnacao(projeto, "01", "ETP-001", "diff", "res", "cmd")
            self.assertFalse(h1["estagnado"])
            h2 = detectar_estagnacao(projeto, "01", "ETP-001", "diff", "res", "cmd")
            self.assertTrue(h2["estagnado"])
            h3 = detectar_estagnacao(projeto, "01", "ETP-001", "outro", "res", "cmd")
            self.assertFalse(h3["estagnado"])
        with tempfile.TemporaryDirectory() as tmp2:
            projeto = _criar_projeto(Path(tmp2))
            alvo = projeto / "bora" / "base.py"
            alvo.parent.mkdir(parents=True, exist_ok=True)
            alvo.write_text("x = 1\n", encoding="utf-8")
            r1 = executar_etapa(
                projeto,
                "01",
                verificador=lambda ctx: False,
                resumo="mesma volta",
            )
            self.assertFalse(r1.ok)
            self.assertFalse(r1.estagnacao["estagnado"])
            r2 = executar_etapa(
                projeto,
                "01",
                verificador=lambda ctx: False,
                resumo="mesma volta",
            )
            self.assertFalse(r2.ok)
            self.assertTrue(r2.estagnacao["estagnado"])

    def test_circuit_breaker_acoes_a_b_c_d_f(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = _criar_projeto(
                Path(tmp),
                etapas=[
                    _etapa_md("ETP-001", "feat(core): base"),
                    _etapa_md("ETP-002", "feat(core): segunda", alvos=("bora/b.py",)),
                ],
                git=False,
            )
            plano = (
                projeto
                / "docs"
                / "auditoria"
                / "consolidado"
                / "plano-implementacao-ciclo-01.md"
            )
            a = aplicar_circuit_breaker("A", projeto=projeto, ciclo="01", caminho_plano=plano)
            self.assertTrue(a.ok)
            self.assertEqual(a.acao, "ACEITAR")
            b_invalido = aplicar_circuit_breaker(
                "B", projeto=projeto, ciclo="01", caminho_plano=plano
            )
            self.assertFalse(b_invalido.ok)
            b = aplicar_circuit_breaker(
                "B justificativa técnica", projeto=projeto, ciclo="01", caminho_plano=plano
            )
            self.assertTrue(b.ok)
            self.assertEqual(b.justificativa, "justificativa técnica")
            c = aplicar_circuit_breaker(
                "C trocar abordagem do bloco",
                projeto=projeto,
                ciclo="01",
                caminho_plano=plano,
                etapa="ETP-001",
            )
            self.assertTrue(c.ok)
            self.assertEqual(c.acao, "AJUSTE_APLICADO")
            texto_plano = plano.read_text(encoding="utf-8")
            self.assertIn("Ajuste Circuit Breaker:** trocar abordagem do bloco", texto_plano)
            self.assertIn("ETP-002", texto_plano)
            self.assertEqual(texto_plano.count("Ajuste Circuit Breaker"), 1)
            d = aplicar_circuit_breaker(
                "D",
                projeto=projeto,
                ciclo="01",
                caminho_plano=plano,
                etapa="ETP-001",
                indice_etapa=0,
            )
            self.assertTrue(d.ok)
            self.assertEqual(d.status, "PAUSADO")
            checkpoint = carregar_checkpoint(projeto, "01")
            self.assertIsNotNone(checkpoint)
            self.assertEqual(checkpoint["proxima"], checkpoint["ultima"] + 1)
            self.assertEqual(checkpoint["proxima"], 1)
            f = aplicar_circuit_breaker(
                "F",
                projeto=projeto,
                ciclo="01",
                caminho_plano=plano,
                findings=["FIS-001"],
            )
            self.assertTrue(f.ok)
            self.assertEqual(f.status, "FALSO_POSITIVO_DISPENSADO")
            invalida = aplicar_circuit_breaker(
                "Z", projeto=projeto, ciclo="01", caminho_plano=plano
            )
            self.assertFalse(invalida.ok)


class TestFechar(unittest.TestCase):
    def test_fechar_end_to_end_caderno_signoff_arquivo_limpeza(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = _criar_projeto(
                Path(tmp),
                etapas=[_etapa_md("ETP-001", "feat(core): base", status="[x] Concluída")],
                evidencias={"dado.txt": "conteudo bruto\n"},
            )
            aguardando = fechar(
                projeto,
                "01",
                verificacao_global={"executado": True, "ok": True},
                arquivar=False,
            )
            self.assertTrue(aguardando.ok)
            self.assertEqual(aguardando.status, "AGUARDANDO_SIGNOFF")
            self.assertTrue(aguardando.caderno.is_file())
            recusado = fechar(
                projeto,
                "01",
                verificacao_global={"executado": True, "ok": True},
                resposta_signoff="Adeus",
                arquivar=False,
            )
            self.assertFalse(recusado.ok)
            self.assertEqual(recusado.codigo, 2)
            self.assertEqual(recusado.status, "SIGNOFF_RECUSADO")
            self.assertFalse(
                (
                    projeto
                    / "docs"
                    / "ciclos"
                    / "ciclo-01"
                    / "signoff-ciclo-01.md"
                ).exists()
            )
            (projeto / ".bora" / "runtime" / "temp.tmp").write_text(
                "temporario\n", encoding="utf-8"
            )
            fechado = fechar(
                projeto,
                "01",
                verificacao_global={"executado": True, "ok": True},
                resposta_signoff="A",
                autor="Operadora",
                gerar_pr=True,
                arquivar=True,
                commitar=True,
            )
            self.assertTrue(fechado.ok, fechado.erros)
            self.assertEqual(fechado.status, "FECHADO")
            self.assertEqual(fechado.codigo, 0)
            self.assertTrue(fechado.trava.status == APTO_PARA_SIGNOFF)
            self.assertTrue(fechado.caderno.is_file())
            self.assertTrue(fechado.nota.is_file())
            self.assertTrue(fechado.resumo_pr.is_file())
            self.assertIn(".bora/runtime/temp.tmp", fechado.temporarios_removidos)
            self.assertIn(".bora/runtime", fechado.temporarios_removidos)
            self.assertFalse((projeto / ".bora" / "runtime").exists())
            signoff_txt = (
                projeto
                / "docs"
                / "ciclos"
                / "ciclo-01"
                / "signoff-ciclo-01.md"
            ).read_text(encoding="utf-8")
            self.assertIn("Operadora", signoff_txt)
            self.assertRegex(
                fechado.signoff.timestamp_iso_local, r"[+-]\d{2}:\d{2}$"
            )
            self.assertTrue(fechado.arquivamento.ok)
            self.assertTrue(fechado.arquivamento.commit)
            self.assertTrue(fechado.arquivamento.ls_files_verificados)
            resumo_pr = fechado.resumo_pr.read_text(encoding="utf-8")
            self.assertNotIn(".bora/runtime", resumo_pr)
            self.assertNotIn("ETP-", resumo_pr)
            self.assertIn("manifesto.md", resumo_pr)
            log = _git(projeto, "log", "-1", "--format=%s").stdout.strip()
            self.assertTrue(log.startswith("docs(ciclos):"))
            self.assertLessEqual(len(log), 72)
            status = _git(projeto, "status", "--porcelain").stdout
            self.assertNotIn("docs/ciclos/ciclo-01/caderno", status)

    def test_fechar_ressalvas_e_bloqueio_com_confirmar(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = _criar_projeto(Path(tmp), git=False)
            sem_global = fechar(
                projeto,
                "01",
                verificacao_global=None,
                executar_global=False,
                resposta_signoff="A",
                arquivar=False,
            )
            self.assertTrue(sem_global.ok, sem_global.erros)
            self.assertEqual(sem_global.trava.status, APTO_COM_RESSALVAS)
            self.assertTrue(sem_global.trava.rebaixado)
            nota = sem_global.nota.read_text(encoding="utf-8")
            self.assertIn("APTO_COM_RESSALVAS", nota)
            self.assertIn("Rebaixado:** sim", nota)
        with tempfile.TemporaryDirectory() as tmp2:
            projeto = _criar_projeto(Path(tmp2), git=False)
            falha = fechar(
                projeto,
                "01",
                verificacao_global={"executado": True, "ok": False},
                resposta_signoff="A",
                arquivar=False,
            )
            self.assertFalse(falha.ok)
            self.assertEqual(falha.status, "SIGNOFF_RECUSADO")
            self.assertEqual(falha.trava.status, BLOQUEADO)
            confirmado = fechar(
                projeto,
                "01",
                verificacao_global={"executado": True, "ok": False},
                resposta_signoff="CONFIRMAR",
                arquivar=False,
            )
            self.assertTrue(confirmado.ok, confirmado.erros)
            self.assertEqual(confirmado.trava.status, BLOQUEADO)
            self.assertTrue(confirmado.signoff.valido)

    def test_verificacao_global_executada_por_cmd_global(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = _criar_projeto(
                Path(tmp),
                git=False,
                cmd_global=f"{sys.executable} -c \"print('global ok')\"",
            )
            ok = executar_verificacao_global(projeto)
            self.assertTrue(ok.executado)
            self.assertTrue(ok.ok)
            self.assertEqual(ok.status, "OK")
            plano_ok = fechar(
                projeto,
                "01",
                executar_global=True,
                resposta_signoff="A",
                arquivar=False,
            )
            self.assertTrue(plano_ok.trava.status == APTO_PARA_SIGNOFF)
        with tempfile.TemporaryDirectory() as tmp2:
            projeto2 = _criar_projeto(
                Path(tmp2),
                git=False,
                cmd_global=f"{sys.executable} -c \"import sys; sys.exit(3)\"",
            )
            falha = executar_verificacao_global(projeto2)
            self.assertTrue(falha.executado)
            self.assertFalse(falha.ok)
            bloqueado = fechar(
                projeto2,
                "01",
                executar_global=True,
                resposta_signoff="CONFIRMAR",
                arquivar=False,
            )
            self.assertEqual(bloqueado.trava.status, BLOQUEADO)

    def test_rollback_arquivamento_quando_commit_falha(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = _criar_projeto(Path(tmp), git=False)
            dir_ciclo = projeto / "docs" / "ciclos" / "ciclo-01"
            marcador = dir_ciclo / "plano.md"
            conteudo_original = marcador.read_text(encoding="utf-8")
            (dir_ciclo / "deliberacao.md").write_text(
                "# Deliberação original\n", encoding="utf-8"
            )
            (projeto / "docs" / "auditoria" / "consolidado" / "deliberacao-ciclo-01.md").write_text(
                "# Deliberação nova\n", encoding="utf-8"
            )
            _iniciar_git(projeto, branch_ciclo=True)
            hook = projeto / ".git" / "hooks" / "pre-commit"
            hook.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            hook.chmod(hook.stat().st_mode | stat.S_IEXEC)
            resultado = arquivar_ciclo(projeto, "01", commitar=True)
            self.assertFalse(resultado.ok)
            self.assertTrue(resultado.rollback)
            self.assertEqual(resultado.codigo, 2)
            self.assertIn("ERRO_COMMIT", resultado.status)
            self.assertEqual(
                marcador.read_text(encoding="utf-8"), conteudo_original
            )
            self.assertEqual(
                (dir_ciclo / "deliberacao.md").read_text(encoding="utf-8"),
                "# Deliberação original\n",
            )
            self.assertFalse((dir_ciclo / "manifesto.md").exists())
            staged = _git(projeto, "diff", "--cached", "--name-only").stdout
            self.assertEqual(staged.strip(), "")

    def test_push_opt_in_confirmacao_allowlist_e_resumo_pr(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = _criar_projeto(Path(tmp), git=False)
            _iniciar_git(projeto, branch_ciclo=True)
            _git(
                projeto,
                "remote",
                "add",
                "origin",
                "https://example.com/bora.git",
            )
            from bora.core.config import ConfigGit, ConfigProjeto

            cfg = ConfigProjeto(
                git=ConfigGit(remoto_permitido=("https://example.com/bora.git",))
            )
            sem_confirmar = publicar_remoto(
                projeto, cfg, push=True, confirmar_publicacao=False
            )
            self.assertFalse(sem_confirmar["ok"])
            self.assertEqual(sem_confirmar["codigo"], 2)
            self.assertFalse(sem_confirmar["push_executado"])
            cfg_negado = ConfigProjeto(
                git=ConfigGit(remoto_permitido=("https://outro.example/x.git",))
            )
            negado = publicar_remoto(
                projeto, cfg_negado, push=True, confirmar_publicacao=True
            )
            self.assertFalse(negado["ok"])
            self.assertEqual(negado["status"], "BLOQUEADO_REMOTO")
            chamadas: list[list[str]] = []
            original_git = mod_fechar.executar_git

            def _fake_git(args, *a, **k):
                chamadas.append(list(args))
                if list(args[:2]) == ["push", "origin"]:
                    return type(
                        "R",
                        (),
                        {"ok": True, "stdout": "", "stderr": "", "returncode": 0},
                    )()
                return original_git(args, *a, **k)

            with mock.patch.object(mod_fechar, "executar_git", side_effect=_fake_git):
                permitido = publicar_remoto(
                    projeto, cfg, push=True, confirmar_publicacao=True
                )
            self.assertTrue(permitido["ok"])
            self.assertTrue(permitido["push_executado"])
            self.assertTrue(any(cmd[:2] == ["push", "origin"] for cmd in chamadas))
            # resumo de PR é opt-in
            sem_pr = fechar(
                projeto,
                "01",
                verificacao_global={"executado": True, "ok": True},
                resposta_signoff="A",
                arquivar=False,
            )
            self.assertIsNone(sem_pr.resumo_pr)
            com_pr = fechar(
                projeto,
                "01",
                verificacao_global={"executado": True, "ok": True},
                resposta_signoff="A",
                gerar_pr=True,
                arquivar=False,
            )
            self.assertTrue(com_pr.resumo_pr.is_file())
            self.assertNotIn(".bora/runtime", com_pr.resumo_pr.read_text(encoding="utf-8"))

    def test_telegram_sanitizado_com_multipart_sem_dependencia(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projeto = _criar_projeto(Path(tmp), git=False)
            caderno = gerar_caderno_html(projeto, "01").caminho
            requisicoes: list[object] = []

            class _Resposta:
                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    return False

                def read(self):
                    return b'{"ok": true, "result": {"id": 1}}'

            def _abrir(requisicao, timeout=None):
                requisicoes.append(requisicao)
                return _Resposta()

            envio = enviar_previa_telegram(
                projeto,
                "01",
                token="123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi",
                chat_id="42",
                texto="Resumo com usuario@exemplo.com e senha: segredo12345",
                caminho_caderno=caderno,
                abrir=_abrir,
            )
            self.assertTrue(envio["ok"], envio)
            self.assertEqual(envio["envios"], ["sendMessage", "sendDocument"])
            self.assertEqual(len(requisicoes), 2)
            corpo_texto = requisicoes[0].data.decode("utf-8")
            self.assertNotIn("usuario@exemplo.com", corpo_texto)
            self.assertNotIn("segredo12345", corpo_texto)
            self.assertIn("[REDACTED", corpo_texto)
            corpo_doc = requisicoes[1].data
            self.assertIn(b"multipart/form-data", requisicoes[1].headers.get("Content-type", "").encode())
            self.assertIn(b"Caderno", corpo_doc)
            self.assertNotIn(b"usuario@exemplo.com", corpo_doc)
            faltando = enviar_previa_telegram(
                projeto, "01", token="", chat_id="", texto="x"
            )
            self.assertFalse(faltando["ok"])
            self.assertEqual(faltando["codigo"], 2)

    def test_prompts_execucao_e_fechamento_existem_em_ptbr(self) -> None:
        base = Path(__file__).resolve().parent.parent / "bora" / "core" / "prompts"
        for relativo in (
            "execucao/01-implementador.md",
            "execucao/02-verificador.md",
            "fechamento/01-auditor-fechamento.md",
        ):
            caminho = base / relativo
            self.assertTrue(caminho.is_file(), relativo)
            texto = caminho.read_text(encoding="utf-8")
            self.assertIn("Você", texto)
            self.assertNotIn("TODO", texto)
            self.assertNotIn("TBD", texto)


if __name__ == "__main__":
    unittest.main()
