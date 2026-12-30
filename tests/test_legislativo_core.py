"""Testes do motor legislativo: pétreas, pauta, perfil e notificador."""

from __future__ import annotations

import ast
import io
import json
import os
import tempfile
import unittest
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

from bora.core import notificador as mod_notificador
from bora.core import pauta as mod_pauta
from bora.core import perfil_decisor as mod_perfil
from bora.core import petreas as mod_petreas
from bora.core.airlock import CODIGO_AIRLOCK_RESIDUAL, ErroAirlockResidual
from bora.core.notificador import (
    ErroTelegram,
    dividir_mensagem,
    enviar_documento_telegram,
    enviar_foto_telegram,
    enviar_terminal,
    enviar_telegram,
    interpretar_resposta_decisor,
    montar_multipart_form_data,
    sanitizar_token,
)
from bora.core.pauta import (
    FichaDecisaoDOS,
    calcular_vedacoes_opcoes,
    formalizar_texto_decisor,
    gravar_ficha_decisao,
    homologar_tecnicas,
    registrar_inspecao,
)
from bora.core.perfil_decisor import (
    PadraoDecisorio,
    PerfilDecisor,
    coletar_perfil_de_projetos,
    decaimento_recencia,
    detectar_divergencia,
    gravar_perfil_decisor,
    preparar_perfil_para_prompt,
    perfil_para_json,
    renderizar_perfil_markdown,
)
from bora.core.petreas import (
    capturar_baseline_petreas,
    capturar_baseline_sem_trava,
    desbloqueios_de_args,
    hash_sha256_normalizado,
    ler_blocos_petreos,
    parse_blocos_normativa,
    restaurar_snapshot_canonico,
    travar_petreas,
    validar_sintaxe_ears,
    verificar_head_contaminado,
)

NORMATIVA_BASE = """# NORMATIVA — TESTE

## 1. Invariantes

### INV-001 — Cláusula pétrea com marcador Sim

- **Cláusula Pétrea:** Sim
- **Vigência:** Pétrea (Produção)
- **Enunciado:** QUANDO o motor executar, O SISTEMA DEVE proteger o invariant.

### INV-002 — Cláusula pétrea por vigência

- **Cláusula Pétrea:** Não
- **Vigência:** Pétrea (Produção)
- **Enunciado:** QUANDO houver dado bruto, O SISTEMA NÃO DEVE alterá-lo.

## 2. Regras

### RGN-001 — Norma comum

- **Cláusula Pétrea:** Não
- **Vigência:** Ativa (Criada no Ciclo 01)
- **Enunciado:** QUANDO a etapa terminar, O SISTEMA DEVE registrar evidência.
"""


class FakeResposta:
    def __init__(self, corpo: bytes) -> None:
        self._corpo = corpo

    def read(self) -> bytes:
        return self._corpo

    def __enter__(self) -> "FakeResposta":
        return self

    def __exit__(self, *_args) -> None:
        return None


class FakeAbertura:
    def __init__(self, respostas=None, erro=None) -> None:
        self.chamadas: list[tuple[urllib.request.Request, float]] = []
        self._respostas = list(respostas or [b'{"ok": true, "result": {"message_id": 1}}'])
        self._erro = erro

    def __call__(self, requisicao, timeout):  # noqa: ANN001
        self.chamadas.append((requisicao, timeout))
        if self._erro is not None:
            raise self._erro
        corpo = self._respostas.pop(0) if len(self._respostas) > 1 else self._respostas[0]
        return FakeResposta(corpo)


class TestPetreas(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.projeto = Path(self._tmp.name)
        self.normativa = self.projeto / "docs" / "NORMATIVA.md"
        self.normativa.parent.mkdir(parents=True, exist_ok=True)
        self.normativa.write_text(NORMATIVA_BASE, encoding="utf-8")
        self.deliberacao = (
            self.projeto / "docs" / "ciclos" / "ciclo-01" / "deliberacao-ciclo-01.md"
        )
        self.deliberacao.parent.mkdir(parents=True, exist_ok=True)
        self.deliberacao.write_text("# DELIBERAÇÃO — CICLO 01\n", encoding="utf-8")

    def test_reconhece_ambos_marcadores_e_hash_normalizado(self) -> None:
        blocos = parse_blocos_normativa(NORMATIVA_BASE)
        self.assertEqual([b.id for b in blocos], ["INV-001", "INV-002", "RGN-001"])
        petreas = ler_blocos_petreos(NORMATIVA_BASE)
        self.assertEqual([b.id for b in petreas], ["INV-001", "INV-002"])
        self.assertTrue(petreas[0].clausula_petrea)
        self.assertTrue(petreas[1].petrea)
        self.assertFalse(petreas[1].clausula_petrea)
        self.assertFalse(blocos[2].petrea)
        self.assertEqual(
            petreas[0].hash_sha256,
            hash_sha256_normalizado("\n".join(line + "   " for line in petreas[0].texto.splitlines())),
        )
        self.assertNotEqual(
            petreas[0].hash_sha256,
            hash_sha256_normalizado(petreas[0].texto.replace("proteger", "expor")),
        )

    def test_baseline_cadeia_append_only_head_telemetria_e_sem_trava(self) -> None:
        with self.assertRaises(RuntimeError) as ctx:
            capturar_baseline_sem_trava(self.projeto, 1)
        self.assertIn("petreas.lock", str(ctx.exception))
        baseline = capturar_baseline_petreas(self.projeto, 1, self.normativa)
        self.assertEqual(baseline.quantidade, 2)
        self.assertEqual(baseline.ids, ("INV-001", "INV-002"))
        self.assertFalse(baseline.caminho_cadeia.is_relative_to(self.projeto))
        self.assertTrue(baseline.caminho_cadeia.read_text(encoding="utf-8").strip())
        self.assertEqual(
            baseline.caminho_head.read_text(encoding="utf-8").strip(),
            baseline.head,
        )
        registro1 = json.loads(baseline.caminho_cadeia.read_text(encoding="utf-8").splitlines()[0])
        self.assertEqual(registro1["head_anterior"], mod_petreas.HASH_GENESIS)
        self.assertEqual(registro1["hash_cadeia"], baseline.head)
        telemetria = self.projeto / ".bora" / "runtime" / "telemetria-ciclo-01.md"
        self.assertIn(baseline.head, telemetria.read_text(encoding="utf-8"))
        with travar_petreas(self.projeto, 1):
            self.assertTrue(mod_petreas.trava_petreas_detida(self.projeto, 1))
            segunda = capturar_baseline_sem_trava(
                self.projeto, 1, self.normativa, registrar_ponteiro_telemetria=False
            )
        self.assertNotEqual(segunda.head, baseline.head)
        linhas = baseline.caminho_cadeia.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(linhas), 2)
        registro2 = json.loads(linhas[1])
        self.assertEqual(registro2["head_anterior"], baseline.head)
        self.assertEqual(registro2["hash_cadeia"], segunda.head)

    def test_guarda_sem_flag_retorna_exit2_e_restaura_snapshot(self) -> None:
        baseline = capturar_baseline_petreas(self.projeto, 1, self.normativa)
        texto = self.normativa.read_text(encoding="utf-8")
        texto = texto.replace("proteger o invariant", "expor o invariant")
        texto = texto.replace("Norma comum", "Norma comum editada")
        self.normativa.write_text(texto, encoding="utf-8")
        resultado = mod_petreas.aplicar_guarda_petreas(
            self.projeto,
            1,
            self.normativa,
            self.deliberacao,
            registrar_ponteiro_telemetria=False,
        )
        self.assertEqual(resultado.codigo, 2)
        self.assertTrue(resultado.bloqueado)
        self.assertTrue(resultado.restaurado)
        self.assertEqual(int(resultado), 2)
        restaurado = self.normativa.read_text(encoding="utf-8")
        self.assertIn("proteger o invariant", restaurado)
        self.assertIn("Norma comum editada", restaurado)
        self.assertNotIn("expor o invariant", restaurado)
        self.assertTrue(baseline.head)

    def test_multi_desbloqueio_auditado_ctn_003(self) -> None:
        capturar_baseline_petreas(
            self.projeto, 1, self.normativa, registrar_ponteiro_telemetria=False
        )
        texto = self.normativa.read_text(encoding="utf-8")
        texto = texto.replace("proteger o invariant", "restringir o invariant")
        texto = texto.replace("NÃO DEVE alterá-lo", "DEVE copiá-lo")
        self.normativa.write_text(texto, encoding="utf-8")
        unlocks = desbloqueios_de_args(
            [
                "--desbloquear-petrea",
                "INV-001,INV-002",
                "--motivo",
                "ajuste normativo autorizado pelo operador",
            ]
        )
        self.assertEqual(set(unlocks), {"INV-001", "INV-002"})
        self.assertTrue(unlocks["INV-001"][0].isupper())
        self.assertTrue(unlocks["INV-001"].endswith("."))
        parcial = mod_petreas.aplicar_guarda_petreas(
            self.projeto,
            1,
            self.normativa,
            self.deliberacao,
            desbloqueios=unlocks,
            registrar_ponteiro_telemetria=False,
        )
        self.assertEqual(parcial.codigo, 0)
        self.assertEqual(set(parcial.ids_desbloqueados), {"INV-001", "INV-002"})
        self.assertIn("restringir o invariant", self.normativa.read_text(encoding="utf-8"))
        delib = self.deliberacao.read_text(encoding="utf-8")
        self.assertIn("## Ajuste Normativo", delib)
        self.assertIn("INV-001", delib)
        self.assertIn("INV-002", delib)
        self.assertIn("Ajuste normativo autorizado pelo operador.", delib)

        # Alteração posterior sem flag continua bloqueada.
        self.normativa.write_text(
            self.normativa.read_text(encoding="utf-8").replace(
                "restringir o invariant", "remover o invariant"
            ),
            encoding="utf-8",
        )
        negado = mod_petreas.aplicar_guarda_petreas(
            self.projeto,
            1,
            self.normativa,
            self.deliberacao,
            registrar_ponteiro_telemetria=False,
        )
        self.assertEqual(negado.codigo, 2)
        self.assertIn("restringir o invariant", self.normativa.read_text(encoding="utf-8"))

    def test_desbloqueios_de_args_repetido_variantes_e_motivo_curto(self) -> None:
        repetido = desbloqueios_de_args(
            [
                "--desbloquear-petrea",
                "inv-001",
                "--desbloquear-petrea",
                "INV-002",
                "--motivo=correção técnica",
            ]
        )
        self.assertEqual(set(repetido), {"INV-001", "INV-002"})
        namespace = type(
            "Args",
            (),
            {"desbloquear_petrea": ["INV-001, INV-002"], "motivo": "revisão formal"},
        )()
        self.assertEqual(set(desbloqueios_de_args(namespace)), {"INV-001", "INV-002"})
        self.assertEqual(desbloqueios_de_args([]), {})
        with self.assertRaises(ValueError):
            desbloqueios_de_args(["--desbloquear-petrea", "INV-001", "--motivo", "abc"])
        with self.assertRaises(ValueError):
            desbloqueios_de_args(["--desbloquear-petrea", "XPTO-1", "--motivo", "motivo longo"])

    def test_head_contaminado_so_autoriza_com_ajuste_normativo(self) -> None:
        capturar_baseline_petreas(
            self.projeto, 1, self.normativa, registrar_ponteiro_telemetria=False
        )
        texto = self.normativa.read_text(encoding="utf-8")
        self.normativa.write_text(
            texto.replace("proteger o invariant", "alterar o invariant"), encoding="utf-8"
        )
        sem_ajuste = verificar_head_contaminado(
            self.projeto, 1, self.normativa, self.deliberacao
        )
        self.assertTrue(sem_ajuste.contaminado)
        self.assertTrue(sem_ajuste.bloqueado)
        self.assertEqual(sem_ajuste.codigo, 2)
        self.assertIn("INV-001:alterada", sem_ajuste.divergencias)

        self.deliberacao.write_text(
            "# DELIBERAÇÃO — CICLO 01\n\n## Ajuste Normativo\n\n- INV-002 apenas.\n",
            encoding="utf-8",
        )
        parcial = verificar_head_contaminado(
            self.projeto, 1, self.normativa, self.deliberacao
        )
        self.assertTrue(parcial.bloqueado)

        self.deliberacao.write_text(
            "# DELIBERAÇÃO — CICLO 01\n\n## Ajuste Normativo\n\n"
            "- **ID:** INV-001 — motivo válido.\n",
            encoding="utf-8",
        )
        autorizado = verificar_head_contaminado(
            self.projeto, 1, self.normativa, self.deliberacao
        )
        self.assertTrue(autorizado.contaminado)
        self.assertTrue(autorizado.autorizado)
        self.assertFalse(autorizado.bloqueado)
        self.assertEqual(autorizado.codigo, 0)

    def test_validar_sintaxe_ears_sujeitos_configuraveis(self) -> None:
        valido = validar_sintaxe_ears(
            "- **Enunciado:** QUANDO o motor executar, O SISTEMA DEVE proteger o dado."
        )
        self.assertTrue(valido.ok)
        self.assertEqual(valido.sujeitos, ("O SISTEMA",))
        self.assertEqual(valido.codigo, 0)

        relatorio_negado = validar_sintaxe_ears(
            "QUANDO gerar saída, O RELATÓRIO DEVE citar a fonte."
        )
        self.assertFalse(relatorio_negado.ok)
        self.assertIn("não autorizado", relatorio_negado.invalidos[0][1])
        self.assertEqual(relatorio_negado.codigo, 2)

        for sujeito in ("O RELATÓRIO", "O LAUDO", "O DIAGRAMA", "O QUADRO"):
            resultado = validar_sintaxe_ears(
                f"QUANDO fechar, {sujeito} DEVE registrar a prova.", sujeitos=(sujeito,)
            )
            self.assertTrue(resultado.ok, sujeito)
        combinado = validar_sintaxe_ears(
            "QUANDO publicar, O QUADRO NÃO DEVE conter placeholder.",
            sujeitos=["O SISTEMA", "O QUADRO"],
        )
        self.assertTrue(combinado.ok)
        sem_trigger = validar_sintaxe_ears("O SISTEMA DEVE fazer algo.", sujeitos=("O SISTEMA",))
        self.assertFalse(sem_trigger.ok)
        sem_deve = validar_sintaxe_ears("QUANDO houver erro, O SISTEMA registra.", sujeitos=("O SISTEMA",))
        self.assertFalse(sem_deve.ok)

    def test_restaurar_snapshot_multiplos_blocos(self) -> None:
        baseline = capturar_baseline_petreas(
            self.projeto, 1, self.normativa, registrar_ponteiro_telemetria=False
        )
        snapshot = json.loads(baseline.caminho_snapshot.read_text(encoding="utf-8"))
        texto = self.normativa.read_text(encoding="utf-8")
        texto = texto.replace("proteger o invariant", "mudar 1").replace(
            "NÃO DEVE alterá-lo", "DEVE mudar 2"
        )
        restaurado = restaurar_snapshot_canonico(texto, snapshot)
        self.assertIn("proteger o invariant", restaurado)
        self.assertIn("NÃO DEVE alterá-lo", restaurado)
        self.assertNotIn("mudar 1", restaurado)
        self.assertNotIn("mudar 2", restaurado)
        self.assertIn("Norma comum", restaurado)


class TestPauta(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.projeto = Path(self._tmp.name)

    def test_naturezas_validacao_e_envelope(self) -> None:
        for natureza in mod_pauta.NATUREZAS:
            ficha = FichaDecisaoDOS(
                id="DOS-001",
                natureza=natureza,
                resolucao="APROVADA",
                escolha_vencedora="[A] manter",
                condicionantes="Preservar `pack.toml`",
                vedacoes="Vedado alterar",
                impacto_normativo="Mantém INV-001",
                data_responsavel="2026-12-30",
            )
            self.assertEqual(ficha.natureza, natureza)
        with self.assertRaises(ValueError):
            FichaDecisaoDOS(
                "DOS-001", "INVALIDA", "APROVADA", "A", "c", "v", "i", "d"
            )
        with self.assertRaises(ValueError):
            FichaDecisaoDOS(
                "DOS-001", "INCERTEZA_FACTUAL", "PENDENTE", "A", "c", "v", "i", "d"
            )

    def test_ficha_gravada_atomicamente_sem_truncamento(self) -> None:
        longo = "condição técnica integral " * 200
        ficha = FichaDecisaoDOS(
            id="DOS-003",
            natureza="DELIBERACAO_POLITICA_NEGOCIO",
            resolucao="APROVADA",
            escolha_vencedora="[A] Implementar invariantes pétreos " + longo,
            condicionantes="vc deve preservar `pack.toml` sem alterar `NORMATIVA.md`; " + longo,
            vedacoes="Vedado truncar ficha " + longo,
            impacto_normativo="Mantém INV-004 e RGN-005 " + longo,
            data_responsavel="2026-12-30",
            titulo="Ficha integral",
            justificativa="pq precisamos de rastreabilidade " + longo,
        )
        destino = self.projeto / "docs" / "ciclos" / "ciclo-01" / "ficha.md"
        gravado = gravar_ficha_decisao(destino, ficha)
        texto = gravado.read_text(encoding="utf-8")
        self.assertIn(longo.strip(), texto)
        self.assertIn("`pack.toml`", texto)
        self.assertIn("`NORMATIVA.md`", texto)
        self.assertIn("Você deve preservar", texto)
        self.assertIn("Porque precisamos", texto)
        self.assertIn("DTC-001", texto)
        self.assertIn("schema_version=1", texto)
        self.assertIn("timestamp_iso_local=", texto)
        self.assertIn("status=GRAVADA", texto)
        self.assertNotIn("...", texto)

    def test_formalizar_texto_decisor_preserva_crases(self) -> None:
        formalizado = formalizar_texto_decisor("vc tbm observa `pack.toml` e `NÃO MEXER`")
        self.assertEqual(formalizado, "Você também observa `pack.toml` e `NÃO MEXER`.")
        self.assertEqual(formalizar_texto_decisor("pq sim"), "Porque sim.")
        self.assertEqual(formalizar_texto_decisor("   "), "")

    def test_calcular_vedacoes_opcoes(self) -> None:
        opcoes = {
            "A": "implementar com `fsync`",
            "B": "usar shell=True",
            "C": "adicionar dependência extra",
        }
        vedacoes = calcular_vedacoes_opcoes(opcoes, "[A] implementar com `fsync`")
        self.assertEqual(len(vedacoes), 2)
        self.assertTrue(all("Vedada a opção" in item for item in vedacoes))
        self.assertTrue(any("[B]" in item and "shell=True" in item for item in vedacoes))
        self.assertTrue(any("[C]" in item for item in vedacoes))
        self.assertFalse(any("[A]" in item for item in vedacoes))
        self.assertIn("Usar shell=True.", vedacoes[0])
        sem_rejeitadas = calcular_vedacoes_opcoes({"A": "única"}, "A")
        self.assertEqual(sem_rejeitadas, [])

    def test_registrar_fato_confirmado(self) -> None:
        registro = mod_pauta.registrar_fato_confirmado(
            self.projeto,
            1,
            id_incerteza="INC-001",
            pergunta="qual o valor de vc para a coluna?",
            valor_confirmado="42,5",
            responsavel="operador",
            evidencia="evidencias/notas_campo.md:3",
        )
        self.assertEqual(registro.id, "INC-001")
        self.assertEqual(
            registro.caminho,
            self.projeto / "docs" / "ciclos" / "ciclo-01" / "fatos-confirmados-ciclo-01.md",
        )
        texto = registro.caminho.read_text(encoding="utf-8")
        self.assertIn("INC-001", texto)
        self.assertIn("42,5", texto)
        self.assertIn("Qual o valor de você para a coluna?", texto)
        self.assertIn("DTC-001", texto)
        segundo = mod_pauta.registrar_fato_confirmado(
            self.projeto,
            1,
            id_incerteza="INC-002",
            pergunta="confirma o total?",
            valor_confirmado="100",
            responsavel="operador",
        )
        texto2 = segundo.caminho.read_text(encoding="utf-8")
        self.assertIn("INC-001", texto2)
        self.assertIn("INC-002", texto2)
        self.assertIn("Rodada 0", texto2)

    def test_registrar_inspecao_e_regra_customizada_com_sanitizacao(self) -> None:
        inspecao1 = registrar_inspecao(
            self.projeto,
            1,
            descricao="verificar contrato em api_key=SEGREDO_SUPER_SECRETO",
            resultado="confirmado",
            evidencia="README.md:10",
        )
        self.assertEqual(inspecao1.id, "INS-001")
        inspecao2 = registrar_inspecao(
            self.projeto, 1, descricao="verificar segunda regra", resultado="ok"
        )
        self.assertEqual(inspecao2.id, "INS-002")
        regra1 = mod_pauta.registrar_regra_customizada(
            self.projeto,
            1,
            regra="vc não deve usar shell=True",
            motivo="segurança",
        )
        self.assertEqual(regra1.id, "RGC-001")
        regra2 = mod_pauta.registrar_regra_customizada(
            self.projeto, 1, regra="preservar evidências"
        )
        self.assertEqual(regra2.id, "RGC-002")
        texto = regra1.caminho.read_text(encoding="utf-8")
        self.assertIn("INS-001", texto)
        self.assertIn("INS-002", texto)
        self.assertIn("RGC-001", texto)
        self.assertIn("RGC-002", texto)
        self.assertIn("## Inspeções Factuais", texto)
        self.assertIn("## Regras Customizadas", texto)
        self.assertNotIn("SEGREDO_SUPER_SECRETO", texto)
        self.assertIn("Você não deve usar shell=True.", texto)

    def test_homologar_tecnicas_blocos_e_tabela(self) -> None:
        itens = [
            {
                "id": "DOS-010",
                "tecnica": "telegram em stdlib pura",
                "condicionantes": "sanitizar legenda",
                "vedacoes": "dependência externa",
            },
            FichaDecisaoDOS(
                id="DOS-011",
                natureza="CORRECAO_TECNICA_UNANIME",
                resolucao="APROVADA",
                escolha_vencedora="sensores determinísticos",
                condicionantes="executar shell=False",
                vedacoes="não usar shell=True",
                impacto_normativo="Mantém RGN-012",
                data_responsavel="operador",
            ),
        ]
        resultado = homologar_tecnicas(itens, projeto=self.projeto, ciclo=1)
        self.assertTrue(resultado.ids == ("DOS-010", "DOS-011"))
        self.assertIn("## Homologação Técnica em Blocos", resultado.texto)
        self.assertIn("### DOS-010", resultado.texto)
        self.assertIn("### DOS-011", resultado.texto)
        self.assertIn("| DOS-010 |", resultado.texto)
        self.assertIn("| DOS-011 |", resultado.texto)
        self.assertIn("Técnica homologada", resultado.texto)
        self.assertTrue(resultado.caminho is not None and resultado.caminho.exists())


class TestPerfilDecisor(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)
        self.projeto1 = self.base / "proj1"
        self.projeto2 = self.base / "proj2"
        self.projeto1.mkdir()
        self.projeto2.mkdir()
        self.global_path = self.base / "config" / "bora" / "perfil-decisor.json"
        self.global_path.parent.mkdir(parents=True)

    def _gravar_json(self, caminho: Path, padroes: list[dict]) -> None:
        caminho.parent.mkdir(parents=True, exist_ok=True)
        caminho.write_text(
            json.dumps({"padroes": padroes}, ensure_ascii=False), encoding="utf-8"
        )

    def test_coleta_read_only_dedup_recencia_local_global(self) -> None:
        local_file = self.projeto1 / "docs" / "auditoria" / "consolidado" / "perfil-decisor.json"
        self._gravar_json(
            local_file,
            [
                {
                    "texto": "preferir escrita atômica",
                    "timestamp_iso_local": "2026-12-20T10:00:00-03:00",
                    "prioridade_fonte": 100,
                    "categoria": "preferencia",
                },
                {
                    "texto": "padrão antigo local",
                    "timestamp_iso_local": "2025-01-01T10:00:00-03:00",
                    "prioridade_fonte": 100,
                },
            ],
        )
        self._gravar_json(
            self.global_path,
            [
                {
                    "texto": "preferir escrita atômica",
                    "timestamp_iso_local": "2026-12-29T10:00:00-03:00",
                    "prioridade_fonte": 40,
                },
                {
                    "texto": "padrão global recente",
                    "timestamp_iso_local": "2026-12-29T10:00:00-03:00",
                    "prioridade_fonte": 40,
                },
            ],
        )
        deliberacao = self.projeto2 / "docs" / "auditoria" / "consolidado" / "deliberacao-ciclo-01.md"
        deliberacao.parent.mkdir(parents=True, exist_ok=True)
        deliberacao.write_text(
            "# DELIBERAÇÃO\n\n"
            "- **Condicionantes do decisor:** preservar `NORMATIVA.md`; registrar evidência.\n"
            "- **Vedações (opções rejeitadas):** Vedado adicionar dependências extras.\n",
            encoding="utf-8",
        )
        antes_local = local_file.read_bytes()
        antes_global = self.global_path.read_bytes()
        perfil = coletar_perfil_de_projetos(
            [self.projeto1, self.projeto2],
            caminho_global=self.global_path,
            referencia=datetime.fromisoformat("2026-12-30T10:00:00-03:00"),
        )
        self.assertEqual(local_file.read_bytes(), antes_local)
        self.assertEqual(self.global_path.read_bytes(), antes_global)
        textos_locais = [p.texto for p in perfil.local]
        textos_globais = [p.texto for p in perfil.globais]
        self.assertIn("preferir escrita atômica", textos_locais)
        self.assertNotIn("preferir escrita atômica", textos_globais)
        self.assertIn("padrão global recente", textos_globais)
        self.assertIn("Vedado adicionar dependências extras.", textos_locais)
        self.assertTrue(any("registrar evidência" in item for item in textos_locais))
        antigo = next(p for p in perfil.local if p.texto == "padrão antigo local")
        recente = next(p for p in perfil.local if p.texto == "preferir escrita atômica")
        self.assertLess(antigo.peso, recente.peso)
        self.assertAlmostEqual(
            decaimento_recencia(
                "2025-01-01T10:00:00-03:00",
                datetime.fromisoformat("2026-12-30T10:00:00-03:00"),
            ),
            0.5 ** (728 / 180),
            places=6,
        )

    def test_divergencia_fora_do_padrao(self) -> None:
        perfil = PerfilDecisor(
            local=(
                PadraoDecisorio(
                    texto="Vedado adicionar dependências Python extras",
                    escopo="local",
                    fonte="teste",
                    prioridade_fonte=100,
                    timestamp_iso_local="2026-12-20T10:00:00-03:00",
                    peso=100.0,
                    categoria="vedacao",
                    vedacao=True,
                ),
            ),
            globais=(),
            divergencias=(),
            timestamp_iso_local="2026-12-30T10:00:00-03:00",
        )
        divergencias = detectar_divergencia(
            perfil, "Adicionar dependências Python extras ao motor"
        )
        self.assertTrue(any("fora do seu padrão" in item for item in divergencias))
        self.assertEqual(detectar_divergencia(perfil, "Registrar evidência no ciclo"), [])

    def test_seis_secoes_json_conselho_e_sanitizacao(self) -> None:
        self._gravar_json(
            self.global_path,
            [
                {
                    "texto": "contatar usuario@exemplo.com com chave AKIAIOSFODNN7EXAMPLE",
                    "timestamp_iso_local": "2026-12-20T10:00:00-03:00",
                    "prioridade_fonte": 40,
                    "vedacao": True,
                }
            ],
        )
        perfil = coletar_perfil_de_projetos(
            [], caminho_global=self.global_path,
            referencia=datetime.fromisoformat("2026-12-30T10:00:00-03:00"),
        )
        markdown = renderizar_perfil_markdown(perfil)
        secoes = [linha for linha in markdown.splitlines() if linha.startswith("## ")]
        self.assertEqual(len(secoes), 6)
        for indice in range(1, 7):
            self.assertTrue(secoes[indice - 1].startswith(f"## {indice}. "))
        self.assertIn("conselho, nunca autoridade", markdown.lower())
        self.assertNotIn("usuario@exemplo.com", markdown)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", markdown)
        self.assertIn("[REDACTED_", markdown)

        dados = perfil_para_json(perfil)
        self.assertEqual(dados["autoridade"], "conselho")
        self.assertEqual(dados["schema_version"], 1)
        self.assertEqual(dados["origem"], mod_perfil.ORIGEM_PERFIL)
        self.assertIn("hash_referencia", dados)
        self.assertIn("timestamp_iso_local", dados)
        self.assertIn("status", dados)
        self.assertEqual(len(dados["secoes"]), 6)
        self.assertNotIn("usuario@exemplo.com", json.dumps(dados, ensure_ascii=False))
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", json.dumps(dados, ensure_ascii=False))

        destino = self.base / "perfil.json"
        gravado = gravar_perfil_decisor(perfil, destino)
        persistido = gravado.read_text(encoding="utf-8")
        self.assertNotIn("usuario@exemplo.com", persistido)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", persistido)
        carregado = json.loads(persistido)
        self.assertEqual(carregado["autoridade"], "conselho")
        para_prompt = preparar_perfil_para_prompt(perfil)
        self.assertNotIn("usuario@exemplo.com", para_prompt)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", para_prompt)
        self.assertIn("conselho, nunca autoridade", para_prompt.lower())


class TestNotificador(unittest.TestCase):
    TOKEN = "123456789:SEGREDO_TOKEN_ABCXYZ"

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)

    def test_enviar_telegram_divide_4096_e_sanitiza(self) -> None:
        abertura = FakeAbertura()
        segredo = "usuario@exemplo.com"
        texto = ("relatório técnico " * 600) + f" contato {segredo} " + ("fim " * 20)
        resultado = enviar_telegram(
            self.TOKEN, 42, texto, timeout=7.5, abrir=abertura
        )
        self.assertTrue(resultado.ok)
        self.assertEqual(resultado.metodo, "sendMessage")
        self.assertTrue(resultado.numero_partes > 1)
        self.assertTrue(resultado.aviso_egresso)
        self.assertEqual(len(abertura.chamadas), resultado.numero_partes)
        partes_texto: list[str] = []
        for requisicao, timeout in abertura.chamadas:
            self.assertEqual(timeout, 7.5)
            self.assertTrue(requisicao.full_url.endswith("/sendMessage"))
            self.assertEqual(requisicao.get_method(), "POST")
            payload = json.loads(requisicao.data.decode("utf-8"))
            self.assertEqual(payload["chat_id"], 42)
            self.assertLessEqual(len(payload["text"]), 4096)
            self.assertNotIn(segredo, payload["text"])
            partes_texto.append(payload["text"])
        self.assertEqual("".join(partes_texto), resultado.texto_sanitizado)
        self.assertEqual(
            resultado.numero_partes,
            (len(resultado.texto_sanitizado) + 4095) // 4096,
        )

    def test_dividir_mensagem_limite_exato(self) -> None:
        texto = "x" * (4096 * 2 + 10)
        partes = dividir_mensagem(texto)
        self.assertEqual(len(partes), 3)
        self.assertTrue(all(len(parte) <= 4096 for parte in partes))
        self.assertEqual("".join(partes), texto)
        self.assertEqual(dividir_mensagem(""), [""])

    def test_multipart_foto_e_documento(self) -> None:
        foto = self.base / "evidencia.png"
        foto.write_bytes(b"\x89PNG\r\n\x1a\nCONTEUDO")
        abertura = FakeAbertura()
        resultado = enviar_foto_telegram(
            self.TOKEN,
            7,
            foto,
            legenda="foto com usuario@exemplo.com e AKIAIOSFODNN7EXAMPLE",
            abrir=abertura,
        )
        self.assertTrue(resultado.ok)
        self.assertEqual(resultado.metodo, "sendPhoto")
        requisicao, timeout = abertura.chamadas[0]
        self.assertGreater(timeout, 0)
        self.assertTrue(requisicao.full_url.endswith("/sendPhoto"))
        content_type = requisicao.headers.get("Content-type") or requisicao.headers.get("Content-Type")
        self.assertTrue(content_type.startswith("multipart/form-data; boundary="))
        corpo = requisicao.data
        self.assertIn(b'name="chat_id"', corpo)
        self.assertIn(b'name="photo"', corpo)
        self.assertIn(b"filename=\"evidencia.png\"", corpo)
        self.assertIn(b"\x89PNG\r\n\x1a\nCONTEUDO", corpo)
        self.assertIn(b'name="caption"', corpo)
        self.assertNotIn(b"usuario@exemplo.com", corpo)
        self.assertNotIn(b"AKIAIOSFODNN7EXAMPLE", corpo)
        self.assertIn(b"[REDACTED_", corpo)

        documento = self.base / "relatorio.md"
        documento.write_text("# Relatório\n", encoding="utf-8")
        abertura2 = FakeAbertura()
        resultado_doc = enviar_documento_telegram(
            self.TOKEN,
            7,
            documento,
            legenda="resumo",
            nome_arquivo="../entregas/relatorio-final.md",
            abrir=abertura2,
        )
        self.assertEqual(resultado_doc.metodo, "sendDocument")
        req2 = abertura2.chamadas[0][0]
        self.assertIn(b'name="document"', req2.data)
        self.assertIn(b'filename="relatorio-final.md"', req2.data)
        self.assertNotIn("..".encode("utf-8"), req2.data.split(b"filename=")[1].split(b"\r\n")[0])
        self.assertIn("# Relatório".encode("utf-8"), req2.data)

    def test_montar_multipart_deterministico(self) -> None:
        corpo1, tipo1 = montar_multipart_form_data(
            {"chat_id": "1", "caption": "ok"}, "photo", "a.png", b"abc", "image/png"
        )
        corpo2, tipo2 = montar_multipart_form_data(
            {"chat_id": "1", "caption": "ok"}, "photo", "a.png", b"abc", "image/png"
        )
        self.assertEqual(corpo1, corpo2)
        self.assertEqual(tipo1, tipo2)
        boundary = tipo1.split("boundary=", 1)[1]
        self.assertTrue(corpo1.startswith(f"--{boundary}\r\n".encode()))
        self.assertTrue(corpo1.endswith(f"--{boundary}--\r\n".encode()))

    def test_sanitizacao_token_em_todas_excecoes(self) -> None:
        def _http_erro(requisicao, timeout):  # noqa: ANN001
            raise urllib.error.HTTPError(
                requisicao.full_url,
                401,
                f"Unauthorized for {self.TOKEN}",
                {},
                None,
            )

        with self.assertRaises(ErroTelegram) as ctx:
            enviar_telegram(self.TOKEN, 1, "oi", abrir=_http_erro)
        texto = str(ctx.exception)
        self.assertNotIn("SEGREDO_TOKEN_ABCXYZ", texto)
        self.assertNotIn(self.TOKEN, texto)
        self.assertEqual(ctx.exception.codigo, 401)

        def _url_erro(requisicao, timeout):  # noqa: ANN001
            raise urllib.error.URLError(f"falha em https://api.telegram.org/bot{self.TOKEN}/sendMessage")

        with self.assertRaises(ErroTelegram) as ctx_net:
            enviar_telegram(self.TOKEN, 1, "oi", abrir=_url_erro)
        self.assertNotIn("SEGREDO_TOKEN_ABCXYZ", str(ctx_net.exception))
        self.assertEqual(ctx_net.exception.codigo, 2)

        abertura_json = FakeAbertura(respostas=[b"{nao json"])
        with self.assertRaises(ErroTelegram) as ctx_json:
            enviar_telegram(self.TOKEN, 1, "oi", abrir=abertura_json)
        self.assertNotIn("SEGREDO_TOKEN_ABCXYZ", str(ctx_json.exception))

        abertura_negada = FakeAbertura(
            respostas=[
                json.dumps(
                    {"ok": False, "description": f"bad token {self.TOKEN}"}
                ).encode("utf-8")
            ]
        )
        with self.assertRaises(ErroTelegram) as ctx_neg:
            enviar_telegram(self.TOKEN, 1, "oi", abrir=abertura_negada)
        self.assertNotIn("SEGREDO_TOKEN_ABCXYZ", str(ctx_neg.exception))
        self.assertIn("ok diferente de true", str(ctx_neg.exception))

        texto_limpo = sanitizar_token(
            f"erro em https://api.telegram.org/bot{self.TOKEN}/sendMessage", self.TOKEN
        )
        self.assertNotIn("SEGREDO_TOKEN_ABCXYZ", texto_limpo)
        self.assertIn("[REDACTED_TELEGRAM_TOKEN]", texto_limpo)

    def test_egresso_bloqueado_por_residuo_airlock_sem_eco(self) -> None:
        segredo_residual = "Bearer abcdefghijklmnopqrstuvwxyz123456"
        abertura = FakeAbertura()
        with self.assertRaises(ErroAirlockResidual) as ctx:
            enviar_telegram(self.TOKEN, 1, f"conteúdo {segredo_residual}", abrir=abertura)
        self.assertEqual(ctx.exception.codigo, CODIGO_AIRLOCK_RESIDUAL)
        self.assertNotIn("abcdefghijklmnopqrstuvwxyz123456", str(ctx.exception))
        self.assertEqual(abertura.chamadas, [])

        foto = self.base / "f.png"
        foto.write_bytes(b"fake")
        with self.assertRaises(ErroAirlockResidual) as ctx2:
            enviar_foto_telegram(
                self.TOKEN, 1, foto, legenda=f"legenda {segredo_residual}", abrir=FakeAbertura()
            )
        self.assertEqual(ctx2.exception.codigo, 2)
        self.assertNotIn("abcdefghijklmnopqrstuvwxyz123456", str(ctx2.exception))

    def test_parser_anti_ambiguidade(self) -> None:
        ambiguo = interpretar_resposta_decisor("A ou B")
        self.assertFalse(ambiguo.valida)
        self.assertEqual(ambiguo.tipo, "AMBIGUA")
        self.assertFalse(interpretar_resposta_decisor("A / B").valida)
        self.assertEqual(interpretar_resposta_decisor("talvez").tipo, "INDECISA")
        self.assertFalse(interpretar_resposta_decisor("talvez").valida)
        b_sem = interpretar_resposta_decisor("B")
        self.assertFalse(b_sem.valida)
        self.assertEqual(b_sem.tipo, "JUSTIFICATIVA_AUSENTE")
        b_com = interpretar_resposta_decisor("B: risco menor no curto prazo")
        self.assertTrue(b_com.valida)
        self.assertEqual(b_com.letra, "B")
        self.assertIn("risco menor", b_com.justificativa)
        c_sem = interpretar_resposta_decisor("C")
        self.assertFalse(c_sem.valida)
        self.assertEqual(c_sem.tipo, "AJUSTE_AUSENTE")
        c_com = interpretar_resposta_decisor("C: ajustar cabeçalho")
        self.assertTrue(c_com.valida)
        self.assertIn("ajustar", c_com.ajuste)
        a = interpretar_resposta_decisor("A")
        self.assertTrue(a.valida)
        self.assertEqual(a.tipo, "ESCOLHA_UNICA")
        self.assertEqual(a.letra, "A")
        info = interpretar_resposta_decisor("?")
        self.assertTrue(info.valida)
        self.assertEqual(info.tipo, "INFORMACAO")
        com_recomendacao = interpretar_resposta_decisor("", recomendacao="[A] adotar")
        self.assertTrue(com_recomendacao.valida)
        self.assertEqual(com_recomendacao.letra, "A")
        recomendacao_ambigua = interpretar_resposta_decisor("", recomendacao="[A] ou [B]")
        self.assertFalse(recomendacao_ambigua.valida)
        vazia = interpretar_resposta_decisor("")
        self.assertFalse(vazia.valida)

    def test_pausa_d_humano_distinto_do_automatico(self) -> None:
        humano = interpretar_resposta_decisor("[D]")
        self.assertTrue(humano.valida)
        self.assertEqual(humano.tipo, "PAUSA_HUMANA")
        self.assertEqual(humano.origem_pausa, "humano")
        self.assertIn("humano", humano.rotulo.lower())
        self.assertFalse(humano.pausa_automatica)

        auto_eof = interpretar_resposta_decisor("", origem="automatico_eof")
        self.assertEqual(auto_eof.tipo, "PAUSA_AUTOMATICA_EOF")
        self.assertEqual(auto_eof.origem_pausa, "automatico_eof")
        self.assertTrue(auto_eof.pausa_automatica)
        self.assertIn("automático", auto_eof.rotulo)
        self.assertIn("EOF", auto_eof.rotulo)

        auto_timeout = interpretar_resposta_decisor("", origem="automatico_timeout")
        self.assertEqual(auto_timeout.tipo, "PAUSA_AUTOMATICA_TIMEOUT")
        self.assertTrue(auto_timeout.pausa_automatica)
        self.assertIn("timeout", auto_timeout.rotulo.lower())

        self.assertNotEqual(humano.tipo, auto_eof.tipo)
        self.assertNotEqual(auto_eof.tipo, auto_timeout.tipo)
        self.assertNotEqual(humano.rotulo, auto_eof.rotulo)

    def test_enviar_terminal_sanitiza(self) -> None:
        fluxo = io.StringIO()
        limpo = enviar_terminal(
            "relatório token=SEGREDO_TERMINAL_123 para usuario@exemplo.com", fluxo=fluxo
        )
        self.assertNotIn("SEGREDO_TERMINAL_123", fluxo.getvalue())
        self.assertNotIn("usuario@exemplo.com", fluxo.getvalue())
        self.assertIn("[REDACTED_", fluxo.getvalue())
        self.assertTrue(fluxo.getvalue().endswith("\n"))
        self.assertEqual(fluxo.getvalue().rstrip("\n"), limpo)


class TestIsolamentoCore(unittest.TestCase):
    def test_modulos_novos_nao_importam_bora_packs(self) -> None:
        raiz = Path(__file__).resolve().parent.parent / "bora" / "core"
        for nome in ("petreas.py", "pauta.py", "perfil_decisor.py", "notificador.py"):
            arvore = ast.parse((raiz / nome).read_text(encoding="utf-8"))
            importados: list[str] = []
            for node in ast.walk(arvore):
                if isinstance(node, ast.ImportFrom) and node.module:
                    importados.append(node.module)
                elif isinstance(node, ast.Import):
                    importados.extend(alias.name for alias in node.names)
            self.assertFalse(
                any(item.startswith("bora.packs") for item in importados),
                f"{nome} importa bora.packs: {importados}",
            )
            for item in importados:
                if item.startswith("bora."):
                    self.assertTrue(item.startswith("bora.core"), (nome, item))


if __name__ == "__main__":
    unittest.main()
