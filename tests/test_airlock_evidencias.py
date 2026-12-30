"""Testes do Airlock, manifesto de evidências e diff semântico."""

from __future__ import annotations

import ast
import base64
import json
import os
import subprocess
import tempfile
import tomllib
import unittest
from datetime import datetime
from pathlib import Path
from unittest import mock

from bora.core import evidencias as mod_evidencias
from bora.core.airlock import (
    CODIGO_AIRLOCK_RESIDUAL,
    ErroAirlockResidual,
    avaliar_sobre_mascaramento,
    detectar_dado_sensivel_nao_classificado,
    sanitizar_texto_airlock,
    sanitizar_texto_airlock_com_contagem,
    sanitizar_texto_airlock_com_envelope,
    validar_allowlist_airlock,
    verificar_residual_airlock,
)
from bora.core.diff_semantico import (
    capturar_diff_semantico,
    gerar_diff_semantico_estruturado,
)
from bora.core.evidencias import (
    estampar_ancora_manifesto_evidencias,
    gerar_manifesto_evidencias,
    ler_ancora_manifesto_evidencias,
    verificar_integridade_evidencias,
)


class TestAirlock(unittest.TestCase):
    def test_mascara_padroes_conhecidos_com_contagem(self) -> None:
        texto = (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIEowIBAAKCAQEA\n"
            "-----END RSA PRIVATE KEY-----\n"
            "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0."
            "abcdefghijklmnop\n"
            "aws AKIAIOSFODNN7EXAMPLE\n"
            "gh ghp_abcdefghijklmnopqrstuvwxyz1234567890\n"
            "sk sk-abcdefghijklmnopqrstuvwx\n"
            "google AIzaSyA1234567890abcdefghijklmnopqrstuv\n"
            "slack xoxb-1234567890-abcdefghijkl\n"
            "telegram 123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi\n"
            "cnpj 12.345.678/0001-95 e 12345678000195\n"
            "url https://usuario:senha@exemplo.com.br/path\n"
            "password = 'segredo123'\n"
            "token = 123\n"
            "cpf 123.456.789-09 e 12345678901\n"
            "fone (11) 98765-4321\n"
            "email usuario@exemplo.com\n"
        )
        sanitizado, contagem = sanitizar_texto_airlock_com_contagem(texto)
        for proibido in (
            "MIIEowIBAAKCAQEA",
            "eyJhbGciOiJIUzI1NiJ9",
            "AKIAIOSFODNN7EXAMPLE",
            "ghp_abcdefghijklmnopqrstuvwxyz",
            "sk-abcdefghijklmnopqrstuvwx",
            "AIzaSyA1234567890abcdefghijklmnopqrstuv",
            "xoxb-1234567890-abcdefghijkl",
            "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi",
            "12.345.678/0001-95",
            "12345678000195",
            "usuario:senha",
            "segredo123",
            "123.456.789-09",
            "12345678901",
            "(11) 98765-4321",
            "usuario@exemplo.com",
        ):
            self.assertNotIn(proibido, sanitizado)
        self.assertIn("token = 123", sanitizado)
        self.assertIn("[REDACTED_PEM]", sanitizado)
        self.assertIn("[REDACTED_JWT]", sanitizado)
        self.assertIn("[REDACTED_AWS]", sanitizado)
        self.assertIn("[REDACTED_TOKEN]", sanitizado)
        self.assertIn("[REDACTED_CNPJ]", sanitizado)
        self.assertIn("[REDACTED_CREDENCIAL]", sanitizado)
        self.assertIn("[REDACTED_ATRIBUICAO]", sanitizado)
        self.assertIn("[REDACTED_CPF]", sanitizado)
        self.assertIn("[REDACTED_TELEFONE]", sanitizado)
        self.assertIn("[REDACTED_EMAIL]", sanitizado)
        self.assertGreater(int(contagem), 15)
        self.assertEqual(contagem.total, int(contagem))
        self.assertEqual(contagem["total"], int(contagem))
        self.assertGreater(contagem.por_categoria["pem"], 0)
        self.assertEqual(sanitizar_texto_airlock("nada sensível"), "nada sensível")

    def test_cnpj_mascarado_antes_de_cpf_e_telefone(self) -> None:
        sanitizado, contagem = sanitizar_texto_airlock_com_contagem(
            "CNPJ 12.345.678/0001-95 e 12345678000195"
        )
        self.assertEqual(sanitizado.count("[REDACTED_CNPJ]"), 2)
        self.assertEqual(contagem.por_categoria.get("cnpj"), 2)
        self.assertNotIn("cpf", contagem.por_categoria)
        self.assertNotIn("telefone", contagem.por_categoria)

    def test_atribuicao_preserva_numerico_e_mascara_texto(self) -> None:
        texto = "token = 123\nsenha: abcdef\napi_key = 'valor'\n"
        sanitizado, contagem = sanitizar_texto_airlock_com_contagem(texto)
        self.assertIn("token = 123", sanitizado)
        self.assertIn("senha: [REDACTED_ATRIBUICAO]", sanitizado)
        self.assertIn("api_key = '[REDACTED_ATRIBUICAO]'", sanitizado)
        self.assertEqual(contagem.por_categoria.get("atribuicao"), 2)

    def test_excecoes_protegidas_e_listadas_no_envelope(self) -> None:
        excecoes = {
            "ignorar_termos": ["Relatório Técnico"],
            "ignorar_padroes": [r"^Código Interno$"],
        }
        texto = (
            "Relatório Técnico\n"
            "Código Interno\n"
            'api_key = "Relatório Técnico"; contato usuario@exemplo.com'
        )
        sanitizado, contagem = sanitizar_texto_airlock_com_contagem(
            texto, excecoes
        )
        self.assertIn("Relatório Técnico", sanitizado)
        self.assertIn("Código Interno", sanitizado)
        self.assertNotIn("usuario@exemplo.com", sanitizado)
        self.assertEqual(
            set(contagem.excecoes_aplicadas),
            {"Relatório Técnico", r"^Código Interno$"},
        )
        envelope = sanitizar_texto_airlock_com_envelope(texto, excecoes)
        self.assertEqual(envelope["schema_version"], 1)
        self.assertEqual(envelope["origem"], "bora.core.airlock:sanitizar_texto_airlock")
        self.assertEqual(len(envelope["hash_referencia"]), 64)
        self.assertIn("excecoes_aplicadas", envelope)
        self.assertEqual(
            set(envelope["excecoes_aplicadas"]),
            {"Relatório Técnico", r"^Código Interno$"},
        )
        self.assertIsNotNone(datetime.fromisoformat(envelope["timestamp_iso_local"]).utcoffset())
        self.assertEqual(envelope["texto"], sanitizado)

    def test_validar_allowlist_rejeita_sensiveis_e_regex_amplas(self) -> None:
        for entrada in (
            "-----BEGIN PRIVATE KEY-----",
            "AKIAIOSFODNN7EXAMPLE",
            "ghp_abcdefghijklmnopqrstuvwxyz1234567890",
            "123.456.789-09",
            "12.345.678/0001-95",
            "usuario@exemplo.com",
            "(11) 98765-4321",
        ):
            with self.subTest(entrada=entrada):
                resultado = validar_allowlist_airlock(
                    ignorar_termos=[entrada]
                )
                self.assertIsNotNone(resultado.erro_critico)
                self.assertEqual(resultado.termos, ())
        for padrao in (".*", ".+", "[A-Za-z]+", r"\d{11}", "a|b", "("):
            with self.subTest(padrao=padrao):
                resultado = validar_allowlist_airlock(
                    ignorar_padroes=[padrao]
                )
                self.assertIsNotNone(resultado.erro_critico)
                self.assertEqual(resultado.padroes, ())
                self.assertTrue(resultado.erros)
        valido = validar_allowlist_airlock(
            ["Relatório Técnico"], [r"^Código Interno$"]
        )
        self.assertIsNone(valido.erro_critico)
        self.assertEqual(valido.termos, ("Relatório Técnico",))
        self.assertEqual(valido.padroes, (r"^Código Interno$",))

    def test_sobre_mascaramento_alerta_quando_todo_conteudo_vira_mascara(self) -> None:
        original = "usuario@exemplo.com"
        sanitizado = sanitizar_texto_airlock(original)
        alerta = avaliar_sobre_mascaramento(original, sanitizado)
        self.assertIsNotNone(alerta)
        self.assertIn("sobre-mascaramento", alerta)
        misto = sanitizar_texto_airlock("contato usuario@exemplo.com fim")
        self.assertIsNone(avaliar_sobre_mascaramento("contato usuario@exemplo.com fim", misto))

    def test_detectar_residual_ignora_hashes_caminhos_e_camel_case(self) -> None:
        hash_hex = "a" * 64
        caminho = "docs/auditoria/consolidado/plano-implementacao-ciclo-01.md"
        camel = "IdentificadorCamelCaseMuitoLongoParaDeteccaoDeSeguranca"
        texto_limpo = "\n".join((hash_hex, caminho, camel))
        self.assertEqual(
            detectar_dado_sensivel_nao_classificado(texto_limpo), []
        )
        segredo = base64.b64encode(
            b"conteudo base64 secreto bem longo 123456"
        ).decode("ascii")
        texto_residual = (
            "linha normal\n"
            f"Authorization: Bearer {segredo}\n"
            f"x-api-key: credencialGenerica12345\n"
        )
        deteccoes = detectar_dado_sensivel_nao_classificado(texto_residual)
        self.assertTrue(deteccoes)
        categorias = {item.categoria for item in deteccoes}
        self.assertIn("credencial_generica", categorias)
        with self.assertRaises(ErroAirlockResidual) as ctx:
            verificar_residual_airlock(texto_residual, "arquivo.txt")
        erro = ctx.exception
        self.assertEqual(erro.codigo, CODIGO_AIRLOCK_RESIDUAL)
        self.assertEqual(erro.codigo, 2)
        mensagem = str(erro)
        self.assertIn("arquivo.txt:2", mensagem)
        self.assertIn("credencial_generica", mensagem)
        self.assertNotIn(segredo, mensagem)
        self.assertNotIn(segredo[:8], mensagem)
        self.assertNotIn("credencialGenerica", mensagem)


class TestEvidencias(unittest.TestCase):
    def _projeto(self, tmp: str) -> Path:
        raiz = Path(tmp) / "projeto"
        (raiz / ".git").mkdir(parents=True)
        evidencias = raiz / "evidencias"
        evidencias.mkdir()
        (evidencias / "indicadores.csv").write_text(
            "trimestre,valor\n1,10\n2,20\n", encoding="utf-8"
        )
        (evidencias / "notas.md").write_text(
            "nota original\n", encoding="utf-8"
        )
        return raiz

    def test_gerar_manifesto_com_envelope_e_estado_protegido(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raiz = self._projeto(tmp)
            resultado = gerar_manifesto_evidencias(raiz, "01")
            self.assertTrue(resultado.ok)
            self.assertEqual(resultado.status, "SELADO")
            caminho = (
                raiz / ".git" / "bora" / "ciclos" / "01"
                / "_manifesto_evidencias.json"
            )
            self.assertEqual(resultado.caminho, caminho)
            self.assertTrue(caminho.is_file())
            dados = json.loads(caminho.read_text(encoding="utf-8"))
            for campo in (
                "schema_version",
                "origem",
                "hash_referencia",
                "timestamp_iso_local",
                "status",
                "hash_anterior",
                "hash_conteudo",
                "arquivos",
            ):
                self.assertIn(campo, dados)
            self.assertEqual(dados["schema_version"], 1)
            self.assertEqual(dados["hash_referencia"], dados["hash_conteudo"])
            self.assertEqual(len(dados["hash_anterior"]), 64)
            self.assertIn("evidencias/indicadores.csv", dados["arquivos"])
            self.assertIn("evidencias/notas.md", dados["arquivos"])
            self.assertEqual(
                len(dados["arquivos"]["evidencias/notas.md"]["sha256"]), 64
            )
            self.assertIsNotNone(
                datetime.fromisoformat(dados["timestamp_iso_local"]).utcoffset()
            )
            verificacao = verificar_integridade_evidencias(raiz, "01")
            self.assertTrue(verificacao.ok)
            self.assertEqual(verificacao.status, "INTEGRO")

    def test_manifesto_nunca_e_regenerado_a_partir_da_arvore(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raiz = self._projeto(tmp)
            primeiro = gerar_manifesto_evidencias(raiz, "01")
            self.assertTrue(primeiro.ok)
            caminho = primeiro.caminho
            conteudo_original = caminho.read_text(encoding="utf-8")
            (raiz / "evidencias" / "notas.md").write_text(
                "nota adulterada\n", encoding="utf-8"
            )
            segundo = gerar_manifesto_evidencias(raiz, "01")
            self.assertTrue(segundo.ok)
            self.assertEqual(segundo.status, "JA_EXISTE")
            self.assertEqual(segundo.hash_conteudo, primeiro.hash_conteudo)
            self.assertEqual(caminho.read_text(encoding="utf-8"), conteudo_original)
            verificado = verificar_integridade_evidencias(raiz, "01")
            self.assertFalse(verificado.ok)
            self.assertEqual(verificado.status, "BLOQUEADO")
            self.assertIn("evidencias/notas.md", verificado.modificados)
            self.assertTrue(verificado.fis)

    def test_verificar_detecta_modificacao_remocao_e_adicao(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raiz = self._projeto(tmp)
            gerar_manifesto_evidencias(raiz, "01")
            notas = raiz / "evidencias" / "notas.md"
            original = notas.read_text(encoding="utf-8")
            notas.write_text("alterado\n", encoding="utf-8")
            modificado = verificar_integridade_evidencias(raiz, "01")
            self.assertFalse(modificado.ok)
            self.assertIn("evidencias/notas.md", modificado.modificados)
            notas.write_text(original, encoding="utf-8")
            (raiz / "evidencias" / "indicadores.csv").unlink()
            removido = verificar_integridade_evidencias(raiz, "01")
            self.assertFalse(removido.ok)
            self.assertIn("evidencias/indicadores.csv", removido.removidos)
            (raiz / "evidencias" / "indicadores.csv").write_text(
                "trimestre,valor\n1,10\n2,20\n", encoding="utf-8"
            )
            (raiz / "evidencias" / "novo.txt").write_text(
                "novo\n", encoding="utf-8"
            )
            adicionado = verificar_integridade_evidencias(raiz, "01")
            self.assertFalse(adicionado.ok)
            self.assertIn("evidencias/novo.txt", adicionado.adicionados)
            for fis in adicionado.fis:
                self.assertRegex(fis, r"^FIS-\d{3}$")

    def test_manifesto_ausente_ou_corrompido_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raiz = self._projeto(tmp)
            ausente = verificar_integridade_evidencias(raiz, "01")
            self.assertFalse(ausente.ok)
            self.assertEqual(ausente.status, "BLOQUEADO")
            self.assertTrue(ausente.fis)
            caminho = (
                raiz / ".git" / "bora" / "ciclos" / "01"
                / "_manifesto_evidencias.json"
            )
            caminho.parent.mkdir(parents=True, exist_ok=True)
            caminho.write_text("{json corrompido", encoding="utf-8")
            corrompido = verificar_integridade_evidencias(raiz, "01")
            self.assertFalse(corrompido.ok)
            self.assertEqual(corrompido.status, "BLOQUEADO")
            geracao = gerar_manifesto_evidencias(raiz, "01")
            self.assertFalse(geracao.ok)
            self.assertEqual(geracao.status, "BLOQUEADO")
            self.assertEqual(caminho.read_text(encoding="utf-8"), "{json corrompido")

    def test_ancora_duravel_impede_regravacao_do_manifesto(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raiz = self._projeto(tmp)
            gerado = gerar_manifesto_evidencias(raiz, "01")
            self.assertTrue(gerado.ok)
            caminho_ancora = estampar_ancora_manifesto_evidencias(raiz, "01")
            self.assertTrue(caminho_ancora.is_file())
            self.assertEqual(
                ler_ancora_manifesto_evidencias(raiz, "01"),
                gerado.hash_conteudo,
            )
            self.assertTrue(verificar_integridade_evidencias(raiz, "01").ok)
            with self.assertRaises(ValueError):
                estampar_ancora_manifesto_evidencias(raiz, "01", "f" * 64)
            outro_projeto = Path(tmp) / "outro"
            (outro_projeto / ".git").mkdir(parents=True)
            (outro_projeto / "evidencias").mkdir()
            (outro_projeto / "evidencias" / "outra.txt").write_text(
                "outra\n", encoding="utf-8"
            )
            outro = gerar_manifesto_evidencias(outro_projeto, "01")
            self.assertTrue(outro.ok)
            manifesto = gerado.caminho
            manifesto.write_text(
                outro.caminho.read_text(encoding="utf-8"), encoding="utf-8"
            )
            divergente = verificar_integridade_evidencias(raiz, "01")
            self.assertFalse(divergente.ok)
            self.assertEqual(divergente.status, "BLOQUEADO")
            self.assertIn("âncora", divergente.erro or "")
            self.assertTrue(divergente.fis)
            manifesto.unlink()
            sem_manifesto = verificar_integridade_evidencias(raiz, "01")
            self.assertFalse(sem_manifesto.ok)
            self.assertEqual(sem_manifesto.status, "BLOQUEADO")
            self.assertTrue(sem_manifesto.fis)
            regeneracao = gerar_manifesto_evidencias(raiz, "01")
            self.assertFalse(regeneracao.ok)
            self.assertEqual(regeneracao.status, "BLOQUEADO")
            self.assertFalse(manifesto.exists())

    def test_hashes_alheios_no_manifesto_duravel_nao_se_tornam_ancora(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raiz = self._projeto(tmp)
            manifesto_md = (
                raiz / "docs" / "ciclos" / "ciclo-01" / "manifesto.md"
            )
            manifesto_md.parent.mkdir(parents=True)
            manifesto_md.write_text(
                "# Manifesto do Ciclo 01\n\n"
                f"- **Commit base:** {'a' * 64}\n"
                f"- **Commit final:** {'b' * 64}\n"
                f"- **Plano durável:** `plano.md` (sha256: {'c' * 64})\n"
                f"- **Deliberação durável:** `deliberacao.md` (sha256: {'d' * 64})\n",
                encoding="utf-8",
            )
            self.assertIsNone(ler_ancora_manifesto_evidencias(raiz, "01"))
            gerado = gerar_manifesto_evidencias(raiz, "01")
            self.assertTrue(gerado.ok)
            self.assertEqual(gerado.status, "SELADO")
            caminho_ancora = estampar_ancora_manifesto_evidencias(raiz, "01")
            self.assertTrue(caminho_ancora.is_file())
            self.assertEqual(
                ler_ancora_manifesto_evidencias(raiz, "01"),
                gerado.hash_conteudo,
            )
            verificado = verificar_integridade_evidencias(raiz, "01")
            self.assertTrue(verificado.ok)
            self.assertEqual(verificado.status, "INTEGRO")

    def test_followlinks_false_ignora_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raiz = self._projeto(tmp)
            externo = Path(tmp) / "externo.txt"
            externo.write_text("fora do projeto\n", encoding="utf-8")
            (raiz / "evidencias" / "link.txt").symlink_to(externo)
            gerado = gerar_manifesto_evidencias(raiz, "01")
            self.assertTrue(gerado.ok)
            self.assertNotIn("evidencias/link.txt", gerado.manifesto["arquivos"])
            self.assertTrue(any("symlink" in aviso for aviso in gerado.avisos))

    def test_detectar_metadados_e_copia_sanitizada(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raiz = self._projeto(tmp)
            imagem = raiz / "evidencias" / "foto.jpg"
            imagem.write_bytes(b"conteudo-imagem-original")
            processo_json = subprocess.CompletedProcess(
                args=[],
                returncode=0,
                stdout=json.dumps(
                    [{"GPSLatitude": "-23.5", "Make": "CameraX"}]
                ),
                stderr="",
            )
            with mock.patch(
                "bora.core.evidencias.shutil.which", return_value="/usr/bin/exiftool"
            ):
                with mock.patch(
                    "bora.core.evidencias.subprocess.run",
                    return_value=processo_json,
                ) as executado:
                    gerado = gerar_manifesto_evidencias(raiz, "01")
                    self.assertTrue(gerado.ok)
                    self.assertTrue(any("GPS" in aviso for aviso in gerado.avisos))
                    chamada = executado.call_args
                    self.assertEqual(chamada.kwargs["shell"], False)
                    self.assertIn("timeout", chamada.kwargs)
                    self.assertEqual(chamada.args[0][0], "/usr/bin/exiftool")

            destino = Path(tmp) / "egresso" / "foto.jpg"
            with mock.patch(
                "bora.core.evidencias.shutil.which", return_value="/usr/bin/exiftool"
            ):
                with mock.patch(
                    "bora.core.evidencias.subprocess.run",
                    return_value=subprocess.CompletedProcess(
                        args=[], returncode=0, stdout="", stderr=""
                    ),
                ) as executado:
                    copia = mod_evidencias.copiar_evidencia_sanitizada(
                        imagem, destino
                    )
            self.assertTrue(copia.ok)
            self.assertTrue(destino.is_file())
            self.assertEqual(destino.read_bytes(), b"conteudo-imagem-original")
            self.assertEqual(imagem.read_bytes(), b"conteudo-imagem-original")
            args = executado.call_args.args[0]
            self.assertIn(str(destino), args)
            self.assertNotIn(str(imagem), args)
            self.assertEqual(executado.call_args.kwargs["shell"], False)
            self.assertIn("timeout", executado.call_args.kwargs)
            mesma = mod_evidencias.copiar_evidencia_sanitizada(imagem, imagem)
            self.assertFalse(mesma.ok)

            with mock.patch(
                "bora.core.evidencias.shutil.which", return_value=None
            ):
                copia_sem_tool = mod_evidencias.copiar_evidencia_sanitizada(
                    imagem, Path(tmp) / "egresso" / "foto2.jpg"
                )
            self.assertTrue(copia_sem_tool.ok)
            self.assertEqual(
                copia_sem_tool.status, "COPIADO_COM_AVISO"
            )
            self.assertIn("exiftool", copia_sem_tool.ferramentas_ausentes)


class TestDiffSemantico(unittest.TestCase):
    def test_diff_json_lista_chaves_exatas_e_deterministico(self) -> None:
        anterior = json.dumps(
            {"a": 1, "b": {"x": "velho", "y": 2}, "remover": True}
        )
        novo = json.dumps(
            {"a": 2, "b": {"x": "novo", "z": 3}, "adicionar": [1, 2]}
        )
        estruturado = gerar_diff_semantico_estruturado(
            anterior, novo, extensao=".json"
        )
        self.assertIsNone(estruturado["erro"])
        self.assertEqual(
            [item["chave"] for item in estruturado["chaves_adicionadas"]],
            ["adicionar[0]", "adicionar[1]", "b.z"],
        )
        self.assertEqual(
            [item["chave"] for item in estruturado["chaves_removidas"]],
            ["b.y", "remover"],
        )
        self.assertEqual(
            [item["chave"] for item in estruturado["chaves_alteradas"]],
            ["a", "b.x"],
        )
        resumo = capturar_diff_semantico(anterior, novo, extensao=".json")
        self.assertEqual(
            resumo, capturar_diff_semantico(anterior, novo, extensao=".json")
        )
        self.assertIn("b.z", resumo)
        self.assertIn("b.x", resumo)
        self.assertIn("remover", resumo)

    def test_diff_csv_lista_celulas_alteradas(self) -> None:
        anterior = "nome,valor,obs\nA,10,ok\nB,20,fim\n"
        novo = "nome,valor,obs\nA,12,ok\nC,30,novo\n"
        estruturado = gerar_diff_semantico_estruturado(
            anterior, novo, extensao=".csv"
        )
        self.assertIsNone(estruturado["erro"])
        self.assertIn(
            {
                "linha": 2,
                "coluna": "valor",
                "antes": "10",
                "depois": "12",
            },
            estruturado["celulas_alteradas"],
        )
        self.assertIn(
            {
                "linha": 3,
                "coluna": "nome",
                "antes": "B",
                "depois": "C",
            },
            estruturado["celulas_alteradas"],
        )
        resumo = estruturado["resumo"]
        self.assertIn("linha 2", resumo)
        self.assertIn('"valor"', resumo)
        self.assertIn("10", resumo)
        self.assertIn("12", resumo)

    def test_diff_xml_detecta_atributo_e_texto(self) -> None:
        anterior = '<raiz><item id="1">antigo</item><extra>x</extra></raiz>'
        novo = '<raiz><item id="2">novo</item></raiz>'
        estruturado = gerar_diff_semantico_estruturado(
            anterior, novo, extensao=".xml"
        )
        self.assertIsNone(estruturado["erro"])
        chaves_alteradas = {
            item["chave"] for item in estruturado["chaves_alteradas"]
        }
        self.assertIn("raiz/item/@id", chaves_alteradas)
        self.assertIn("raiz/item/text()", chaves_alteradas)
        chaves_removidas = {
            item["chave"] for item in estruturado["chaves_removidas"]
        }
        self.assertIn("raiz/extra/text()", chaves_removidas)

    def test_diff_yaml_simples_sem_dependencia_externa(self) -> None:
        anterior = (
            "servico:\n"
            "  porta: 8080\n"
            "  nome: antigo\n"
            "remover: true\n"
        )
        novo = (
            "servico:\n"
            "  porta: 9090\n"
            "  nome: novo\n"
            "  debug: false\n"
            "extra: [1, 2]\n"
        )
        estruturado = gerar_diff_semantico_estruturado(
            anterior, novo, extensao=".yaml"
        )
        self.assertIsNone(estruturado["erro"])
        self.assertEqual(estruturado["formato"], "yaml")
        adicionadas = {
            item["chave"] for item in estruturado["chaves_adicionadas"]
        }
        removidas = {
            item["chave"] for item in estruturado["chaves_removidas"]
        }
        alteradas = {
            item["chave"] for item in estruturado["chaves_alteradas"]
        }
        self.assertIn("servico.debug", adicionadas)
        self.assertIn("extra[0]", adicionadas)
        self.assertIn("remover", removidas)
        self.assertIn("servico.porta", alteradas)
        self.assertIn("servico.nome", alteradas)

    def test_diff_arquivos_e_formato_nao_suportado(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            a = Path(tmp) / "dados.json"
            b = Path(tmp) / "dados2.json"
            a.write_text('{"x": 1}', encoding="utf-8")
            b.write_text('{"x": 2}', encoding="utf-8")
            resumo = capturar_diff_semantico(a, b)
            self.assertIn("~ x", resumo)
            self.assertIn("1", resumo)
            self.assertIn("2", resumo)
        nao_suportado = gerar_diff_semantico_estruturado(
            "texto", "outro", extensao=".txt"
        )
        self.assertIsNotNone(nao_suportado["erro"])
        self.assertIn("formato não suportado", nao_suportado["resumo"])


class TestIsolamentoEtapa(unittest.TestCase):
    def test_core_nao_importa_packs_e_pyproject_minimo(self) -> None:
        raiz = Path(__file__).resolve().parents[1]
        for arquivo in sorted((raiz / "bora" / "core").rglob("*.py")):
            arvore = ast.parse(arquivo.read_text(encoding="utf-8"))
            for no in ast.walk(arvore):
                if isinstance(no, ast.Import):
                    for alias in no.names:
                        self.assertFalse(
                            alias.name.startswith("bora.packs"), f"{arquivo}"
                        )
                elif isinstance(no, ast.ImportFrom):
                    modulo = no.module or ""
                    self.assertFalse(
                        modulo.startswith("bora.packs"), f"{arquivo}"
                    )
        with (raiz / "pyproject.toml").open("rb") as arquivo:
            dados = tomllib.load(arquivo)
        self.assertEqual(
            dados["project"]["dependencies"], ["rich>=13.7.0,<15.0.0"]
        )
        self.assertTrue(
            (raiz / "bora" / "core" / "airlock.py").is_file()
        )
        self.assertTrue(
            (raiz / "bora" / "core" / "evidencias.py").is_file()
        )
        self.assertTrue(
            (raiz / "bora" / "core" / "diff_semantico.py").is_file()
        )


if __name__ == "__main__":
    unittest.main()
