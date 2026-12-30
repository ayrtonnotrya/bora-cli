#!/usr/bin/env python3
"""Sensor determinístico de citações, estrutura editorial e anti-fabricação.

Valida seções obrigatórias, referências a tabelas/anexos, ausência de
placeholders residuais e bloqueia dados fabricados sobre itens marcados
``INCERTEZA_FACTUAL`` sem confirmação registrada na Rodada 0. Emite JSON no
contrato DTC-001 usando apenas a biblioteca padrão.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import unicodedata
from datetime import datetime
from pathlib import Path

SCHEMA_VERSION = 1
ORIGEM = "bora.packs.relatorio.sensores.citacoes_estrutura"
STATUS_APROVADO = "APROVADO"
STATUS_BLOQUEADO = "BLOQUEADO"
STATUS_NAO_APLICAVEL = "NAO_APLICAVEL"
STATUS_FERRAMENTA_AUSENTE = "FERRAMENTA_AUSENTE"

SELO_LIMPO = "STATUS_CITACOES_ESTRUTURA_LIMPA"
SELO_BLOQUEADO = "STATUS_CITACOES_ESTRUTURA_BLOQUEADA"
SELO_NAO_APLICAVEL = "STATUS_CITACOES_ESTRUTURA_NAO_APLICAVEL"
SELO_ERRO = "STATUS_CITACOES_ESTRUTURA_ERRO"

EXTENSOES_RELATORIO = {".md", ".typ", ".txt"}
DIRETORIOS_RELATORIO = ("modelo", "saida")
DIRETORIOS_IGNORADOS = {".bora", ".git", "evidencias", "fixtures_eval", "__pycache__"}

_PLACEHOLDER_RE = re.compile(
    r"(?i)(\bTBD\b|\bTODO\b|\bFIXME\b|\?\?\?|\{SIGLA_[A-Z0-9_]+\})"
)
_INCERTEZA_RE = re.compile(
    r"(INCERTEZA_FACTUAL|INLEGIVEL|ILEGIVEL|ILEGÍVEL|INCERTA|BORRAD[OA])",
    re.IGNORECASE,
)
_ID_INCERTEZA_RE = re.compile(r"\b[A-Z]{2,}-\d{3}\b")
_NUMERO_RE = re.compile(r"\d[\d.,]*")
_PENDENCIA_RE = re.compile(
    r"(?i)(\bTBD\b|\bTODO\b|\bFIXME\b|\?\?\?|a\s+confirmar|pendente|preencher|preenchimento)"
)
_HEADING_MD_RE = re.compile(r"^\s{0,3}#{1,6}\s+(.+?)\s*$")
_HEADING_TYP_RE = re.compile(r"^\s*=+\s+(.+?)\s*$")
_TABELA_REF_RE = re.compile(r"\bTabela\s+(\d+)\b", re.IGNORECASE)
_ANEXO_REF_RE = re.compile(r"\bAnexo\s+([A-Za-z0-9])\b", re.IGNORECASE)
_LINHA_TABELA_RE = re.compile(r"^\s*\|.*\|\s*$")


def _timestamp_iso_local() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _arg(argv: list[str], nome: str, padrao: str = "") -> str:
    try:
        indice = argv.index(nome)
    except ValueError:
        return padrao
    if indice + 1 < len(argv):
        return argv[indice + 1]
    return padrao


def _sha256_texto(texto: str) -> str:
    return hashlib.sha256(texto.encode("utf-8")).hexdigest()


def _normalizar(texto: str) -> str:
    sem_acento = "".join(
        caractere
        for caractere in unicodedata.normalize("NFD", texto)
        if unicodedata.category(caractere) != "Mn"
    )
    return re.sub(r"\s+", " ", sem_acento).strip().lower()


def verificar_ferramenta_opcional(
    nome: str, args: list[str] | None = None, timeout_s: float = 30.0
) -> dict:
    """Verifica ferramenta opcional via shutil.which sem mascarar ausência."""
    binario = shutil.which(nome)
    if binario is None:
        return {
            "ferramenta": nome,
            "status": STATUS_FERRAMENTA_AUSENTE,
            "disponivel": False,
            "caminho": None,
            "returncode": None,
            "detalhe": f"{nome} não encontrado no PATH",
        }
    comando = [binario, *(args if args is not None else ["--version"])]
    try:
        processo = subprocess.run(
            comando,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            shell=False,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "ferramenta": nome,
            "status": STATUS_FERRAMENTA_AUSENTE,
            "disponivel": False,
            "caminho": binario,
            "returncode": None,
            "detalhe": f"falha ao executar {nome}: {type(exc).__name__}",
        }
    return {
        "ferramenta": nome,
        "status": "OK" if processo.returncode == 0 else "ERRO",
        "disponivel": True,
        "caminho": binario,
        "returncode": processo.returncode,
        "detalhe": f"{nome} executado com código {processo.returncode}",
    }


def adaptador_renderizacao(
    ferramenta: str,
    entrada: str | Path,
    saida: str | Path | None = None,
    timeout_s: float = 60.0,
) -> dict:
    """Adaptador opcional de renderização (typst/pandoc) com degradação segura."""
    if ferramenta not in ("typst", "pandoc"):
        return {
            "ferramenta": ferramenta,
            "status": "ERRO",
            "disponivel": False,
            "detalhe": "ferramenta de renderização não suportada",
        }
    binario = shutil.which(ferramenta)
    if binario is None:
        return {
            "ferramenta": ferramenta,
            "status": STATUS_FERRAMENTA_AUSENTE,
            "disponivel": False,
            "returncode": None,
            "detalhe": f"{ferramenta} ausente; renderização opcional indisponível",
        }
    if saida is None:
        return {
            "ferramenta": ferramenta,
            "status": "ERRO",
            "disponivel": True,
            "returncode": None,
            "detalhe": "destino de saída obrigatório",
        }
    if ferramenta == "typst":
        comando = [binario, "compile", str(entrada), str(saida)]
    else:
        comando = [binario, str(entrada), "-o", str(saida), "--standalone"]
    try:
        processo = subprocess.run(
            comando,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            shell=False,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "ferramenta": ferramenta,
            "status": "ERRO",
            "disponivel": True,
            "returncode": None,
            "detalhe": f"falha ao executar {ferramenta}: {type(exc).__name__}",
        }
    return {
        "ferramenta": ferramenta,
        "status": "OK" if processo.returncode == 0 else "ERRO",
        "disponivel": True,
        "returncode": processo.returncode,
        "detalhe": f"{ferramenta} finalizou com código {processo.returncode}",
    }


def adaptador_estilo_vale(
    arquivo: str | Path, timeout_s: float = 30.0
) -> dict:
    """Adaptador opcional do ``vale`` com degradação para FERRAMENTA_AUSENTE."""
    binario = shutil.which("vale")
    if binario is None:
        return {
            "ferramenta": "vale",
            "status": STATUS_FERRAMENTA_AUSENTE,
            "disponivel": False,
            "returncode": None,
            "achados": [],
            "detalhe": "vale ausente; checagem editorial opcional indisponível",
        }
    try:
        processo = subprocess.run(
            [binario, "--output=JSON", str(arquivo)],
            capture_output=True,
            text=True,
            timeout=timeout_s,
            shell=False,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "ferramenta": "vale",
            "status": "ERRO",
            "disponivel": True,
            "returncode": None,
            "achados": [],
            "detalhe": f"falha ao executar vale: {type(exc).__name__}",
        }
    return {
        "ferramenta": "vale",
        "status": "OK" if processo.returncode == 0 else "ERRO",
        "disponivel": True,
        "returncode": processo.returncode,
        "achados": [],
        "detalhe": f"vale finalizou com código {processo.returncode}",
    }


def _arquivos_relatorio(projeto: Path) -> list[Path]:
    encontrados: list[Path] = []
    for nome_dir in DIRETORIOS_RELATORIO:
        base = projeto / nome_dir
        if not base.is_dir() or base.is_symlink():
            continue
        for pasta, subpastas, nomes in os.walk(base, followlinks=False):
            pasta_path = Path(pasta)
            subpastas[:] = sorted(
                sub
                for sub in subpastas
                if sub not in DIRETORIOS_IGNORADOS
                and not (pasta_path / sub).is_symlink()
            )
            for nome in sorted(nomes):
                caminho = pasta_path / nome
                if caminho.is_symlink() or not caminho.is_file():
                    continue
                if caminho.suffix.lower() in EXTENSOES_RELATORIO:
                    encontrados.append(caminho)
    return encontrados


def _nome_ciclo(ciclo: str) -> str:
    texto = str(ciclo or "").strip()
    if not texto:
        return "01"
    if texto.isdigit():
        return f"{int(texto):02d}"
    return texto


def _ler_fatos_confirmados(projeto: Path, ciclo: str) -> str:
    caminho = (
        projeto
        / "docs"
        / "ciclos"
        / f"ciclo-{_nome_ciclo(ciclo)}"
        / f"fatos-confirmados-ciclo-{_nome_ciclo(ciclo)}.md"
    )
    if not caminho.is_file():
        return ""
    try:
        return caminho.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _confirmacao_registrada(
    fatos_texto: str, identificador: str, linha: str
) -> bool:
    if not fatos_texto.strip():
        return False
    if identificador and re.search(
        rf"\b{re.escape(identificador)}\b", fatos_texto
    ):
        return True
    tokens = [token for token in _NUMERO_RE.findall(linha) if token.strip(".,")]
    if tokens and any(token in fatos_texto for token in tokens):
        return True
    return False


def _analisar_relatorio(
    projeto: Path,
    arquivo: Path,
    fatos_texto: str,
    ciclo: str = "01",
) -> tuple[list[dict], int, int, int]:
    achados: list[dict] = []
    rel = arquivo.relative_to(projeto).as_posix()
    try:
        texto = arquivo.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return achados, 0, 0, 0
    linhas = texto.splitlines()
    headings: list[str] = []
    headings_normalizados: list[str] = []
    linhas_heading: set[int] = set()
    tem_tabela = False
    for numero, linha in enumerate(linhas, start=1):
        casou_md = _HEADING_MD_RE.match(linha)
        casou_typ = _HEADING_TYP_RE.match(linha)
        if casou_md or casou_typ:
            texto_heading = (casou_md or casou_typ).group(1)
            headings.append(texto_heading)
            headings_normalizados.append(_normalizar(texto_heading))
            linhas_heading.add(numero)
        if _LINHA_TABELA_RE.match(linha):
            tem_tabela = True
    # seções obrigatórias
    ausentes: list[str] = []
    if not any(
        "resumo executivo" in item or "sumario executivo" in item
        for item in headings_normalizados
    ):
        ausentes.append("Resumo Executivo")
    if not any(
        "metodologia" in item or "escopo" in item
        for item in headings_normalizados
    ):
        ausentes.append("Escopo e Metodologia")
    if not any(
        "resultado" in item or "indicador" in item
        for item in headings_normalizados
    ):
        ausentes.append("Resultados")
    if not any(
        "referencia" in item or "fontes" in item
        for item in headings_normalizados
    ):
        ausentes.append("Referências")
    if ausentes:
        achados.append(
            {
                "codigo": "SECAO_OBRIGATORIA_AUSENTE",
                "titulo": "Seções obrigatórias ausentes: " + ", ".join(ausentes),
                "evidencia": f"{rel}:1",
                "exigencia": "Incluir todas as seções obrigatórias do relatório.",
            }
        )
    # referências a tabelas e anexos
    mencoes_tabela: set[str] = set()
    mencoes_anexo: set[str] = set()
    definicoes_anexo: set[str] = set()
    for numero, linha in enumerate(linhas, start=1):
        for casou in _TABELA_REF_RE.finditer(linha):
            if numero not in linhas_heading:
                mencoes_tabela.add(casou.group(1))
        for casou in _ANEXO_REF_RE.finditer(linha):
            letra = casou.group(1).upper()
            if numero in linhas_heading:
                definicoes_anexo.add(letra)
            else:
                mencoes_anexo.add(letra)
    if not mencoes_tabela and not mencoes_anexo:
        achados.append(
            {
                "codigo": "REFERENCIA_TABELA_ANEXO_AUSENTE",
                "titulo": "Relatório sem referência a tabela ou anexo",
                "evidencia": f"{rel}:1",
                "exigencia": (
                    "Referenciar ao menos uma tabela ou anexo rastreável no texto."
                ),
            }
        )
    else:
        if mencoes_tabela and not tem_tabela:
            achados.append(
                {
                    "codigo": "REFERENCIA_TABELA_QUEBRADA",
                    "titulo": (
                        "Referência a Tabela sem tabela correspondente no documento: "
                        + ", ".join(sorted(mencoes_tabela))
                    ),
                    "evidencia": f"{rel}:1",
                    "exigencia": "Incluir a tabela referenciada ou remover a menção.",
                }
            )
        anexos_quebrados = sorted(mencoes_anexo - definicoes_anexo)
        if anexos_quebrados:
            achados.append(
                {
                    "codigo": "REFERENCIA_ANEXO_QUEBRADA",
                    "titulo": (
                        "Referência a anexo sem seção correspondente: "
                        + ", ".join(anexos_quebrados)
                    ),
                    "evidencia": f"{rel}:1",
                    "exigencia": "Definir o anexo referenciado ou remover a menção.",
                }
            )
    # placeholders e fabricação de dados
    total_placeholders = 0
    total_fabricacoes = 0
    for numero, linha in enumerate(linhas, start=1):
        for casou in _PLACEHOLDER_RE.finditer(linha):
            total_placeholders += 1
            achados.append(
                {
                    "codigo": "PLACEHOLDER_RESIDUAL",
                    "titulo": f"Placeholder residual detectado: {casou.group(0)}",
                    "evidencia": f"{rel}:{numero}",
                    "exigencia": "Remover placeholders antes da versão final.",
                }
            )
        if _INCERTEZA_RE.search(linha):
            if _PENDENCIA_RE.search(linha):
                continue
            linha_sem_ids = _ID_INCERTEZA_RE.sub("", linha)
            if not _NUMERO_RE.search(linha_sem_ids):
                continue
            identificador = ""
            casou_id = _ID_INCERTEZA_RE.search(linha)
            if casou_id:
                identificador = casou_id.group(0)
            if _confirmacao_registrada(fatos_texto, identificador, linha):
                continue
            total_fabricacoes += 1
            achados.append(
                {
                    "codigo": "FABRICACAO_EVIDENCIA",
                    "titulo": (
                        "Dado preenchido sobre INCERTEZA_FACTUAL sem confirmação "
                        "registrada na Rodada 0"
                    ),
                    "evidencia": f"{rel}:{numero}",
                    "exigencia": (
                        "Registrar a confirmação humana em "
                        f"fatos-confirmados-ciclo-{_nome_ciclo(ciclo)} ou manter "
                        "o item como incerto."
                    ),
                }
            )
    return achados, len(headings), total_placeholders, total_fabricacoes


def _resposta(
    status: str,
    selo: str,
    metricas: dict,
    detalhes: list[str],
    fis: list[dict],
    hash_ref: str,
) -> dict:
    return {
        "schema_version": SCHEMA_VERSION,
        "origem": ORIGEM,
        "hash_referencia": hash_ref,
        "timestamp_iso_local": _timestamp_iso_local(),
        "selo": selo,
        "status": status,
        "metricas": metricas,
        "detalhes": detalhes,
        "fis": fis,
    }


def avaliar(projeto: Path, ciclo: str = "01") -> dict:
    arquivos = _arquivos_relatorio(projeto)
    fatos_texto = _ler_fatos_confirmados(projeto, ciclo)
    achados: list[dict] = []
    total_secoes = 0
    total_placeholders = 0
    total_fabricacoes = 0
    for arquivo in arquivos:
        achados_arquivo, secoes, placeholders, fabricacoes = _analisar_relatorio(
            projeto, arquivo, fatos_texto, ciclo
        )
        achados.extend(achados_arquivo)
        total_secoes += secoes
        total_placeholders += placeholders
        total_fabricacoes += fabricacoes
    detalhes = [f"{item['codigo']} em {item['evidencia']}" for item in achados]
    ferramentas: list[str] = []
    for nome in ("typst", "pandoc", "vale"):
        estado = shutil.which(nome)
        ferramentas.append(
            f"{nome}: {'presente' if estado else STATUS_FERRAMENTA_AUSENTE}"
        )
    detalhes.extend(ferramentas)
    hash_ref = _sha256_texto(
        "|".join(
            f"{caminho.relative_to(projeto).as_posix()}:"
            + hashlib.sha256(caminho.read_bytes()).hexdigest()
            for caminho in arquivos
        )
    )
    metricas = {
        "arquivos_relatorio": len(arquivos),
        "secoes": total_secoes,
        "placeholders": total_placeholders,
        "fabricacoes": total_fabricacoes,
        "achados": len(achados),
    }
    if achados:
        return _resposta(
            STATUS_BLOQUEADO,
            SELO_BLOQUEADO,
            metricas,
            detalhes,
            achados,
            hash_ref,
        )
    if not arquivos:
        return _resposta(
            STATUS_NAO_APLICAVEL,
            SELO_NAO_APLICAVEL,
            metricas,
            ["nenhum relatório em modelo/ ou saida/"] + ferramentas,
            [],
            hash_ref,
        )
    return _resposta(
        STATUS_APROVADO,
        SELO_LIMPO,
        metricas,
        detalhes or ["estrutura e citações conferidas"],
        [],
        hash_ref,
    )


def main(argv: list[str] | None = None) -> int:
    argumentos = list(sys.argv[1:] if argv is None else argv)
    projeto = Path(_arg(argumentos, "--projeto", ".")).resolve()
    ciclo = _arg(argumentos, "--ciclo", "01")
    try:
        resposta = avaliar(projeto, ciclo)
    except Exception as exc:  # contrato sempre emite JSON
        resposta = _resposta(
            STATUS_BLOQUEADO,
            SELO_ERRO,
            {"erro": 1},
            [f"falha interna do sensor: {type(exc).__name__}"],
            [
                {
                    "codigo": "ERRO_SENSOR",
                    "titulo": f"Falha interna do sensor: {type(exc).__name__}",
                    "evidencia": "citacoes_estrutura.py",
                    "exigencia": "Corrigir a estrutura do relatório.",
                }
            ],
            "",
        )
    sys.stdout.write(json.dumps(resposta, ensure_ascii=False, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
