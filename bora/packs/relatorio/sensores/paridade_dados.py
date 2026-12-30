#!/usr/bin/env python3
"""Sensor determinístico de paridade numérica entre relatório e evidências.

Cruza valores numéricos ancorados no relatório (``<!-- fonte: arquivo#linha:col -->``)
contra arquivos CSV/JSON imutáveis em ``evidencias/``. Emite JSON no contrato
DTC-001 (schema_version, origem, hash_referencia, timestamp_iso_local, selo,
status, metricas, detalhes, fis). Depende apenas da biblioteca padrão.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import sys
from datetime import datetime
from pathlib import Path

SCHEMA_VERSION = 1
ORIGEM = "bora.packs.relatorio.sensores.paridade_dados"
STATUS_APROVADO = "APROVADO"
STATUS_BLOQUEADO = "BLOQUEADO"
STATUS_NAO_APLICAVEL = "NAO_APLICAVEL"

SELO_LIMPO = "STATUS_PARIDADE_DADOS_LIMPO"
SELO_DIVERGENCIA = "STATUS_PARIDADE_DADOS_DIVERGENCIA"
SELO_NAO_APLICAVEL = "STATUS_PARIDADE_DADOS_NAO_APLICAVEL"
SELO_ERRO = "STATUS_PARIDADE_DADOS_ERRO"

EXTENSOES_RELATORIO = {".md", ".typ", ".txt"}
DIRETORIOS_RELATORIO = ("modelo", "saida")
DIRETORIOS_IGNORADOS = {".bora", ".git", "evidencias", "fixtures_eval", "__pycache__"}

_ANCHOR_RE = re.compile(
    r"<!--\s*fonte:\s*([A-Za-z0-9_./-]+\.(?:csv|json))#([^\s>]+?)\s*-->",
    re.IGNORECASE,
)
_ANCHOR_QUALQUER_RE = re.compile(r"<!--\s*fonte:\s*([^>]*?)\s*-->", re.IGNORECASE)
_NUMERO_RE = re.compile(r"[-+]?\d[\d.,]*")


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


def _parse_numero(bruto: str) -> float | None:
    if bruto is None:
        return None
    texto = str(bruto).strip()
    if not texto:
        return None
    texto = texto.replace("R$", "").replace("%", "").replace("\u00a0", " ")
    texto = texto.strip().rstrip(".,")
    if not texto:
        return None
    sinal = ""
    if texto[0] in "+-":
        sinal, texto = texto[0], texto[1:]
    texto = texto.strip()
    if not texto or not re.fullmatch(r"[\d.,]+", texto):
        return None
    if "," in texto:
        texto = texto.replace(".", "").replace(",", ".")
    elif texto.count(".") > 1:
        texto = texto.replace(".", "")
    elif "." in texto:
        inteiro, decimal = texto.split(".", 1)
        if (
            len(decimal) == 3
            and inteiro.isdigit()
            and 1 <= len(inteiro) <= 3
            and int(inteiro) != 0
        ):
            texto = inteiro + decimal
    try:
        return float(sinal + texto)
    except ValueError:
        return None


def _extrair_numero_linha(linha: str, inicio_anchor: int) -> float | None:
    antes = linha[:inicio_anchor]
    tokens = [token for token in _NUMERO_RE.findall(antes) if token.strip(".,")]
    if not tokens:
        return None
    return _parse_numero(tokens[-1])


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


def _resolver_evidencia(
    projeto: Path, diretorios: list[str], arquivo_rel: str
) -> Path | None:
    bruto = Path(arquivo_rel)
    if bruto.is_absolute() or any(parte == ".." for parte in bruto.parts):
        return None
    raiz_projeto = projeto.resolve()
    for diretorio in diretorios:
        base = projeto / diretorio
        candidato = base / bruto
        try:
            resolvido = candidato.resolve(strict=False)
            base_resolvida = base.resolve()
            raiz_projeto_resolvida = raiz_projeto.resolve()
        except OSError:
            continue
        if not resolvido.is_relative_to(raiz_projeto_resolvida):
            continue
        if resolvido != base_resolvida and base_resolvida not in resolvido.parents:
            continue
        if candidato.is_file() and not candidato.is_symlink():
            return candidato
    return None


def _ler_csv(caminho: Path) -> list[list[str]]:
    texto = caminho.read_text(encoding="utf-8-sig", errors="replace")
    return list(csv.reader(texto.splitlines()))


def _valor_csv(linhas: list[list[str]], linha_ref: int, coluna_ref: str) -> tuple[str | None, str]:
    if linha_ref < 1 or linha_ref > len(linhas):
        return None, f"linha {linha_ref} fora do intervalo do CSV"
    linha = linhas[linha_ref - 1]
    cabecalho = linhas[0] if linhas else []
    coluna = coluna_ref.strip()
    if coluna.isdigit():
        indice = int(coluna) - 1
        if indice < 0 or indice >= len(linha):
            return None, f"coluna {coluna} fora do intervalo do CSV"
        return linha[indice], ""
    indice = None
    for posicao, nome in enumerate(cabecalho):
        if nome.strip().lower() == coluna.lower():
            indice = posicao
            break
    if indice is None:
        return None, f"coluna {coluna!r} inexistente no cabeçalho do CSV"
    if indice >= len(linha):
        return None, f"coluna {coluna!r} ausente na linha {linha_ref}"
    return linha[indice], ""


def _valor_json(dados, caminho_ref: str):
    caminho_limpo = caminho_ref.strip()
    if caminho_limpo.startswith("#"):
        caminho_limpo = caminho_limpo[1:]
    partes = [
        parte
        for parte in re.split(r"[/.]", caminho_limpo.strip("/"))
        if parte
    ]
    atual = dados
    for parte in partes:
        if isinstance(atual, list):
            if not parte.isdigit():
                return None
            indice = int(parte)
            if indice < 0 or indice >= len(atual):
                return None
            atual = atual[indice]
        elif isinstance(atual, dict):
            if parte not in atual:
                return None
            atual = atual[parte]
        else:
            return None
    return atual


def _resolver_referencia(
    caminho_evidencia: Path, referencia: str
) -> tuple[float | None, str, str]:
    """Retorna (valor_esperado, descricao_fonte, motivo_erro)."""
    if caminho_evidencia.suffix.lower() == ".csv":
        if ":" not in referencia:
            return None, "", "referência CSV deve usar formato linha:coluna"
        linha_txt, coluna_ref = referencia.split(":", 1)
        if not linha_txt.strip().isdigit():
            return None, "", "número de linha inválido na âncora CSV"
        linhas = _ler_csv(caminho_evidencia)
        valor, erro = _valor_csv(linhas, int(linha_txt), coluna_ref)
        if erro:
            return None, "", erro
        numero = _parse_numero(valor)
        if numero is None:
            return None, "", f"valor não numérico no CSV: {valor!r}"
        descricao = f"{caminho_evidencia.name}#{linha_txt}:{coluna_ref}"
        return numero, descricao, ""
    if caminho_evidencia.suffix.lower() == ".json":
        try:
            dados = json.loads(
                caminho_evidencia.read_text(encoding="utf-8", errors="replace")
            )
        except (OSError, json.JSONDecodeError) as exc:
            return None, "", f"JSON inválido: {type(exc).__name__}"
        valor = _valor_json(dados, referencia)
        numero = _parse_numero(valor) if isinstance(valor, (int, float)) else _parse_numero(str(valor))
        if numero is None:
            return None, "", f"valor não numérico no JSON em {referencia!r}"
        return numero, f"{caminho_evidencia.name}#{referencia}", ""
    return None, "", "extensão de evidência não suportada"


def _coletar_ancoras(
    projeto: Path,
    diretorios_evidencias: list[str],
) -> tuple[list[dict], list[dict], list[Path]]:
    ocorrencias: list[dict] = []
    achados: list[dict] = []
    arquivos_lidos: list[Path] = []
    for arquivo in _arquivos_relatorio(projeto):
        try:
            texto = arquivo.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        arquivos_lidos.append(arquivo)
        relatorio_rel = arquivo.relative_to(projeto).as_posix()
        for numero_linha, linha in enumerate(texto.splitlines(), start=1):
            for casou in _ANCHOR_QUALQUER_RE.finditer(linha):
                conteudo = casou.group(1).strip()
                interna = _ANCHOR_RE.fullmatch(casou.group(0))
                evidencia_rel = f"{relatorio_rel}:{numero_linha}"
                if interna is None:
                    achados.append(
                        {
                            "codigo": "ANCORA_MALFORMADA",
                            "titulo": (
                                "Âncora de fonte malformada no relatório: "
                                f"{conteudo}"
                            ),
                            "evidencia": evidencia_rel,
                            "exigencia": (
                                "Usar <!-- fonte: arquivo.csv#linha:coluna --> "
                                "ou <!-- fonte: arquivo.json#/caminho -->."
                            ),
                        }
                    )
                    continue
                arquivo_ev = interna.group(1)
                referencia = interna.group(2)
                caminho_ev = _resolver_evidencia(
                    projeto, diretorios_evidencias, arquivo_ev
                )
                if caminho_ev is None:
                    achados.append(
                        {
                            "codigo": "EVIDENCIA_ANCORA_AUSENTE",
                            "titulo": (
                                "Evidência imutável referenciada pela âncora "
                                f"não existe: {arquivo_ev}"
                            ),
                            "evidencia": evidencia_rel,
                            "exigencia": (
                                "Referenciar arquivo existente em evidencias/ "
                                "sem travessia de diretório."
                            ),
                        }
                    )
                    continue
                esperado, descricao_fonte, erro = _resolver_referencia(
                    caminho_ev, referencia
                )
                if esperado is None:
                    achados.append(
                        {
                            "codigo": "REFERENCIA_EVIDENCIA_INVALIDA",
                            "titulo": (
                                f"Referência de evidência inválida em "
                                f"{descricao_fonte or arquivo_ev}: {erro}"
                            ),
                            "evidencia": evidencia_rel,
                            "exigencia": "Corrigir linha/coluna da âncora.",
                        }
                    )
                    continue
                obtido = _extrair_numero_linha(linha, casou.start())
                ocorrencias.append(
                    {
                        "evidencia_rel": evidencia_rel,
                        "fonte": descricao_fonte,
                        "esperado": esperado,
                        "obtido": obtido,
                    }
                )
    return ocorrencias, achados, arquivos_lidos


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


def avaliar(projeto: Path, diretorios_evidencias: list[str]) -> dict:
    ocorrencias, achados, arquivos_lidos = _coletar_ancoras(
        projeto, diretorios_evidencias
    )
    divergencias = 0
    for ocorrencia in ocorrencias:
        obtido = ocorrencia["obtido"]
        esperado = ocorrencia["esperado"]
        if obtido is None:
            divergencias += 1
            achados.append(
                {
                    "codigo": "VALOR_AUSENTE_NA_ANCORA",
                    "titulo": (
                        "Âncora sem valor numérico associado na linha "
                        f"{ocorrencia['evidencia_rel']}"
                    ),
                    "evidencia": ocorrencia["evidencia_rel"],
                    "exigencia": (
                        "Informar o valor numérico na mesma linha da âncora "
                        f"{ocorrencia['fonte']}."
                    ),
                }
            )
            continue
        tolerancia = max(0.01, abs(esperado) * 1e-6)
        if abs(obtido - esperado) > tolerancia:
            divergencias += 1
            achados.append(
                {
                    "codigo": "DIVERGENCIA_NUMERICA",
                    "titulo": (
                        "Valor do relatório diverge da evidência imutável: "
                        f"{obtido:g} != {esperado:g} ({ocorrencia['fonte']})"
                    ),
                    "evidencia": ocorrencia["evidencia_rel"],
                    "exigencia": (
                        "Corrigir o número no relatório para coincidir com "
                        f"{ocorrencia['fonte']}."
                    ),
                }
            )
    detalhes = [f"evidencia divergente: {item['evidencia']}" for item in achados]
    detalhes.extend(
        f"fonte: {item['fonte']} esperado={item['esperado']:g} obtido={item['obtido']}"
        for item in ocorrencias
    )
    conteudo_hash = "|".join(
        sorted(
            f"{caminho.relative_to(projeto).as_posix()}:"
            + hashlib.sha256(caminho.read_bytes()).hexdigest()
            for caminho in arquivos_lidos
        )
    )
    hash_ref = _sha256_texto(conteudo_hash)
    metricas = {
        "ancoras_verificadas": len(ocorrencias),
        "divergencias": divergencias,
        "achados": len(achados),
        "arquivos_relatorio": len(arquivos_lidos),
    }
    if achados:
        return _resposta(
            STATUS_BLOQUEADO,
            SELO_DIVERGENCIA,
            metricas,
            detalhes,
            achados,
            hash_ref,
        )
    if not arquivos_lidos:
        return _resposta(
            STATUS_NAO_APLICAVEL,
            SELO_NAO_APLICAVEL,
            metricas,
            ["nenhum relatório em modelo/ ou saida/"],
            [],
            hash_ref,
        )
    return _resposta(
        STATUS_APROVADO,
        SELO_LIMPO,
        metricas,
        detalhes or ["paridade numérica conferida"],
        [],
        hash_ref,
    )


def main(argv: list[str] | None = None) -> int:
    argumentos = list(sys.argv[1:] if argv is None else argv)
    projeto = Path(_arg(argumentos, "--projeto", ".")).resolve()
    evidencias_brutas = _arg(argumentos, "--evidencias", "evidencias")
    diretorios = [
        item.strip()
        for item in evidencias_brutas.split(",")
        if item.strip()
    ] or ["evidencias"]
    try:
        resposta = avaliar(projeto, diretorios)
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
                    "evidencia": "paridade_dados.py",
                    "exigencia": "Corrigir a estrutura do relatório ou das evidências.",
                }
            ],
            "",
        )
    sys.stdout.write(json.dumps(resposta, ensure_ascii=False, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
