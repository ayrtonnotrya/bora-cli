"""Diff semântico determinístico para JSON, CSV, XML e YAML em stdlib."""

from __future__ import annotations

import csv
import io
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Mapping, Optional, Union

FORMATOS_SUPORTADOS = ("json", "csv", "xml", "yaml")

_MAPA_FORMATOS = {
    ".json": "json",
    ".csv": "csv",
    ".xml": "xml",
    ".yaml": "yaml",
    ".yml": "yaml",
}


def _valor_resumido(valor: Any) -> str:
    if isinstance(valor, str):
        return json.dumps(valor, ensure_ascii=False)
    return json.dumps(valor, ensure_ascii=False, sort_keys=True)


def _ler_entrada(
    entrada: Union[str, Path, bytes, bytearray, None]
) -> tuple[str, Optional[str]]:
    if entrada is None:
        return "", None
    if isinstance(entrada, (bytes, bytearray)):
        return bytes(entrada).decode("utf-8", errors="replace"), None
    if isinstance(entrada, Path):
        if not entrada.exists():
            return "", entrada.suffix.lower()
        return entrada.read_text(encoding="utf-8"), entrada.suffix.lower()
    texto = str(entrada)
    if (
        "\n" not in texto
        and len(texto) < 4096
        and not texto.lstrip().startswith(("{", "[", "<"))
    ):
        candidato = Path(texto)
        try:
            existe = candidato.exists()
        except OSError:
            existe = False
        if existe and candidato.is_file():
            return candidato.read_text(encoding="utf-8"), candidato.suffix.lower()
    return texto, None


def _detectar_formato(
    extensao: Optional[str], texto: Any
) -> Optional[str]:
    if extensao:
        bruto = str(extensao).lower().strip()
        if bruto in _MAPA_FORMATOS:
            return _MAPA_FORMATOS[bruto]
        com_ponto = "." + bruto.lstrip(".")
        if com_ponto in _MAPA_FORMATOS:
            return _MAPA_FORMATOS[com_ponto]
        if bruto.lstrip(".") in FORMATOS_SUPORTADOS:
            return bruto.lstrip(".")
    if isinstance(texto, str):
        conteudo = texto.lstrip()
        if conteudo.startswith(("{", "[")):
            return "json"
        if conteudo.startswith("<"):
            return "xml"
    return None


def _achatar_json(valor: Any, prefixo: str, saida: dict[str, Any]) -> None:
    if isinstance(valor, dict):
        if not valor and prefixo:
            saida[prefixo] = {}
        for chave in sorted(valor, key=str):
            caminho = f"{prefixo}.{chave}" if prefixo else str(chave)
            _achatar_json(valor[chave], caminho, saida)
        return
    if isinstance(valor, list):
        if not valor and prefixo:
            saida[prefixo] = []
        for indice, item in enumerate(valor):
            caminho = f"{prefixo}[{indice}]" if prefixo else f"[{indice}]"
            _achatar_json(item, caminho, saida)
        return
    saida[prefixo] = valor


def _comparar_mapas(
    antigo: Mapping[str, Any], novo: Mapping[str, Any]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    adicionadas: list[dict[str, Any]] = []
    removidas: list[dict[str, Any]] = []
    alteradas: list[dict[str, Any]] = []
    for chave in sorted(set(novo) - set(antigo)):
        adicionadas.append({"chave": chave, "valor": novo[chave]})
    for chave in sorted(set(antigo) - set(novo)):
        removidas.append({"chave": chave, "valor": antigo[chave]})
    for chave in sorted(set(antigo) & set(novo)):
        antes = antigo[chave]
        depois = novo[chave]
        if type(antes) is not type(depois) or antes != depois:
            alteradas.append(
                {"chave": chave, "antes": antes, "depois": depois}
            )
    return adicionadas, removidas, alteradas


def _diff_json_texto(
    texto_anterior: str, texto_novo: str
) -> tuple[dict[str, Any], Optional[str]]:
    try:
        dados_anteriores = json.loads(texto_anterior) if texto_anterior.strip() else {}
    except json.JSONDecodeError as exc:
        return {}, f"JSON anterior inválido: {exc.msg}"
    try:
        dados_novos = json.loads(texto_novo) if texto_novo.strip() else {}
    except json.JSONDecodeError as exc:
        return {}, f"JSON novo inválido: {exc.msg}"
    anteriores: dict[str, Any] = {}
    novos: dict[str, Any] = {}
    _achatar_json(dados_anteriores, "", anteriores)
    _achatar_json(dados_novos, "", novos)
    adicionadas, removidas, alteradas = _comparar_mapas(anteriores, novos)
    return {
        "chaves_adicionadas": adicionadas,
        "chaves_removidas": removidas,
        "chaves_alteradas": alteradas,
        "celulas_alteradas": [],
        "linhas_adicionadas": [],
        "linhas_removidas": [],
    }, None


def _diff_csv_texto(
    texto_anterior: str, texto_novo: str
) -> tuple[dict[str, Any], Optional[str]]:
    def _linhas(texto: str) -> list[list[str]]:
        return list(csv.reader(io.StringIO(texto)))

    anteriores = _linhas(texto_anterior) if texto_anterior.strip() else []
    novos = _linhas(texto_novo) if texto_novo.strip() else []
    cabecalho = anteriores[0] if anteriores else (novos[0] if novos else [])
    inicio = 1 if cabecalho else 0
    celulas: list[dict[str, Any]] = []
    linhas_adicionadas: list[dict[str, Any]] = []
    linhas_removidas: list[dict[str, Any]] = []
    total_min = min(len(anteriores), len(novos))
    for indice in range(inicio, total_min):
        linha_antiga = anteriores[indice]
        linha_nova = novos[indice]
        total_colunas = max(len(linha_antiga), len(linha_nova))
        for coluna in range(total_colunas):
            antes = linha_antiga[coluna] if coluna < len(linha_antiga) else None
            depois = linha_nova[coluna] if coluna < len(linha_nova) else None
            if antes != depois:
                nome_coluna = (
                    cabecalho[coluna]
                    if coluna < len(cabecalho)
                    else str(coluna)
                )
                celulas.append(
                    {
                        "linha": indice + 1,
                        "coluna": nome_coluna,
                        "antes": antes,
                        "depois": depois,
                    }
                )
    for indice in range(total_min, len(anteriores)):
        linhas_removidas.append(
            {"linha": indice + 1, "valores": anteriores[indice]}
        )
    for indice in range(total_min, len(novos)):
        linhas_adicionadas.append(
            {"linha": indice + 1, "valores": novos[indice]}
        )
    return {
        "chaves_adicionadas": [],
        "chaves_removidas": [],
        "chaves_alteradas": [],
        "celulas_alteradas": celulas,
        "linhas_adicionadas": linhas_adicionadas,
        "linhas_removidas": linhas_removidas,
    }, None


def _achatar_xml(elemento: ET.Element, prefixo: str, saida: dict[str, Any]) -> None:
    for atributo in sorted(elemento.attrib):
        saida[f"{prefixo}/@{atributo}"] = elemento.attrib[atributo]
    texto = (elemento.text or "").strip()
    if texto:
        saida[f"{prefixo}/text()"] = texto
    contagem: dict[str, int] = {}
    for filho in list(elemento):
        contagem[filho.tag] = contagem.get(filho.tag, 0) + 1
    vistos: dict[str, int] = {}
    for filho in list(elemento):
        vistos[filho.tag] = vistos.get(filho.tag, 0) + 1
        if contagem[filho.tag] == 1 and vistos[filho.tag] == 1:
            caminho = f"{prefixo}/{filho.tag}"
        else:
            caminho = f"{prefixo}/{filho.tag}[{vistos[filho.tag]}]"
        _achatar_xml(filho, caminho, saida)


def _diff_xml_texto(
    texto_anterior: str, texto_novo: str
) -> tuple[dict[str, Any], Optional[str]]:
    try:
        raiz_antiga = (
            ET.fromstring(texto_anterior) if texto_anterior.strip() else None
        )
    except ET.ParseError as exc:
        return {}, f"XML anterior inválido: {exc}"
    try:
        raiz_nova = ET.fromstring(texto_novo) if texto_novo.strip() else None
    except ET.ParseError as exc:
        return {}, f"XML novo inválido: {exc}"
    anteriores: dict[str, Any] = {}
    novos: dict[str, Any] = {}
    if raiz_antiga is not None:
        _achatar_xml(raiz_antiga, raiz_antiga.tag, anteriores)
    if raiz_nova is not None:
        _achatar_xml(raiz_nova, raiz_nova.tag, novos)
    adicionadas, removidas, alteradas = _comparar_mapas(anteriores, novos)
    return {
        "chaves_adicionadas": adicionadas,
        "chaves_removidas": removidas,
        "chaves_alteradas": alteradas,
        "celulas_alteradas": [],
        "linhas_adicionadas": [],
        "linhas_removidas": [],
    }, None


def _remover_comentario_yaml(linha: str) -> str:
    aspas: Optional[str] = None
    for indice, caractere in enumerate(linha):
        if caractere in "\"'":
            if aspas is None:
                aspas = caractere
            elif aspas == caractere:
                aspas = None
        elif caractere == "#" and aspas is None:
            return linha[:indice]
    return linha


def _dividir_chave_valor(texto: str) -> Optional[tuple[str, str]]:
    aspas: Optional[str] = None
    for indice, caractere in enumerate(texto):
        if caractere in "\"'":
            if aspas is None:
                aspas = caractere
            elif aspas == caractere:
                aspas = None
        elif caractere == ":" and aspas is None:
            return texto[:indice].strip(), texto[indice + 1 :].strip()
    return None


def _parse_escalar_yaml(valor: str) -> Any:
    valor = valor.strip()
    if not valor:
        return ""
    if (valor.startswith('"') and valor.endswith('"')) or (
        valor.startswith("'") and valor.endswith("'")
    ):
        interno = valor[1:-1]
        if valor.startswith('"'):
            try:
                return json.loads(valor)
            except json.JSONDecodeError:
                return interno.replace('\\"', '"')
        return interno.replace("''", "'")
    minusculo = valor.lower()
    if minusculo in {"null", "~"}:
        return None
    if minusculo in {"true", "yes", "on"}:
        return True
    if minusculo in {"false", "no", "off"}:
        return False
    if valor.startswith("[") and valor.endswith("]"):
        interno = valor[1:-1].strip()
        if not interno:
            return []
        return [_parse_escalar_yaml(item) for item in interno.split(",")]
    if valor.startswith("{") and valor.endswith("}"):
        interno = valor[1:-1].strip()
        if not interno:
            return {}
        resultado = {}
        for par in interno.split(","):
            dividido = _dividir_chave_valor(par)
            if dividido:
                resultado[dividido[0].strip("\"' ")] = _parse_escalar_yaml(
                    dividido[1]
                )
        return resultado
    if re.fullmatch(r"[+-]?\d+", valor):
        try:
            return int(valor)
        except ValueError:
            pass
    if re.fullmatch(r"[+-]?\d+\.\d+", valor):
        try:
            return float(valor)
        except ValueError:
            pass
    return valor


def _parse_yaml(texto: str) -> Any:
    linhas: list[tuple[int, str]] = []
    for bruta in texto.splitlines():
        sem_comentario = _remover_comentario_yaml(bruta).rstrip()
        if not sem_comentario.strip():
            continue
        if sem_comentario.strip() in {"---", "..."}:
            continue
        indentacao = len(sem_comentario) - len(sem_comentario.lstrip(" "))
        linhas.append((indentacao, sem_comentario.strip()))

    def _parse_bloco(indice: int, indentacao: int) -> tuple[Any, int]:
        if indice >= len(linhas):
            return {}, indice
        if linhas[indice][1].startswith("-"):
            return _parse_lista(indice, indentacao)
        return _parse_mapa(indice, indentacao)

    def _parse_mapa(indice: int, indentacao: int) -> tuple[Any, int]:
        resultado: dict[str, Any] = {}
        while indice < len(linhas):
            nivel, conteudo = linhas[indice]
            if nivel < indentacao:
                break
            if nivel > indentacao:
                indice += 1
                continue
            if conteudo.startswith("-"):
                break
            dividido = _dividir_chave_valor(conteudo)
            if not dividido:
                indice += 1
                continue
            chave, valor = dividido
            chave = chave.strip("\"' ")
            indice += 1
            if valor:
                resultado[chave] = _parse_escalar_yaml(valor)
                continue
            if indice < len(linhas) and linhas[indice][0] > indentacao:
                filho, indice = _parse_bloco(indice, linhas[indice][0])
                resultado[chave] = filho
            else:
                resultado[chave] = {}
        return resultado, indice

    def _parse_lista(indice: int, indentacao: int) -> tuple[Any, int]:
        resultado: list[Any] = []
        while indice < len(linhas):
            nivel, conteudo = linhas[indice]
            if nivel != indentacao or not conteudo.startswith("-"):
                break
            resto = conteudo[1:].strip()
            indice += 1
            if not resto:
                if indice < len(linhas) and linhas[indice][0] > indentacao:
                    filho, indice = _parse_bloco(indice, linhas[indice][0])
                    resultado.append(filho)
                else:
                    resultado.append(None)
                continue
            dividido = _dividir_chave_valor(resto)
            if dividido:
                chave, valor = dividido
                item: dict[str, Any] = {chave.strip("\"' "): (
                    _parse_escalar_yaml(valor) if valor else {}
                )}
                while (
                    indice < len(linhas)
                    and linhas[indice][0] > indentacao
                    and not linhas[indice][1].startswith("-")
                ):
                    sub_dividido = _dividir_chave_valor(linhas[indice][1])
                    if not sub_dividido:
                        indice += 1
                        continue
                    sub_chave, sub_valor = sub_dividido
                    sub_chave = sub_chave.strip("\"' ")
                    indice += 1
                    if sub_valor:
                        item[sub_chave] = _parse_escalar_yaml(sub_valor)
                    elif indice < len(linhas) and linhas[indice][0] > indentacao:
                        filho, indice = _parse_bloco(indice, linhas[indice][0])
                        item[sub_chave] = filho
                    else:
                        item[sub_chave] = {}
                resultado.append(item)
            else:
                resultado.append(_parse_escalar_yaml(resto))
        return resultado, indice

    if not linhas:
        return {}
    valor, _ = _parse_bloco(0, linhas[0][0])
    return valor


def _diff_yaml_texto(
    texto_anterior: str, texto_novo: str
) -> tuple[dict[str, Any], Optional[str]]:
    try:
        dados_anteriores = (
            _parse_yaml(texto_anterior) if texto_anterior.strip() else {}
        )
        dados_novos = _parse_yaml(texto_novo) if texto_novo.strip() else {}
    except Exception as exc:  # pragma: no cover - defesa contra entrada exótica
        return {}, f"YAML inválido: {type(exc).__name__}"
    anteriores: dict[str, Any] = {}
    novos: dict[str, Any] = {}
    _achatar_json(dados_anteriores, "", anteriores)
    _achatar_json(dados_novos, "", novos)
    adicionadas, removidas, alteradas = _comparar_mapas(anteriores, novos)
    return {
        "chaves_adicionadas": adicionadas,
        "chaves_removidas": removidas,
        "chaves_alteradas": alteradas,
        "celulas_alteradas": [],
        "linhas_adicionadas": [],
        "linhas_removidas": [],
    }, None


def gerar_diff_semantico_estruturado(
    anterior: Union[str, Path, bytes, None],
    novo: Union[str, Path, bytes, None],
    extensao: Optional[str] = None,
) -> dict[str, Any]:
    """Calcula diferenças estruturais determinísticas entre duas entradas."""
    texto_anterior, extensao_anterior = _ler_entrada(anterior)
    texto_novo, extensao_novo = _ler_entrada(novo)
    formato = _detectar_formato(
        extensao or extensao_novo or extensao_anterior,
        texto_novo or texto_anterior,
    )
    base: dict[str, Any] = {
        "formato": formato or "desconhecido",
        "chaves_adicionadas": [],
        "chaves_removidas": [],
        "chaves_alteradas": [],
        "celulas_alteradas": [],
        "linhas_adicionadas": [],
        "linhas_removidas": [],
        "erro": None,
    }
    if formato is None:
        base["erro"] = "formato não suportado para diff semântico"
        base["resumo"] = base["erro"]
        return base
    if formato == "json":
        dados, erro = _diff_json_texto(texto_anterior, texto_novo)
    elif formato == "csv":
        dados, erro = _diff_csv_texto(texto_anterior, texto_novo)
    elif formato == "xml":
        dados, erro = _diff_xml_texto(texto_anterior, texto_novo)
    else:
        dados, erro = _diff_yaml_texto(texto_anterior, texto_novo)
    base.update(dados)
    base["erro"] = erro
    base["resumo"] = _formatar_resumo(base)
    return base


def _formatar_resumo(diff: Mapping[str, Any]) -> str:
    linhas: list[str] = [f"formato: {diff.get('formato')}"]
    if diff.get("erro"):
        linhas.append(f"erro: {diff['erro']}")
        return "\n".join(linhas) + "\n"
    if (
        not diff["chaves_adicionadas"]
        and not diff["chaves_removidas"]
        and not diff["chaves_alteradas"]
        and not diff["celulas_alteradas"]
        and not diff["linhas_adicionadas"]
        and not diff["linhas_removidas"]
    ):
        linhas.append("sem alterações semânticas")
        return "\n".join(linhas) + "\n"
    for item in diff["chaves_adicionadas"]:
        linhas.append(f"+ {item['chave']} = {_valor_resumido(item['valor'])}")
    for item in diff["chaves_removidas"]:
        linhas.append(f"- {item['chave']} = {_valor_resumido(item['valor'])}")
    for item in diff["chaves_alteradas"]:
        linhas.append(
            f"~ {item['chave']}: {_valor_resumido(item['antes'])} -> "
            f"{_valor_resumido(item['depois'])}"
        )
    for celula in diff["celulas_alteradas"]:
        linhas.append(
            f"~ linha {celula['linha']}, coluna "
            f"{_valor_resumido(celula['coluna'])}: "
            f"{_valor_resumido(celula['antes'])} -> "
            f"{_valor_resumido(celula['depois'])}"
        )
    for linha in diff["linhas_adicionadas"]:
        linhas.append(
            f"+ linha {linha['linha']}: {_valor_resumido(linha['valores'])}"
        )
    for linha in diff["linhas_removidas"]:
        linhas.append(
            f"- linha {linha['linha']}: {_valor_resumido(linha['valores'])}"
        )
    return "\n".join(linhas) + "\n"


def capturar_diff_semantico(
    anterior: Union[str, Path, bytes, None],
    novo: Union[str, Path, bytes, None],
    extensao: Optional[str] = None,
) -> str:
    """Retorna resumo textual determinístico do diff semântico."""
    return gerar_diff_semantico_estruturado(anterior, novo, extensao)["resumo"]


resumir_diff_semantico = capturar_diff_semantico
