"""Ficha decisória, norma culta PT-BR, vedações e registros da pauta."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional, Sequence, Union

from .airlock import sanitizar_texto_airlock
from .caminhos import (
    CICLOS_DIR,
    escrever_texto_atomico,
    timestamp_iso_local,
)

SCHEMA_VERSION = 1
ORIGEM_FICHA = "bora.core.pauta:gravar_ficha_decisao"
ORIGEM_FATOS = "bora.core.pauta:registrar_fato_confirmado"
ORIGEM_INSPECAO = "bora.core.pauta:registrar_inspecao"
ORIGEM_REGRA = "bora.core.pauta:registrar_regra_customizada"
ORIGEM_HOMOLOGACAO = "bora.core.pauta:homologar_tecnicas"

NATUREZAS = (
    "INCERTEZA_FACTUAL",
    "DELIBERACAO_POLITICA_NEGOCIO",
    "DIRETRIZ_TECNICA_RECOMENDADA",
    "CORRECAO_TECNICA_UNANIME",
)
RESOLUCOES = ("APROVADA", "ADIADA", "DESCARTADA")

_RE_CODIGO_INLINE = re.compile(r"`[^`\n]+`")
_ABREVIACOES = (
    (re.compile(r"\bvcs\b", re.IGNORECASE), "vocês"),
    (re.compile(r"\bvc\b", re.IGNORECASE), "você"),
    (re.compile(r"\bpq\b", re.IGNORECASE), "porque"),
    (re.compile(r"\btbm\b", re.IGNORECASE), "também"),
    (re.compile(r"\btb\b", re.IGNORECASE), "também"),
    (re.compile(r"\bqdo\b", re.IGNORECASE), "quando"),
    (re.compile(r"\bñ\b", re.IGNORECASE), "não"),
    (re.compile(r"\bcm\b", re.IGNORECASE), "com"),
    (re.compile(r"\bhrs\b", re.IGNORECASE), "horas"),
    (re.compile(r"\btá\b", re.IGNORECASE), "está"),
    (re.compile(r"\bpra\b", re.IGNORECASE), "para"),
    (re.compile(r"\bpro\b", re.IGNORECASE), "para o"),
    (re.compile(r"\bnum\b", re.IGNORECASE), "em um"),
    (re.compile(r"\bnuma\b", re.IGNORECASE), "em uma"),
    (re.compile(r"\bobs\b", re.IGNORECASE), "observação"),
    (re.compile(r"\bex\b", re.IGNORECASE), "exemplo"),
)
_RE_LETRA_OPCAO = re.compile(r"^\s*\[?([A-Za-z])\]?\b")


def _nome_ciclo(ciclo: Union[int, str]) -> str:
    if isinstance(ciclo, int):
        return f"{ciclo:02d}"
    return str(ciclo)


def _sha256_texto(texto: str) -> str:
    return hashlib.sha256(texto.encode("utf-8")).hexdigest()


def _envelope_comentario(origem: str, corpo: str, status: str) -> str:
    return (
        f"<!-- DTC-001 schema_version={SCHEMA_VERSION}; origem={origem}; "
        f"hash_referencia={_sha256_texto(corpo)}; "
        f"timestamp_iso_local={timestamp_iso_local()}; status={status} -->\n"
    )


def _sanitizar_para_escrita(texto: str) -> str:
    return sanitizar_texto_airlock(texto)


@dataclass(frozen=True)
class FichaDecisaoDOS:
    """Ficha decisória integral de um item de deliberação, sem truncamento."""

    id: str
    natureza: str
    resolucao: str
    escolha_vencedora: str
    condicionantes: str
    vedacoes: str
    impacto_normativo: str
    data_responsavel: str
    titulo: str = ""
    justificativa: str = ""

    def __post_init__(self) -> None:
        if self.natureza not in NATUREZAS:
            raise ValueError(f"natureza inválida: {self.natureza}")
        if self.resolucao not in RESOLUCOES:
            raise ValueError(f"resolução inválida: {self.resolucao}")
        if not str(self.id).strip():
            raise ValueError("ficha decisória exige identificador DOS-xxx")

    def to_dict(self) -> dict[str, str]:
        return {
            "id": self.id,
            "natureza": self.natureza,
            "resolucao": self.resolucao,
            "escolha_vencedora": self.escolha_vencedora,
            "condicionantes": self.condicionantes,
            "vedacoes": self.vedacoes,
            "impacto_normativo": self.impacto_normativo,
            "data_responsavel": self.data_responsavel,
            "titulo": self.titulo,
            "justificativa": self.justificativa,
        }


@dataclass(frozen=True)
class RegistroDocumento:
    """Registro gravado em documento durável da pauta/fatos."""

    id: str
    caminho: Path
    timestamp_iso_local: str
    texto: str = ""


@dataclass(frozen=True)
class ResultadoHomologacao:
    """Resultado da homologação técnica em blocos e tabela."""

    texto: str
    caminho: Optional[Path] = None
    ids: tuple[str, ...] = ()

    def __bool__(self) -> bool:
        return bool(self.ids)


def formalizar_texto_decisor(texto: str) -> str:
    """Formaliza manifestação humana em norma culta PT-BR preservando crases."""
    bruto = "" if texto is None else str(texto)
    partes = _RE_CODIGO_INLINE.split(bruto)
    codigos = _RE_CODIGO_INLINE.findall(bruto)
    processadas: list[str] = []
    for indice, parte in enumerate(partes):
        limpo = re.sub(r"\s+", " ", parte)
        for padrao, substituicao in _ABREVIACOES:
            limpo = padrao.sub(substituicao, limpo)
        processadas.append(limpo)
        if indice < len(codigos):
            processadas.append(codigos[indice])
    resultado = "".join(processadas).strip()
    if not resultado:
        return ""
    resultado = re.sub(r" {2,}", " ", resultado)
    resultado = re.sub(r"\s+([,.;:!?])", r"\1", resultado)
    if resultado and resultado[0].isalpha():
        resultado = resultado[0].upper() + resultado[1:]
    if resultado and resultado[-1] not in ".?!;:":
        resultado += "."
    return resultado


def _extrair_letra(valor: str) -> Optional[str]:
    casou = _RE_LETRA_OPCAO.match(str(valor))
    return casou.group(1).upper() if casou else None


def _normalizar_opcoes(
    opcoes: Union[Mapping[str, str], Sequence[Any]]
) -> dict[str, str]:
    normalizadas: dict[str, str] = {}
    if isinstance(opcoes, Mapping):
        iteraveis = opcoes.items()
    else:
        iteraveis = []
        for item in opcoes:
            if isinstance(item, Mapping):
                letra = item.get("letra") or item.get("id") or item.get("opcao")
                texto = item.get("texto") or item.get("enunciado") or ""
                if letra:
                    iteraveis.append((str(letra), str(texto)))
            elif isinstance(item, (tuple, list)) and len(item) >= 2:
                iteraveis.append((str(item[0]), str(item[1])))
            else:
                bruto = str(item)
                casou = re.match(r"^\s*\[?([A-Za-z])\]?\s*[:—-]?\s*(.*)$", bruto)
                if casou:
                    iteraveis.append((casou.group(1), casou.group(2)))
    for chave, valor in iteraveis:
        letra = _extrair_letra(str(chave)) or str(chave).strip().upper()
        if not letra:
            continue
        normalizadas[letra] = str(valor).strip()
    return normalizadas


def calcular_vedacoes_opcoes(
    opcoes: Union[Mapping[str, str], Sequence[Any]],
    escolha_vencedora: str,
) -> list[str]:
    """Calcula vedações formalizadas das opções rejeitadas."""
    normalizadas = _normalizar_opcoes(opcoes)
    vencedora = _extrair_letra(str(escolha_vencedora))
    if vencedora is None:
        for letra, texto in normalizadas.items():
            if texto and texto == str(escolha_vencedora).strip():
                vencedora = letra
                break
    vedacoes: list[str] = []
    for letra in sorted(normalizadas):
        if letra == vencedora:
            continue
        texto = formalizar_texto_decisor(normalizadas[letra])
        if texto:
            vedacoes.append(f"Vedada a opção [{letra}]: {texto}")
    return vedacoes


def renderizar_ficha_decisao(ficha: FichaDecisaoDOS) -> str:
    """Renderiza bloco Markdown integral da ficha decisória."""
    condicionantes = formalizar_texto_decisor(ficha.condicionantes)
    titulo = f" — {ficha.titulo}" if ficha.titulo else ""
    linhas = [
        f"### {ficha.id}{titulo}",
        f"- **Natureza:** {ficha.natureza}",
        f"- **Resolução:** {ficha.resolucao}",
        f"- **Escolha vencedora:** {ficha.escolha_vencedora}",
        f"- **Condicionantes do decisor:** {condicionantes}",
        f"- **Vedações (opções rejeitadas):** {ficha.vedacoes}",
        f"- **Impacto normativo:** {ficha.impacto_normativo}",
        f"- **Data responsável:** {ficha.data_responsavel}",
    ]
    if ficha.justificativa:
        linhas.append(
            f"- **Justificativa da decisão:** "
            f"{formalizar_texto_decisor(ficha.justificativa)}"
        )
    return "\n".join(linhas) + "\n"


def gravar_ficha_decisao(
    caminho: Union[str, Path],
    ficha: FichaDecisaoDOS,
) -> Path:
    """Grava ficha decisória atomicamente, sanitizada e sem truncamento."""
    corpo = _sanitizar_para_escrita(renderizar_ficha_decisao(ficha))
    completo = _envelope_comentario(ORIGEM_FICHA, corpo, "GRAVADA") + corpo
    return escrever_texto_atomico(Path(caminho), completo)


def gravar_fichas_decisao(
    caminho: Union[str, Path], fichas: Sequence[FichaDecisaoDOS]
) -> Path:
    """Grava múltiplas fichas em documento único com escrita atômica."""
    corpo = _sanitizar_para_escrita(
        "\n".join(renderizar_ficha_decisao(ficha) for ficha in fichas)
    )
    completo = _envelope_comentario(ORIGEM_FICHA, corpo, "GRAVADAS") + corpo
    return escrever_texto_atomico(Path(caminho), completo)


def caminho_pauta_ciclo(projeto: Union[str, Path], ciclo: Union[int, str]) -> Path:
    nome = _nome_ciclo(ciclo)
    return Path(projeto) / CICLOS_DIR / f"ciclo-{nome}" / f"pauta-ciclo-{nome}.md"


def caminho_fatos_confirmados(
    projeto: Union[str, Path], ciclo: Union[int, str]
) -> Path:
    nome = _nome_ciclo(ciclo)
    return (
        Path(projeto)
        / CICLOS_DIR
        / f"ciclo-{nome}"
        / f"fatos-confirmados-ciclo-{nome}.md"
    )


def _ler_texto(caminho: Path) -> str:
    if not caminho.exists():
        return ""
    try:
        return caminho.read_text(encoding="utf-8")
    except OSError:
        return ""


def _extrair_ids(texto: str, prefixo: str) -> list[str]:
    return re.findall(rf"###\s+({re.escape(prefixo)}-\d{{3}})\b", texto)


def _proximo_id(texto: str, prefixo: str) -> str:
    existentes = _extrair_ids(texto, prefixo)
    numeros = [int(item.split("-")[1]) for item in existentes]
    proximo = max(numeros, default=0) + 1
    return f"{prefixo}-{proximo:03d}"


def _limpar_cabecalho_documento(texto: str, titulo: str) -> str:
    linhas: list[str] = []
    for linha in texto.splitlines():
        if linha.startswith("<!-- DTC-001 "):
            continue
        if linha.strip() == f"# {titulo}":
            continue
        linhas.append(linha)
    return "\n".join(linhas).strip()


def _titulo_documento(base: str, ciclo: str, origem: str, corpo: str, status: str) -> str:
    return (
        f"# {base} — CICLO {ciclo}\n\n"
        + _envelope_comentario(origem, corpo, status)
        + "\n"
        + corpo
    )


def _atualizar_documento(
    caminho: Path,
    titulo: str,
    origem: str,
    secao: str,
    bloco: str,
    status: str,
) -> None:
    atual = _ler_texto(caminho)
    corpo = _limpar_cabecalho_documento(atual, titulo) if atual else ""
    if not corpo:
        corpo = f"## {secao}\n"
    elif f"## {secao}" not in corpo:
        corpo = corpo.rstrip() + f"\n\n## {secao}\n"
    corpo = corpo.rstrip() + "\n\n" + bloco.strip() + "\n"
    corpo = _sanitizar_para_escrita(corpo)
    completo = _titulo_documento(
        titulo, _nome_ciclo_do_nome(caminho), origem, corpo, status
    )
    escrever_texto_atomico(caminho, completo)


def _nome_ciclo_do_nome(caminho: Path) -> str:
    casou = re.search(r"ciclo-([0-9]+)", caminho.name)
    if casou:
        return casou.group(1)
    casou = re.search(r"ciclo-([0-9]+)", str(caminho))
    return casou.group(1) if casou else "01"


def registrar_fato_confirmado(
    projeto: Union[str, Path],
    ciclo: Union[int, str],
    *,
    id_incerteza: str,
    pergunta: str,
    valor_confirmado: str,
    responsavel: str,
    evidencia: str = "",
    origem_confirmacao: str = "Rodada 0",
    caminho: Optional[Union[str, Path]] = None,
) -> RegistroDocumento:
    """Registra confirmação factual da Rodada 0 em arquivo próprio do ciclo."""
    destino = Path(caminho) if caminho is not None else caminho_fatos_confirmados(projeto, ciclo)
    timestamp = timestamp_iso_local()
    identificador = str(id_incerteza).strip() or _proximo_id(_ler_texto(destino), "FAT")
    bloco = "\n".join(
        [
            f"### {identificador} — Confirmação factual",
            f"- **Incerteza:** {identificador}",
            f"- **Pergunta ao operador:** {formalizar_texto_decisor(pergunta)}",
            f"- **Valor confirmado:** {valor_confirmado}",
            f"- **Responsável:** {responsavel}",
            f"- **Evidência:** {evidencia}",
            f"- **Origem da confirmação:** {origem_confirmacao}",
            f"- **Timestamp:** {timestamp}",
        ]
    )
    _atualizar_documento(
        destino,
        f"FATOS CONFIRMADOS — CICLO {_nome_ciclo(ciclo)}",
        ORIGEM_FATOS,
        "Rodada 0 — Confirmações Factuais",
        bloco,
        "FATO_CONFIRMADO",
    )
    return RegistroDocumento(
        id=identificador,
        caminho=destino,
        timestamp_iso_local=timestamp,
        texto=bloco,
    )


def registrar_inspecao(
    projeto: Union[str, Path],
    ciclo: Union[int, str],
    *,
    descricao: str,
    resultado: str = "",
    evidencia: str = "",
    responsavel: str = "",
    caminho: Optional[Union[str, Path]] = None,
) -> RegistroDocumento:
    """Registra consulta de inspeção factual Read-Only como INS-xxx."""
    destino = Path(caminho) if caminho is not None else caminho_pauta_ciclo(projeto, ciclo)
    identificador = _proximo_id(_ler_texto(destino), "INS")
    timestamp = timestamp_iso_local()
    bloco = "\n".join(
        [
            f"### {identificador} — Inspeção Factual de Código",
            f"- **Descrição:** {formalizar_texto_decisor(descricao)}",
            f"- **Resultado:** {resultado}",
            f"- **Evidência:** {evidencia}",
            f"- **Responsável:** {responsavel or 'operador'}",
            f"- **Timestamp:** {timestamp}",
        ]
    )
    _atualizar_documento(
        destino,
        f"PAUTA DECISÓRIA — CICLO {_nome_ciclo(ciclo)}",
        ORIGEM_INSPECAO,
        "Inspeções Factuais",
        bloco,
        "INSPECAO_REGISTRADA",
    )
    return RegistroDocumento(
        id=identificador,
        caminho=destino,
        timestamp_iso_local=timestamp,
        texto=bloco,
    )


def registrar_regra_customizada(
    projeto: Union[str, Path],
    ciclo: Union[int, str],
    *,
    regra: str,
    motivo: str = "",
    responsavel: str = "",
    caminho: Optional[Union[str, Path]] = None,
) -> RegistroDocumento:
    """Registra regra customizada confirmada na deliberação como RGC-xxx."""
    destino = Path(caminho) if caminho is not None else caminho_pauta_ciclo(projeto, ciclo)
    identificador = _proximo_id(_ler_texto(destino), "RGC")
    timestamp = timestamp_iso_local()
    bloco = "\n".join(
        [
            f"### {identificador} — Regra Customizada Confirmada",
            f"- **Regra:** {formalizar_texto_decisor(regra)}",
            f"- **Motivo:** {motivo}",
            f"- **Responsável:** {responsavel or 'operador'}",
            f"- **Timestamp:** {timestamp}",
        ]
    )
    _atualizar_documento(
        destino,
        f"PAUTA DECISÓRIA — CICLO {_nome_ciclo(ciclo)}",
        ORIGEM_REGRA,
        "Regras Customizadas Confirmadas",
        bloco,
        "REGRA_CONFIRMADA",
    )
    return RegistroDocumento(
        id=identificador,
        caminho=destino,
        timestamp_iso_local=timestamp,
        texto=bloco,
    )


def _item_homologacao(item: Any) -> dict[str, str]:
    if isinstance(item, FichaDecisaoDOS):
        return {
            "id": item.id,
            "natureza": item.natureza,
            "resolucao": item.resolucao,
            "tecnica": item.escolha_vencedora,
            "alternativa": item.vedacoes,
            "condicionantes": item.condicionantes,
            "impacto_normativo": item.impacto_normativo,
            "data_responsavel": item.data_responsavel,
            "titulo": item.titulo,
        }
    if isinstance(item, Mapping):
        return {
            "id": str(item.get("id") or item.get("dos") or item.get("identificador") or ""),
            "natureza": str(item.get("natureza") or "DIRETRIZ_TECNICA_RECOMENDADA"),
            "resolucao": str(item.get("resolucao") or "APROVADA"),
            "tecnica": str(
                item.get("tecnica")
                or item.get("recomendacao")
                or item.get("escolha_vencedora")
                or ""
            ),
            "alternativa": str(
                item.get("alternativa")
                or item.get("alternativa_explicita")
                or item.get("vedacoes")
                or ""
            ),
            "condicionantes": str(item.get("condicionantes") or ""),
            "impacto_normativo": str(item.get("impacto_normativo") or ""),
            "data_responsavel": str(
                item.get("data_responsavel") or item.get("responsavel") or "operador"
            ),
            "titulo": str(item.get("titulo") or ""),
        }
    raise TypeError("item de homologação deve ser FichaDecisaoDOS ou mapeamento")


def homologar_tecnicas(
    itens: Iterable[Any],
    *,
    projeto: Optional[Union[str, Path]] = None,
    ciclo: Optional[Union[int, str]] = None,
    caminho: Optional[Union[str, Path]] = None,
) -> ResultadoHomologacao:
    """Homologa técnicas convergentes em blocos individuais e tabela-resumo."""
    normalizados = [_item_homologacao(item) for item in itens]
    for item in normalizados:
        if not item["id"]:
            raise ValueError("item de homologação sem ID")
        if item["natureza"] not in NATUREZAS:
            raise ValueError(f"natureza inválida na homologação: {item['natureza']}")
    blocos: list[str] = []
    linhas_tabela: list[str] = [
        "| ID | Natureza | Resolução | Técnica homologada | Alternativa explícita |",
        "|---|---|---|---|---|",
    ]
    for item in normalizados:
        tecnica = formalizar_texto_decisor(item["tecnica"])
        alternativa = formalizar_texto_decisor(item["alternativa"])
        condicionantes = formalizar_texto_decisor(item["condicionantes"])
        titulo = f" — {item['titulo']}" if item["titulo"] else ""
        blocos.append(
            "\n".join(
                [
                    f"### {item['id']}{titulo}",
                    f"- **Natureza:** {item['natureza']}",
                    f"- **Resolução:** {item['resolucao']}",
                    f"- **Técnica homologada:** {tecnica}",
                    f"- **Alternativa explícita:** {alternativa}",
                    f"- **Condicionantes do decisor:** {condicionantes}",
                    f"- **Impacto normativo:** {item['impacto_normativo']}",
                    f"- **Data responsável:** {item['data_responsavel']}",
                ]
            )
        )
        linha = (
            f"| {item['id']} | {item['natureza']} | {item['resolucao']} "
            f"| {tecnica.replace('|', '/')} | {alternativa.replace('|', '/')} |"
        )
        linhas_tabela.append(linha)
    corpo = "## Homologação Técnica em Blocos\n\n" + "\n\n".join(blocos) + "\n\n"
    corpo += "## Homologação Técnica — Tabela\n\n" + "\n".join(linhas_tabela) + "\n"
    corpo = _sanitizar_para_escrita(corpo)
    texto_sanitizado = (
        _envelope_comentario(ORIGEM_HOMOLOGACAO, corpo, "HOMOLOGADA")
        + corpo
    )
    destino_saida: Optional[Path] = None
    if caminho is not None:
        destino_saida = Path(caminho)
    elif projeto is not None and ciclo is not None:
        nome = _nome_ciclo(ciclo)
        destino_saida = (
            Path(projeto)
            / CICLOS_DIR
            / f"ciclo-{nome}"
            / f"homologacao-tecnicas-ciclo-{nome}.md"
        )
    if destino_saida is not None:
        escrever_texto_atomico(destino_saida, texto_sanitizado)
    return ResultadoHomologacao(
        texto=texto_sanitizado,
        caminho=destino_saida,
        ids=tuple(item["id"] for item in normalizados),
    )
