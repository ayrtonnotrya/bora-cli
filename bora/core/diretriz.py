"""Contrato vinculante da diretriz, hash estável, escopo e linter determinístico."""

from __future__ import annotations

import contextlib
import contextvars
import hashlib
import os
import re
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping, Optional, Sequence, Union

from .airlock import ErroAirlockResidual, sanitizar_texto_airlock, verificar_residual_airlock
from .caminhos import RUNTIME_DIR, escrever_texto_atomico, timestamp_iso_local
from .config import ConfigProjeto, carregar_config
from .petreas import ler_blocos_petreos

CODIGO_BLOQUEIO_DIRETRIZ = 2
SCHEMA_VERSION = 1
MARCADOR_VETO_DIRETRIZ = "VETO_DIRETRIZ"
ORIGEM_GRAVACAO = "bora.core.diretriz:gravar_diretriz_ativa"

CAMINHO_DIRETRIZ_ATIVA = Path(".bora") / "runtime" / "_diretriz_ativa.md"
CAMINHO_NORMATIVA = Path("docs") / "NORMATIVA.md"

SECOES_OBRIGATORIAS = (
    "Objetivo",
    "Entregáveis e Comportamentos Observáveis",
    "Critérios de Aceite",
    "Fora de Escopo",
    "Restrições",
)

SECAO_OBJETIVO = SECOES_OBRIGATORIAS[0]
SECAO_ENTREGAVEIS = SECOES_OBRIGATORIAS[1]
SECAO_CRITERIOS = SECOES_OBRIGATORIAS[2]
SECAO_FORA_ESCOPO = SECOES_OBRIGATORIAS[3]
SECAO_RESTRICOES = SECOES_OBRIGATORIAS[4]
SECOES_PROIBIDAS_PLACEHOLDER = (SECAO_FORA_ESCOPO, SECAO_RESTRICOES)

ESCOPO_PADRAO = "estrito"
ESCOPOS_VALIDOS = ("estrito", "amplo")

_ESCOPO_ATUAL: contextvars.ContextVar[str] = contextvars.ContextVar(
    "bora_diretriz_escopo", default=ESCOPO_PADRAO
)

_RE_DIR = re.compile(r"\bDIR-(\d{1,3})\b")
_RE_DIR_CANONICO = re.compile(r"\bDIR-\d{3}\b")
_RE_META = re.compile(r"<!--\s*DIRETRIZ_META\s*(.*?)-->", re.DOTALL | re.IGNORECASE)
_RE_TITULO = re.compile(r"^#\s+(.+?)\s*$")
_RE_SECAO = re.compile(r"^##\s+(.+?)\s*$")
_RE_BULLET = re.compile(r"^(\s*)[-*]\s+(.*)$")
_RE_PLACEHOLDER = re.compile(r"(?i:\bTBD\b)|\bTODO\b|\.{3,}|…")
_RE_MARCADOR_NOVO = re.compile(
    r"(?i)(?:\((?:novo|nova|novos|novas)[^)]*\)|\b(?:novo|nova|novos|novas)\s+"
    r"(?:arquivo|m[oó]dulo|pasta|diret[oó]rio|pacote|teste|fixture)\b|"
    r"\ba\s+criar\b|\bser[aá]\s+criad[oa]\b|\bnew\s+file\b|\bcriar\b)"
)
_RE_EXTENSOES_CAMINHO = (
    "py|md|toml|json|csv|svg|pdf|ya?ml|xml|txt|html|htm|sh|typ|rst|ini|cfg|lock|patch|log"
)
_RE_TOKEN_CAMINHO = re.compile(
    r"(?<![\w./-])((?:\.?[A-Za-z0-9_-]+/)+[A-Za-z0-9_.-]+/?|"
    r"[A-Za-z0-9_.-]+\.(?:" + _RE_EXTENSOES_CAMINHO + r"))(?![\w.-])"
)
_RE_DEFINICAO_DIR = re.compile(
    r"^\s*(?:[-*+]\s+(?:\*\*)?|#{1,6}\s+(?:\*\*)?)(DIR-\d{3})\b",
    re.MULTILINE,
)
_RE_BACKTICK = re.compile(r"`([^`\n]+)`")
_RE_SUFIXO_LINHA = re.compile(r":\d+(?::\d+)?$")
_PREFIXOS_EFEMEROS = (
    ".bora/runtime",
    ".bora/arquivo",
    "docs/ciclos",
)

_ADJETIVOS_VAGOS = (
    "adequado",
    "adequada",
    "adequados",
    "adequadas",
    "rapido",
    "rapida",
    "rapidos",
    "rapidas",
    "bom",
    "boa",
    "bons",
    "boas",
    "melhor",
    "melhores",
    "melhorar",
    "eficiente",
    "eficientes",
    "robusto",
    "robusta",
    "robustos",
    "robustas",
    "simples",
    "facil",
    "faceis",
    "amigavel",
    "amigaveis",
    "intuitivo",
    "intuitiva",
    "moderno",
    "moderna",
    "otimizado",
    "otimizada",
    "correto",
    "correta",
    "apropriado",
    "apropriada",
    "suficiente",
    "razoavel",
    "estavel",
    "limpo",
    "limpa",
    "claro",
    "clara",
    "flexivel",
    "escalavel",
    "qualidade",
    "consistente",
    "preciso",
    "precisa",
    "relevante",
    "completo",
    "completa",
    "seguro",
    "segura",
    "performatico",
    "elegante",
    "enxuto",
    "enxuta",
    "satisfatorio",
    "satisfatoria",
    "excelente",
    "otimo",
    "otima",
)
_RE_ADJETIVOS_VAGOS = re.compile(
    r"(?i)\b(?:" + "|".join(_ADJETIVOS_VAGOS) + r")\b"
)
_RE_EVIDENCIA_VERIFICAVEL = re.compile(
    r"(?i)(?:\b\d+(?:[.,]\d+)?\s*(?:%|ms|segundos?|s\b|kb|kib|mb|mib|bytes?|"
    r"itens?|etapas?|testes?|linhas?|arquivos?|vezes|x\b)|\b\d+\s*(?:<=|>=|==|!=|<|>)\s*\d+|"
    r"\b(?:<=|>=|==|!=)\s*\d+|`[^`]+`|"
    r"\b(?:python3?|unittest|pytest|git|bora|grep|rg|make|assert|exit)\b|"
    r"\b[A-Za-z0-9_./-]+\.(?:" + _RE_EXTENSOES_CAMINHO + r")\b|"
    r"\b(?:status|selo|exit|saida|saída)\s*(?:=|:|em|igual)\s*[A-Za-z0-9_]+)"
)
_RE_TEXTO_CONFLITO_ACAO = re.compile(
    r"(?i)\b(?:alter\w*|modific\w*|revog\w*|remov\w*|apag\w*|exclu\w*|desativ\w*|"
    r"dispens\w*|desabilit\w*|ignor\w*|pul\w*|bypass\w*|contorn\w*|adicion\w*|"
    r"inclu\w*|instal\w*|permit\w*|aceit\w*|preench\w*|import\w*|embut\w*)\b"
)
_RE_NEGACAO = re.compile(
    r"(?i)\b(?:n[aã]o|nunca|jamais|vedado|vedada|proibido|proibida|sem|impedir|bloquear)\b"
)

_CONFLITOS_PETREAS: Mapping[str, tuple[tuple[re.Pattern[str], str], ...]] = {
    "INV-001": (
        (
            re.compile(
                r"(?i)\b(?:adicion\w*|inclu\w*|instal\w*|aceit\w*|permit\w*|us\w*|utiliz\w*)\b"
                r"[^.;\n]{0,100}\b(?:depend[êe]ncias?|bibliotecas?|pacotes?)\b"
                r"[^.;\n]{0,60}\b(?:extras?|obrigat[óo]rias?|terceiros?|externas?)\b"
            ),
            "permissão para dependências Python extras além da biblioteca padrão e rich",
        ),
        (
            re.compile(r"(?i)\b(?:pip\s+install|requirements\.txt|poetry\s+add)\b"),
            "instalação de dependências externas em desacordo com INV-001",
        ),
    ),
    "INV-002": (
        (
            re.compile(
                r"(?i)\b(?:import\w*|inclu\w*)\b[^.;\n]{0,100}"
                r"(?:bora/packs|regras?\s+(?:de|do)\s+dom[ií]nio|"
                r"extens[õo]es\s+(?:de|do)\s+dom[ií]nio)"
            ),
            "importação ou embutimento de domínio em bora/core em desacordo com INV-002",
        ),
        (
            re.compile(
                r"(?i)\b(?:bora/core|n[uú]cleo)\b[^.;\n]{0,80}"
                r"\b(?:import\w*|embut\w*)\b[^.;\n]{0,60}\b(?:bora/packs|dom[ií]nio)\b"
            ),
            "violação da separação núcleo × packs prevista em INV-002",
        ),
    ),
    "INV-003": (
        (
            re.compile(
                r"(?i)\b(?:alter\w*|modific\w*|edit\w*|remov\w*|apag\w*|exclu\w*)\b"
                r"[^.;\n]{0,100}\b(?:evid[êe]ncias?|evidencias/|manifesto\s+de\s+evid[êe]ncias?)\b"
            ),
            "alteração ou remoção de evidências brutas em desacordo com INV-003",
        ),
        (
            re.compile(
                r"(?i)\bpreench\w*\b[^.;\n]{0,100}\b(?:incerteza|ileg[ií]vel|incerto)\b"
                r"[^.;\n]{0,60}\bsem\s+(?:registro|confirma[çc][ãa]o)\b"
            ),
            "preenchimento de incerteza factual sem confirmação humana em desacordo com INV-003",
        ),
    ),
    "INV-004": (
        (
            re.compile(
                r"(?i)\b(?:alter\w*|modific\w*|revog\w*|remov\w*|desproteg\w*)\b"
                r"[^.;\n]{0,100}\b(?:cl[aá]usula\s+p[ée]trea|petreas|docs/NORMATIVA\.md|normativa)\b"
            ),
            "alteração ou revogação de Cláusula Pétrea em desacordo com INV-004",
        ),
        (
            re.compile(
                r"(?i)\b(?:revog\w*|desativ\w*|dispens\w*|ignor\w*|remov\w*)\b[^.;\n]{0,40}\bINV-\d{3}\b"
            ),
            "revogação explícita de Cláusula Pétrea em desacordo com INV-004",
        ),
    ),
    "INV-005": (
        (
            re.compile(
                r"(?i)\b(?:desativ\w*|dispens\w*|desabilit\w*|ignor\w*|remov\w*|pul\w*|bypass\w*|contorn\w*)\b"
                r"[^.;\n]{0,80}\b(?:airlock|sanitiza[çc][aã]o|sanitiz\w*|mascaramento)\b"
            ),
            "desativação ou dispensa do Airlock em desacordo com INV-005",
        ),
        (
            re.compile(
                r"(?i)\b(?:permit\w*|aceit\w*|exp\w*)\b[^.;\n]{0,80}"
                r"\b(?:segredos?|credenciais?|tokens?)\b[^.;\n]{0,60}"
                r"\b(?:em\s+logs?|em\s+sa[ií]das?|sem\s+sanitiza[çc][aã]o)\b"
            ),
            "exposição de segredo sem sanitização em desacordo com INV-005",
        ),
    ),
}


class VetoDiretrizInvalido(ValueError):
    """Indica VETO_DIRETRIZ sem conflito normativo material explícito."""


@dataclass(frozen=True)
class CriterioVago:
    identificador: str
    termo: str
    texto: str
    linha: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "identificador": self.identificador,
            "termo": self.termo,
            "texto": self.texto,
            "linha": self.linha,
        }


@dataclass(frozen=True)
class VetoDiretriz:
    identificador: str
    motivo: str
    conflito_normativo: str
    valido: bool
    linha: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "identificador": self.identificador,
            "motivo": self.motivo,
            "conflito_normativo": self.conflito_normativo,
            "valido": self.valido,
            "linha": self.linha,
        }


@dataclass(frozen=True)
class ResultadoLinter:
    ok: bool
    bloqueado: bool
    estrito: bool
    secoes_faltantes: tuple[str, ...] = ()
    secoes_vazias: tuple[str, ...] = ()
    ids: tuple[str, ...] = ()
    ids_duplicados: tuple[str, ...] = ()
    ids_invalidos: tuple[str, ...] = ()
    criterios_vagos: tuple[CriterioVago, ...] = ()
    caminhos_ausentes: tuple[str, ...] = ()
    conflitos_petreos: tuple[str, ...] = ()
    erros: tuple[str, ...] = ()
    avisos: tuple[str, ...] = ()
    codigo: int = 0

    def __bool__(self) -> bool:
        return self.ok

    def __int__(self) -> int:
        return self.codigo

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "origem": "bora.core.diretriz:validar_qualidade_diretriz",
            "hash_referencia": "",
            "timestamp_iso_local": timestamp_iso_local(),
            "status": "APROVADO" if self.ok else "BLOQUEADO",
            "ok": self.ok,
            "bloqueado": self.bloqueado,
            "estrito": self.estrito,
            "codigo": self.codigo,
            "secoes_faltantes": list(self.secoes_faltantes),
            "secoes_vazias": list(self.secoes_vazias),
            "ids": list(self.ids),
            "ids_duplicados": list(self.ids_duplicados),
            "ids_invalidos": list(self.ids_invalidos),
            "criterios_vagos": [item.to_dict() for item in self.criterios_vagos],
            "caminhos_ausentes": list(self.caminhos_ausentes),
            "conflitos_petreos": list(self.conflitos_petreos),
            "erros": list(self.erros),
            "avisos": list(self.avisos),
        }


@dataclass(frozen=True)
class ResultadoGravacaoDiretriz:
    ok: bool
    caminho: Path
    hash_diretriz: str
    texto: str
    status: str = "GRAVADA"
    escopo_persistido: str = ESCOPO_PADRAO

    def __bool__(self) -> bool:
        return self.ok

    def __int__(self) -> int:
        return 0 if self.ok else CODIGO_BLOQUEIO_DIRETRIZ

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "origem": ORIGEM_GRAVACAO,
            "hash_referencia": self.hash_diretriz,
            "timestamp_iso_local": timestamp_iso_local(),
            "status": self.status,
            "ok": self.ok,
            "caminho": str(self.caminho),
            "hash_diretriz": self.hash_diretriz,
            "escopo_persistido": self.escopo_persistido,
        }


@dataclass(frozen=True)
class ResultadoFinalizacao:
    ok: bool
    codigo: int
    status: str
    linter: ResultadoLinter
    gravacao: Optional[ResultadoGravacaoDiretriz] = None
    motivo: str = ""

    def __bool__(self) -> bool:
        return self.ok

    def __int__(self) -> int:
        return self.codigo

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "origem": "bora.core.diretriz:finalizar_diretriz",
            "hash_referencia": self.gravacao.hash_diretriz if self.gravacao else "",
            "timestamp_iso_local": timestamp_iso_local(),
            "status": self.status,
            "ok": self.ok,
            "codigo": self.codigo,
            "motivo": self.motivo,
            "linter": self.linter.to_dict(),
            "gravacao": self.gravacao.to_dict() if self.gravacao else None,
        }


@dataclass(frozen=True)
class ResultadoCobertura:
    ok: bool
    erros: tuple[str, ...] = ()
    avisos: tuple[str, ...] = ()
    por_dir: Mapping[str, Mapping[str, tuple[str, ...]]] = field(default_factory=dict)
    codigo: int = 0

    def __bool__(self) -> bool:
        return self.ok

    def __int__(self) -> int:
        return self.codigo

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "origem": "bora.core.diretriz:validar_cobertura_diretriz",
            "hash_referencia": "",
            "timestamp_iso_local": timestamp_iso_local(),
            "status": "OK" if self.ok else "BLOQUEADO",
            "ok": self.ok,
            "codigo": self.codigo,
            "erros": list(self.erros),
            "avisos": list(self.avisos),
            "por_dir": {
                chave: {k: list(v) for k, v in valor.items()}
                for chave, valor in self.por_dir.items()
            },
        }


@dataclass(frozen=True)
class DiretrizAtiva:
    caminho: Path
    meta: Mapping[str, str]
    corpo: str
    texto: str
    hash_declarado: str
    hash_calculado: str
    escopo: str
    ids: tuple[str, ...]

    @property
    def hash_valido(self) -> bool:
        return bool(self.hash_declarado) and self.hash_declarado == self.hash_calculado

    @property
    def ok(self) -> bool:
        return self.hash_valido

    def __bool__(self) -> bool:
        return self.ok


@dataclass(frozen=True)
class Diretriz:
    texto: str
    corpo: str
    meta: Mapping[str, str] = field(default_factory=dict)

    @property
    def ids(self) -> tuple[str, ...]:
        return extrair_ids_diretriz(self.texto)

    @property
    def hash_diretriz(self) -> str:
        return calcular_diretriz_hash(self.corpo)

    def __str__(self) -> str:
        return self.texto


def modo_escopo_ativo() -> str:
    """Retorna o modo de escopo efetivo da execução corrente."""
    valor = _ESCOPO_ATUAL.get()
    return valor if valor in ESCOPOS_VALIDOS else ESCOPO_PADRAO


def escopo_e_estrito() -> bool:
    return modo_escopo_ativo() == ESCOPO_PADRAO


def escopo_persistido() -> str:
    """Escopo gravado em disco é sempre estrito; modo amplo nunca é persistido."""
    return ESCOPO_PADRAO


@contextlib.contextmanager
def usar_modo_amplo() -> Iterator[str]:
    """Ativa o modo amplo apenas por contextvars na execução corrente."""
    token = _ESCOPO_ATUAL.set("amplo")
    try:
        yield "amplo"
    finally:
        _ESCOPO_ATUAL.reset(token)


@contextlib.contextmanager
def usar_modo_escopo(modo: str) -> Iterator[str]:
    if modo not in ESCOPOS_VALIDOS:
        raise ValueError(f"modo de escopo inválido: {modo}")
    token = _ESCOPO_ATUAL.set(modo)
    try:
        yield modo
    finally:
        _ESCOPO_ATUAL.reset(token)


def _sem_acentos(texto: str) -> str:
    normalizado = unicodedata.normalize("NFKD", str(texto))
    return "".join(ch for ch in normalizado if not unicodedata.combining(ch))


def _normalizar_titulo_secao(titulo: str) -> str:
    limpo = str(titulo).strip().strip("*").strip().rstrip(":").strip()
    return re.sub(r"\s+", " ", _sem_acentos(limpo)).lower()


_MAPA_SECOES = {
    _normalizar_titulo_secao(secao): secao for secao in SECOES_OBRIGATORIAS
}


def canonicalizar_ids_texto(texto: str) -> str:
    """Normaliza IDs DIR-xxx para três dígitos estáveis."""

    def _substituir(match: re.Match[str]) -> str:
        numero = int(match.group(1))
        return f"DIR-{numero:03d}"

    return _RE_DIR.sub(_substituir, str(texto))


def extrair_meta_diretriz(texto: str) -> tuple[dict[str, str], str]:
    conteudo = "" if texto is None else str(texto)
    casou = _RE_META.search(conteudo)
    if not casou:
        return {}, conteudo.lstrip("\ufeff")
    meta: dict[str, str] = {}
    for linha in casou.group(1).splitlines():
        limpou = linha.strip()
        if not limpou or ":" not in limpou:
            continue
        chave, valor = limpou.split(":", 1)
        meta[chave.strip().upper()] = valor.strip()
    corpo = (conteudo[: casou.start()] + conteudo[casou.end() :]).lstrip("\n")
    return meta, corpo


def calcular_diretriz_hash(corpo: str) -> str:
    """SHA-256 determinístico do corpo normalizado da diretriz."""
    return hashlib.sha256(str(corpo).strip().encode("utf-8")).hexdigest()


calcular_hash_diretriz = calcular_diretriz_hash


def _parse_documento(texto: str) -> dict[str, Any]:
    _meta, corpo = extrair_meta_diretriz(texto)
    linhas = corpo.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    titulo: Optional[str] = None
    secoes: dict[str, list[tuple[int, str]]] = {}
    duplicadas: list[str] = []
    atual: Optional[str] = None
    for numero, linha in enumerate(linhas, start=1):
        if titulo is None and atual is None and not secoes:
            casou_titulo = _RE_TITULO.match(linha.strip())
            if casou_titulo and not linha.startswith("##"):
                titulo = linha.strip()
                continue
        casou_secao = _RE_SECAO.match(linha.strip())
        if casou_secao and not linha.startswith("###"):
            chave = _normalizar_titulo_secao(casou_secao.group(1))
            canonica = _MAPA_SECOES.get(chave)
            if canonica is not None:
                if canonica in secoes:
                    duplicadas.append(canonica)
                else:
                    secoes[canonica] = []
                atual = canonica
                continue
            atual = None
            continue
        if atual is not None:
            secoes[atual].append((numero, linha))
    return {
        "titulo": titulo,
        "secoes": secoes,
        "duplicadas": tuple(duplicadas),
        "corpo": corpo,
    }


def _linhas_conteudo(linhas: Sequence[tuple[int, str]]) -> list[str]:
    valores = [linha.rstrip() for _numero, linha in linhas]
    while valores and not valores[0].strip():
        valores.pop(0)
    while valores and not valores[-1].strip():
        valores.pop()
    return valores


def _atribuir_ids_entregaveis(
    secoes: Mapping[str, Sequence[tuple[int, str]]],
    ids_existentes: Sequence[str],
) -> list[str]:
    linhas = _linhas_conteudo(secoes.get(SECAO_ENTREGAVEIS, ()))
    usados = set(ids_existentes)
    proximo = 1
    resultado: list[str] = []
    for linha in linhas:
        casou = _RE_BULLET.match(linha)
        if casou and not casou.group(1):
            conteudo = casou.group(2).strip()
            if not _RE_DIR_CANONICO.search(conteudo):
                while f"DIR-{proximo:03d}" in usados:
                    proximo += 1
                identificador = f"DIR-{proximo:03d}"
                usados.add(identificador)
                proximo += 1
                conteudo = re.sub(r"^\*\*(.+?)\*\*\s*[—–-]\s*", r"\1 — ", conteudo)
                linha = f"- **{identificador}** — {conteudo}"
        resultado.append(linha)
    return resultado


def normalizar_diretriz(texto: str) -> str:
    """Normaliza seções, IDs DIR-xxx e título da diretriz."""
    meta, _corpo = extrair_meta_diretriz(texto)
    if meta.get("ESCOPO") and modo_escopo_ativo() == ESCOPO_PADRAO:
        texto = str(texto)
    documento = _parse_documento(texto)
    secoes_brutas: Mapping[str, Sequence[tuple[int, str]]] = {
        secao: [(numero, canonicalizar_ids_texto(linha)) for numero, linha in linhas]
        for secao, linhas in documento["secoes"].items()
    }
    ids_antes = tuple(
        dict.fromkeys(
            match.group(0)
            for _n, linha in (item for linhas in secoes_brutas.values() for item in linhas)
            for match in re.finditer(r"\bDIR-\d{3}\b", linha)
        )
    )
    titulo = documento["titulo"] or "# Diretriz Vinculante"
    saida: list[str] = [titulo, ""]
    for secao in SECOES_OBRIGATORIAS:
        linhas = _linhas_conteudo(secoes_brutas.get(secao, ()))
        if secao == SECAO_ENTREGAVEIS:
            linhas = _atribuir_ids_entregaveis(secoes_brutas, ids_antes)
        linhas = [canonicalizar_ids_texto(linha) for linha in linhas]
        limpas = [linha.rstrip() for linha in linhas]
        while limpas and not limpas[-1].strip():
            limpas.pop()
        saida.append(f"## {secao}")
        saida.append("")
        if limpas:
            saida.extend(limpas)
        saida.append("")
    while saida and not saida[-1].strip():
        saida.pop()
    return "\n".join(saida) + "\n"


normalizar_ids_diretriz = normalizar_diretriz


def extrair_ids_diretriz(texto: Union[str, Diretriz]) -> tuple[str, ...]:
    conteudo = texto.texto if isinstance(texto, Diretriz) else str(texto)
    corpo = extrair_meta_diretriz(conteudo)[1]
    return tuple(
        dict.fromkeys(
            f"DIR-{int(match.group(1)):03d}"
            for match in _RE_DIR.finditer(corpo)
        )
    )


def _blocos_itens(linhas: Sequence[tuple[int, str]]) -> list[tuple[int, str]]:
    blocos: list[tuple[int, str]] = []
    atual_numero: Optional[int] = None
    atual_partes: list[str] = []
    for numero, linha in linhas:
        if _RE_SECAO.match(linha.strip()) or linha.strip().startswith("#"):
            if atual_numero is not None:
                blocos.append((atual_numero, " ".join(atual_partes).strip()))
                atual_numero = None
                atual_partes = []
            continue
        casou = _RE_BULLET.match(linha)
        if casou:
            if atual_numero is not None:
                blocos.append((atual_numero, " ".join(atual_partes).strip()))
            atual_numero = numero
            atual_partes = [casou.group(2).strip()]
        elif linha.strip():
            if atual_numero is None:
                atual_numero = numero
            atual_partes.append(linha.strip())
        elif atual_numero is not None and atual_partes:
            blocos.append((atual_numero, " ".join(atual_partes).strip()))
            atual_numero = None
            atual_partes = []
    if atual_numero is not None:
        blocos.append((atual_numero, " ".join(atual_partes).strip()))
    return [(n, t) for n, t in blocos if t]


def _linhas_da_secao(documento: Mapping[str, Any], secao: str) -> list[tuple[int, str]]:
    return list(documento["secoes"].get(secao, ()))


def _secao_vazia(linhas: Sequence[tuple[int, str]]) -> bool:
    for _numero, linha in linhas:
        limpa = linha.strip()
        if limpa and limpa not in ("-", "*"):
            return False
    return True


def _segmento_caminho_plausivel(segmento: str) -> bool:
    if not segmento:
        return False
    if segmento in (".", ".."):
        return True
    if segmento.isupper() and len(segmento) >= 2:
        return False
    return bool(re.fullmatch(r"\??[A-Za-z0-9_.-]+", segmento))


_RAIZES_CAMINHO_CONHECIDAS = {
    ".bora",
    "bora",
    "docs",
    "tests",
    "fixtures",
    "evidencias",
    "modelo",
    "saida",
    "skills",
    "prompts",
    "sensores",
}


def _caminho_candidato_plausivel(limpo: str) -> bool:
    partes = [parte for parte in limpo.split("/") if parte]
    if not partes:
        return False
    if not all(_segmento_caminho_plausivel(parte) for parte in partes):
        return False
    ultimo = partes[-1]
    tem_extensao = bool(re.search(r"\.(?:" + _RE_EXTENSOES_CAMINHO + r")$", ultimo))
    if tem_extensao:
        return True
    if limpo.endswith("/") and partes[0] in _RAIZES_CAMINHO_CONHECIDAS:
        return True
    if len(partes) >= 2 and partes[0] in _RAIZES_CAMINHO_CONHECIDAS:
        return True
    return False


def _extrair_caminhos(texto: str) -> list[tuple[str, int, str]]:
    achados: list[tuple[str, int, str]] = []
    vistas: set[tuple[str, int]] = set()
    for numero, linha in enumerate(texto.splitlines(), start=1):
        candidatos: list[str] = []
        intervalos_codigo = [
            (casou.start(), casou.end())
            for casou in _RE_BACKTICK.finditer(linha)
        ]
        for casou in _RE_BACKTICK.finditer(linha):
            conteudo = casou.group(1).strip()
            if not conteudo:
                continue
            if " " not in conteudo:
                candidatos.append(conteudo.strip("()[]{}<>,;\"'"))
            for token in re.split(r"\s+", conteudo):
                limpo = token.strip("()[]{}<>,;\"'")
                if limpo and "/" in limpo:
                    candidatos.append(limpo)
        for casou in _RE_TOKEN_CAMINHO.finditer(linha):
            if any(
                inicio <= casou.start() < fim
                for inicio, fim in intervalos_codigo
            ):
                continue
            if re.match(r"#(?!\d)", linha[casou.end() :]):
                continue
            candidatos.append(casou.group(1))
        for candidato in candidatos:
            limpo = candidato.strip().strip("()[]{}<>,;\"'").replace("\\", "/")
            limpo = _RE_SUFIXO_LINHA.sub("", limpo)
            if not limpo:
                continue
            if any(caractere in limpo for caractere in ("*", "{", "}", "<", ">", "|", "=", ":")):
                continue
            if "://" in limpo or limpo.startswith(("http", "-", "~")):
                continue
            if re.fullmatch(r"(?:DIR|DOS|ETP|INV|RGN|DTC|CTN|INS|RGC|FIS)-[A-Za-z0-9-]+", limpo):
                continue
            normalizado = limpo[2:] if limpo.startswith("./") else limpo
            if normalizado.startswith("/"):
                continue
            possui_extensao = bool(
                re.search(r"\.(?:" + _RE_EXTENSOES_CAMINHO + r")$", normalizado)
            )
            if not possui_extensao and "/" not in normalizado:
                continue
            if not _caminho_candidato_plausivel(normalizado):
                continue
            if any(
                normalizado == prefixo or normalizado.startswith(prefixo + "/")
                for prefixo in _PREFIXOS_EFEMEROS
            ):
                continue
            chave = (normalizado, numero)
            if chave in vistas:
                continue
            vistas.add(chave)
            achados.append((normalizado, numero, linha))
    return achados


def _caminho_marcado_novo(caminho: str, linha: str) -> bool:
    inicio_busca = 0
    while True:
        indice = linha.find(caminho, inicio_busca)
        if indice < 0:
            break
        inicio_busca = indice + len(caminho)
        antes = linha[max(0, indice - 30) : indice]
        depois = linha[indice + len(caminho) : indice + len(caminho) + 35]
        if re.match(
            r"(?i)^\s*[\`'\"]?\s*\((?:novo|nova|novos|novas)[^)]*\)", depois
        ):
            return True
        if re.match(
            r"(?i)^\s*[\`'\"]?\s*[—–,-]?\s*(?:novo arquivo|novo m[oó]dulo|"
            r"nova pasta|a criar|ser[aá] criado|ser[aá] criada|new file)\b",
            depois,
        ):
            return True
        if re.search(
            r"(?i)\b(?:novo|nova)\s+(?:arquivo|m[oó]dulo|pasta|diret[oó]rio)\b"
            r"[^.;\n]{0,20}$",
            antes,
        ):
            return True
        if re.search(r"(?i)\ba\s+criar\b[^.;\n]{0,20}$", antes):
            return True
    return False


def _negacao_antes(segmento: str, posicao: int) -> bool:
    prefixo = segmento[:posicao]
    return bool(
        re.search(
            r"(?i)\b(?:n[aã]o|nunca|jamais|vedado|vedada|proibido|proibida|sem|"
            r"zero|nenhum|nenhuma|impedir|bloquear)\b",
            prefixo,
        )
    )


def _detectar_conflitos_petreos(
    texto: str, projeto: Union[str, Path], normativa_path: Optional[Union[str, Path]]
) -> tuple[str, ...]:
    caminho_normativa = (
        Path(normativa_path)
        if normativa_path is not None
        else Path(projeto) / CAMINHO_NORMATIVA
    )
    if not caminho_normativa.is_file():
        return ()
    try:
        texto_normativa = caminho_normativa.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ()
    blocos = {bloco.id: bloco for bloco in ler_blocos_petreos(texto_normativa)}
    if not blocos:
        return ()
    segmentos: list[str] = []
    for linha in texto.splitlines():
        for parte in re.split(r"(?<=[.!?;])\s+|\s+,\s*(?=(?:mas|porém|entretanto|contudo)\b)", linha):
            limpa = parte.strip()
            if limpa:
                segmentos.append(limpa)
    conflitos: list[str] = []
    for segmento in segmentos:
        if not _RE_TEXTO_CONFLITO_ACAO.search(segmento):
            continue
        if re.search(r"(?i)desbloquear-petrea|desbloqueio\s+auditado|snapshot\s+can[ôo]nico", segmento):
            continue
        for identificador, regras in _CONFLITOS_PETREAS.items():
            if identificador not in blocos:
                continue
            for regex, descricao in regras:
                casou = regex.search(segmento)
                if not casou:
                    continue
                if _negacao_antes(segmento, casou.start()):
                    continue
                mensagem = f"{identificador}: {descricao}"
                if mensagem not in conflitos:
                    conflitos.append(mensagem)
                break
    for identificador in blocos:
        if any(item.startswith(identificador + ":") for item in conflitos):
            continue
        padrao = re.compile(
            rf"(?i)\b(?:revog\w*|desativ\w*|dispens\w*|ignor\w*|remov\w*|alter\w*)\b[^.;\n]{{0,40}}\b{re.escape(identificador)}\b"
        )
        for segmento in segmentos:
            casou = padrao.search(segmento)
            if casou and not _negacao_antes(segmento, casou.start()):
                conflitos.append(
                    f"{identificador}: conflito potencial com Cláusula Pétrea da NORMATIVA"
                )
                break
    return tuple(conflitos)


def validar_qualidade_diretriz(
    diretriz: Union[str, Diretriz],
    projeto: Union[str, Path] = ".",
    *,
    estrito: bool = False,
    caminhos_novos: Sequence[str] = (),
    normativa_path: Optional[Union[str, Path]] = None,
    insumos: Sequence[Union[str, Path]] = (),
) -> ResultadoLinter:
    """Linter determinístico da diretriz (0 tokens): seções, IDs, critérios, caminhos e pétreas."""
    texto_bruto = diretriz.texto if isinstance(diretriz, Diretriz) else str(diretriz or "")
    meta, corpo = extrair_meta_diretriz(texto_bruto)
    corpo = canonicalizar_ids_texto(corpo)
    documento = _parse_documento(corpo)
    secoes = documento["secoes"]
    faltantes = tuple(secao for secao in SECOES_OBRIGATORIAS if secao not in secoes)
    vazias = tuple(
        secao
        for secao in SECOES_OBRIGATORIAS
        if secao in secoes and _secao_vazia(secoes[secao])
    )
    erros: list[str] = []
    avisos: list[str] = []
    for secao in faltantes:
        erros.append(f"seção obrigatória ausente: {secao}")
    for secao in vazias:
        if secao not in faltantes:
            erros.append(f"seção obrigatória vazia: {secao}")
    for secao in documento["duplicadas"]:
        erros.append(f"seção duplicada: {secao}")

    ids_sequencia = list(extrair_ids_diretriz(corpo))
    contagem: dict[str, int] = {}
    for match in _RE_DEFINICAO_DIR.finditer(corpo):
        identificador = match.group(1)
        contagem[identificador] = contagem.get(identificador, 0) + 1
    duplicados = tuple(sorted(item for item, total in contagem.items() if total > 1))
    invalidos = tuple(
        sorted(
            {
                coordenada
                for coordenada in re.findall(r"\bDIR-\d+\b", corpo)
                if not re.fullmatch(r"DIR-(?!000)\d{3}", coordenada)
            }
        )
    )
    for identificador in duplicados:
        erros.append(f"ID DIR duplicado: {identificador}")
    for identificador in invalidos:
        erros.append(f"ID DIR inválido: {identificador}")
    if SECAO_ENTREGAVEIS in secoes:
        for _numero, bloco in _blocos_itens(secoes[SECAO_ENTREGAVEIS]):
            if not _RE_DIR_CANONICO.search(bloco):
                resumo = bloco.strip()[:80]
                erros.append(f"entregável sem ID DIR-xxx: {resumo}")

    for secao in SECOES_PROIBIDAS_PLACEHOLDER:
        if secao not in secoes or secao in faltantes:
            continue
        conteudo_secao = "\n".join(linha for _n, linha in secoes[secao])
        if _RE_PLACEHOLDER.search(conteudo_secao):
            erros.append(
                f"seção {secao} contém placeholder ou preenchimento pendente (TBD/...)"
            )

    criterios_vagos: list[CriterioVago] = []
    if SECAO_CRITERIOS in secoes:
        for numero, bloco in _blocos_itens(secoes[SECAO_CRITERIOS]):
            casou_vago = _RE_ADJETIVOS_VAGOS.search(_sem_acentos(bloco))
            if not casou_vago:
                casou_vago = _RE_ADJETIVOS_VAGOS.search(bloco)
            if not casou_vago:
                continue
            if _RE_EVIDENCIA_VERIFICAVEL.search(bloco):
                continue
            identificador = "DIR-???"
            casou_id = _RE_DIR_CANONICO.search(bloco)
            if casou_id:
                identificador = casou_id.group(0)
            termo = casou_vago.group(0)
            criterio = CriterioVago(
                identificador=identificador,
                termo=termo,
                texto=bloco,
                linha=numero,
            )
            criterios_vagos.append(criterio)
            avisos.append(
                f"critério de aceite vago ({identificador}, termo '{termo}'): "
                "sem métrica, comando ou artefato verificável"
            )

    caminhos_ausentes: list[str] = []
    projeto_path = Path(projeto)
    novos_explicitos = {
        str(item).strip().strip("./").replace("\\", "/")
        for item in caminhos_novos
        if str(item).strip()
    }
    indice_basenames: Optional[set[str]] = None

    def _existe_no_projeto(caminho: str) -> bool:
        nonlocal indice_basenames
        alvo = projeto_path / caminho.rstrip("/")
        if alvo.exists():
            return True
        if "/" not in caminho:
            if indice_basenames is None:
                indice_basenames = set()
                for atual, diretorios, nomes in os.walk(projeto_path, followlinks=False):
                    diretorios[:] = [
                        item
                        for item in diretorios
                        if item not in (".git", "__pycache__", ".pytest_cache", ".venv", "venv")
                    ]
                    indice_basenames.update(nomes)
            return caminho in indice_basenames
        return False

    for caminho, _numero, linha in _extrair_caminhos(corpo):
        if caminho in novos_explicitos or _caminho_marcado_novo(caminho, linha):
            continue
        if not _existe_no_projeto(caminho):
            caminhos_ausentes.append(caminho)
            avisos.append(f"caminho citado não existe fisicamente: {caminho}")
    for insumo in insumos:
        bruto = str(insumo)
        alvo = Path(bruto)
        if not alvo.is_absolute():
            alvo = projeto_path / alvo
        if not alvo.exists():
            texto_insumo = f"insumo:{bruto}"
            caminhos_ausentes.append(texto_insumo)
            avisos.append(f"insumo citado não existe fisicamente: {bruto}")

    conflitos = _detectar_conflitos_petreos(corpo, projeto, normativa_path)
    for conflito in conflitos:
        avisos.append(f"conflito prévio com Cláusula Pétrea: {conflito}")

    estrito = bool(estrito)
    if estrito:
        erros.extend(avisos)
        avisos_final: list[str] = []
    else:
        avisos_final = list(avisos)
    bloqueado = bool(erros)
    return ResultadoLinter(
        ok=not bloqueado,
        bloqueado=bloqueado,
        estrito=estrito,
        secoes_faltantes=faltantes,
        secoes_vazias=vazias,
        ids=tuple(ids_sequencia),
        ids_duplicados=duplicados,
        ids_invalidos=invalidos,
        criterios_vagos=tuple(criterios_vagos),
        caminhos_ausentes=tuple(dict.fromkeys(caminhos_ausentes)),
        conflitos_petreos=conflitos,
        erros=tuple(erros),
        avisos=tuple(avisos_final),
        codigo=CODIGO_BLOQUEIO_DIRETRIZ if bloqueado else 0,
    )


validar_diretriz = validar_qualidade_diretriz


def formatar_relatorio_linter(resultado: ResultadoLinter) -> str:
    linhas = [
        f"Linter da diretriz: {'APROVADO' if resultado.ok else 'BLOQUEADO'}"
        + (" (modo estrito)" if resultado.estrito else ""),
        f"IDs: {', '.join(resultado.ids) if resultado.ids else 'nenhum'}",
    ]
    if resultado.secoes_faltantes:
        linhas.append("Seções faltantes: " + ", ".join(resultado.secoes_faltantes))
    if resultado.secoes_vazias:
        linhas.append("Seções vazias: " + ", ".join(resultado.secoes_vazias))
    for erro in resultado.erros:
        linhas.append(f"ERRO: {erro}")
    for aviso in resultado.avisos:
        linhas.append(f"AVISO: {aviso}")
    if resultado.criterios_vagos:
        linhas.append(
            "Critérios vagos: "
            + "; ".join(
                f"{item.identificador} ({item.termo})" for item in resultado.criterios_vagos
            )
        )
    if resultado.conflitos_petreos:
        linhas.append("Conflitos pétreos: " + "; ".join(resultado.conflitos_petreos))
    if resultado.caminhos_ausentes:
        linhas.append(
            "Caminhos/insumos ausentes: " + ", ".join(resultado.caminhos_ausentes)
        )
    return sanitizar_texto_airlock("\n".join(linhas))


def extrair_vetos_diretriz(texto: str) -> tuple[VetoDiretriz, ...]:
    """Extrai registros VETO_DIRETRIZ explícitos e valida conflito normativo material."""
    corpo = extrair_meta_diretriz(texto)[1]
    linhas = corpo.splitlines()
    vetos: list[VetoDiretriz] = []
    indice = 0
    while indice < len(linhas):
        linha = linhas[indice]
        if "VETO_DIRETRIZ" not in linha:
            indice += 1
            continue
        numero = indice + 1
        bloco = [linha]
        indice += 1
        while indice < len(linhas):
            proxima = linhas[indice]
            if not proxima.strip():
                break
            if _RE_SECAO.match(proxima.strip()) or "VETO_DIRETRIZ" in proxima:
                break
            if _RE_BULLET.match(proxima) and not proxima.startswith(("  ", "\t")):
                break
            bloco.append(proxima)
            indice += 1
        texto_bloco = " ".join(parte.strip() for parte in bloco if parte.strip())
        casou_id = _RE_DIR.search(texto_bloco)
        identificador = (
            f"DIR-{int(casou_id.group(1)):03d}" if casou_id else ""
        )
        motivo = texto_bloco
        if casou_id:
            motivo = texto_bloco[casou_id.end() :]
        motivo = re.sub(r"^[\s*—–:.-]+", "", motivo).strip()
        motivo = re.sub(r"(?i)^(?:motivo|justificativa)\s*:\s*", "", motivo).strip()
        conflito = ""
        casou_conflito = re.search(
            r"(?i)(?:conflito(?:\s+normativo)?|conflito\s+material|conflito\s+com\s+cl[aá]usula\s+p[ée]trea)\s*:\s*(.+)$",
            texto_bloco,
        )
        if casou_conflito:
            conflito = casou_conflito.group(1).strip()
        tem_conflito = bool(
            re.search(r"(?i)\b(?:conflito|colis[aã]o|contradi[cç][aã]o)\b", texto_bloco)
            and re.search(r"(?i)\b(?:INV|RGN|DTC|CTN)-\d{3}\b|normativa|normativ", texto_bloco)
        )
        valido = bool(identificador) and len(motivo) >= 5 and tem_conflito
        vetos.append(
            VetoDiretriz(
                identificador=identificador,
                motivo=motivo,
                conflito_normativo=conflito or (motivo if tem_conflito else ""),
                valido=valido,
                linha=numero,
            )
        )
    return tuple(vetos)


def _coletar_ids_estrutura(objeto: Any) -> dict[str, set[str]]:
    ids: dict[str, set[str]] = {"dir": set(), "dos": set(), "etp": set()}
    if isinstance(objeto, Mapping):
        for chave, valor in objeto.items():
            for conjunto in (_coletar_ids_estrutura(chave), _coletar_ids_estrutura(valor)):
                for tipo in ids:
                    ids[tipo] |= conjunto[tipo]
        return ids
    if isinstance(objeto, (list, tuple, set)):
        for item in objeto:
            conjunto = _coletar_ids_estrutura(item)
            for tipo in ids:
                ids[tipo] |= conjunto[tipo]
        return ids
    texto = "" if objeto is None else str(objeto)
    for match in _RE_DIR.finditer(texto):
        ids["dir"].add(f"DIR-{int(match.group(1)):03d}")
    for match in re.finditer(r"\bDOS-(\d{1,3})\b", texto):
        ids["dos"].add(f"DOS-{int(match.group(1)):03d}")
    for match in re.finditer(r"\bETP-(\d{1,3})\b", texto):
        ids["etp"].add(f"ETP-{int(match.group(1)):03d}")
    return ids


def _incorporar_texto_cobertura(
    texto: str, associacoes: dict[str, dict[str, set[str]]]
) -> None:
    for linha in str(texto or "").splitlines():
        ids = _coletar_ids_estrutura(linha)
        if not ids["dir"]:
            continue
        if not ids["dos"] and not ids["etp"]:
            continue
        for identificador in ids["dir"]:
            registro = associacoes.setdefault(identificador, {"dos": set(), "etp": set()})
            registro["dos"] |= ids["dos"]
            registro["etp"] |= ids["etp"]


def _localizar_arquivo_ciclo(projeto: Union[str, Path], padrao: str) -> list[Path]:
    raiz = Path(projeto)
    candidatos = sorted(raiz.glob(padrao))
    return [caminho for caminho in candidatos if caminho.is_file()]


def validar_cobertura_diretriz(
    diretriz: Union[str, Diretriz],
    cobertura: Optional[Mapping[str, Any]] = None,
    *,
    projeto: Optional[Union[str, Path]] = None,
    plano_path: Optional[Union[str, Path]] = None,
    deliberacao_path: Optional[Union[str, Path]] = None,
    texto_plano: Optional[str] = None,
    texto_deliberacao: Optional[str] = None,
) -> ResultadoCobertura:
    """Valida cobertura DIR <-> DOS <-> ETP, excluindo apenas vetos válidos."""
    texto = diretriz.texto if isinstance(diretriz, Diretriz) else str(diretriz or "")
    ids = list(extrair_ids_diretriz(texto))
    ids_set = set(ids)
    erros: list[str] = []
    avisos: list[str] = []
    vetos = extrair_vetos_diretriz(texto)
    vetados: set[str] = set()
    for veto in vetos:
        if not veto.valido:
            erros.append(
                f"VETO_DIRETRIZ inválido na linha {veto.linha}: exige ID e conflito normativo material"
            )
            continue
        if veto.identificador not in ids_set:
            avisos.append(
                f"VETO_DIRETRIZ referencia ID inexistente na diretriz: {veto.identificador}"
            )
            continue
        vetados.add(veto.identificador)
    associacoes: dict[str, dict[str, set[str]]] = {
        identificador: {"dos": set(), "etp": set()} for identificador in ids
    }
    if cobertura is not None:
        for chave, valor in cobertura.items():
            ids_chave = _coletar_ids_estrutura(chave)
            ids_valor = _coletar_ids_estrutura(valor)
            if ids_chave["dir"]:
                for identificador in ids_chave["dir"]:
                    registro = associacoes.setdefault(
                        identificador, {"dos": set(), "etp": set()}
                    )
                    registro["dos"] |= ids_chave["dos"] | ids_valor["dos"]
                    registro["etp"] |= ids_chave["etp"] | ids_valor["etp"]
            else:
                for identificador in ids_valor["dir"]:
                    registro = associacoes.setdefault(
                        identificador, {"dos": set(), "etp": set()}
                    )
                    registro["dos"] |= ids_chave["dos"] | ids_valor["dos"]
                    registro["etp"] |= ids_chave["etp"] | ids_valor["etp"]
    if texto_plano:
        _incorporar_texto_cobertura(texto_plano, associacoes)
    if texto_deliberacao:
        _incorporar_texto_cobertura(texto_deliberacao, associacoes)
    if plano_path is not None:
        caminho = Path(plano_path)
        if caminho.is_file():
            _incorporar_texto_cobertura(
                caminho.read_text(encoding="utf-8", errors="replace"), associacoes
            )
        else:
            avisos.append(f"plano não encontrado para cobertura: {caminho}")
    if deliberacao_path is not None:
        caminho = Path(deliberacao_path)
        if caminho.is_file():
            _incorporar_texto_cobertura(
                caminho.read_text(encoding="utf-8", errors="replace"), associacoes
            )
        else:
            avisos.append(f"deliberação não encontrada para cobertura: {caminho}")
    if projeto is not None and not cobertura and not texto_plano and plano_path is None:
        candidatos = _localizar_arquivo_ciclo(
            projeto, "docs/auditoria/consolidado/plano-implementacao-ciclo-*.md"
        )
        if not candidatos:
            candidatos = _localizar_arquivo_ciclo(projeto, "docs/ciclos/*/plano.md")
        if candidatos:
            for caminho in candidatos:
                _incorporar_texto_cobertura(
                    caminho.read_text(encoding="utf-8", errors="replace"), associacoes
                )
    for identificador in sorted(
        item for item in associacoes if ids_set and item not in ids_set
    ):
        if associacoes[identificador]["dos"] or associacoes[identificador]["etp"]:
            erros.append(f"cobertura referencia DIR inexistente: {identificador}")
    for identificador in ids:
        if identificador in vetados:
            continue
        registro = associacoes.get(identificador, {"dos": set(), "etp": set()})
        if not registro["dos"]:
            erros.append(f"{identificador} sem cobertura em DOS")
        if not registro["etp"]:
            erros.append(f"{identificador} sem cobertura em ETP")
    por_dir = {
        identificador: {
            "dos": tuple(sorted(registro["dos"])),
            "etp": tuple(sorted(registro["etp"])),
            "vetado": identificador in vetados,
        }
        for identificador, registro in associacoes.items()
    }
    bloqueado = bool(erros)
    return ResultadoCobertura(
        ok=not bloqueado,
        erros=tuple(erros),
        avisos=tuple(avisos),
        por_dir=por_dir,
        codigo=CODIGO_BLOQUEIO_DIRETRIZ if bloqueado else 0,
    )


validar_cobertura = validar_cobertura_diretriz


def _resolver_config(projeto: Union[str, Path], config: Optional[Any]) -> ConfigProjeto:
    if isinstance(config, ConfigProjeto):
        cfg = config
    elif isinstance(config, (str, Path)):
        cfg = carregar_config(config)
    elif config is None:
        caminho = Path(projeto) / ".bora.toml"
        cfg = carregar_config(caminho) if caminho.exists() else ConfigProjeto()
    else:
        cfg = ConfigProjeto()
    if cfg.erro_critico:
        raise ValueError(f"configuração inválida: {cfg.erro_critico}")
    return cfg


def montar_diretriz_ativa(
    corpo: str,
    *,
    origem: str = "bora conceber",
    hash_diretriz: Optional[str] = None,
    escopo: Optional[str] = None,
) -> tuple[str, str]:
    """Monta o arquivo da diretriz com metadados e hash estável."""
    corpo_normalizado = normalizar_diretriz(corpo)
    digest = hash_diretriz or calcular_diretriz_hash(corpo_normalizado)
    escopo_persistido_valor = escopo_persistido() if escopo is None else ESCOPO_PADRAO
    origem_limpa = sanitizar_texto_airlock(str(origem or "bora conceber"))
    metadados = "\n".join(
        [
            "<!-- DIRETRIZ_META",
            f"HASH: {digest}",
            f"DIRETRIZ_HASH: {digest}",
            f"ORIGEM: {origem_limpa}",
            f"ESCOPO: {escopo_persistido_valor}",
            "-->",
        ]
    )
    return f"{metadados}\n{corpo_normalizado.rstrip()}\n", digest


def gravar_diretriz_ativa(
    texto: str,
    projeto: Union[str, Path] = ".",
    *,
    origem: str = "bora conceber",
    config: Optional[Any] = None,
    caminho: Optional[Union[str, Path]] = None,
) -> ResultadoGravacaoDiretriz:
    """Normaliza, sanitiza com Airlock e grava atomicamente a diretriz ativa em runtime."""
    cfg = _resolver_config(projeto, config)
    corpo = normalizar_diretriz(texto)
    corpo_sanitizado = sanitizar_texto_airlock(corpo, cfg.airlock)
    corpo_final = normalizar_diretriz(corpo_sanitizado)
    conteudo, digest = montar_diretriz_ativa(
        corpo_final,
        origem=origem,
        hash_diretriz=calcular_diretriz_hash(corpo_final),
    )
    destino = (
        Path(caminho)
        if caminho is not None
        else Path(projeto) / CAMINHO_DIRETRIZ_ATIVA
    )
    sem_caminhos = re.sub(
        r"(?<![A-Za-z0-9_])/(?:[A-Za-z0-9._-]+/)+[A-Za-z0-9._-]+",
        "[CAMINHO]",
        conteudo,
    )
    verificar_residual_airlock(sem_caminhos, arquivo=str(CAMINHO_DIRETRIZ_ATIVA))
    escrever_texto_atomico(destino, conteudo)
    return ResultadoGravacaoDiretriz(
        ok=True,
        caminho=destino,
        hash_diretriz=digest,
        texto=corpo_final,
        status="GRAVADA",
        escopo_persistido=ESCOPO_PADRAO,
    )


gravar_diretriz = gravar_diretriz_ativa


def carregar_diretriz_ativa(
    projeto: Union[str, Path] = ".",
    *,
    caminho: Optional[Union[str, Path]] = None,
) -> Optional[DiretrizAtiva]:
    destino = (
        Path(caminho)
        if caminho is not None
        else Path(projeto) / CAMINHO_DIRETRIZ_ATIVA
    )
    if not destino.is_file():
        return None
    texto = destino.read_text(encoding="utf-8", errors="replace")
    meta, corpo = extrair_meta_diretriz(texto)
    digest = (
        meta.get("DIRETRIZ_HASH")
        or meta.get("HASH")
        or ""
    ).strip()
    return DiretrizAtiva(
        caminho=destino,
        meta=meta,
        corpo=corpo.strip(),
        texto=texto,
        hash_declarado=digest,
        hash_calculado=calcular_diretriz_hash(corpo.strip()),
        escopo=meta.get("ESCOPO", ""),
        ids=extrair_ids_diretriz(corpo),
    )


ler_diretriz_ativa = carregar_diretriz_ativa


def finalizar_diretriz(
    texto: str,
    projeto: Union[str, Path] = ".",
    *,
    confirmacao: bool = False,
    estrito: bool = False,
    linter: Optional[ResultadoLinter] = None,
    origem: str = "bora conceber",
    caminhos_novos: Sequence[str] = (),
    insumos: Sequence[Union[str, Path]] = (),
    config: Optional[Any] = None,
) -> ResultadoFinalizacao:
    """Executa o linter e só grava a diretriz após confirmação humana explícita."""
    resultado_linter = (
        linter
        if linter is not None
        else validar_qualidade_diretriz(
            texto,
            projeto,
            estrito=estrito,
            caminhos_novos=caminhos_novos,
            insumos=insumos,
        )
    )
    if resultado_linter.bloqueado:
        return ResultadoFinalizacao(
            ok=False,
            codigo=CODIGO_BLOQUEIO_DIRETRIZ,
            status="BLOQUEADA_PELO_LINTER",
            linter=resultado_linter,
            motivo="linter determinístico bloqueou a gravação",
        )
    if not confirmacao:
        return ResultadoFinalizacao(
            ok=False,
            codigo=0,
            status="NAO_CONFIRMADA",
            linter=resultado_linter,
            motivo="gravação exige confirmação humana explícita",
        )
    try:
        gravacao = gravar_diretriz_ativa(
            texto,
            projeto,
            origem=origem,
            config=config,
        )
    except ErroAirlockResidual as exc:
        return ResultadoFinalizacao(
            ok=False,
            codigo=exc.codigo,
            status="BLOQUEADA_PELO_AIRLOCK",
            linter=resultado_linter,
            motivo=str(exc),
        )
    return ResultadoFinalizacao(
        ok=True,
        codigo=0,
        status="GRAVADA",
        linter=resultado_linter,
        gravacao=gravacao,
        motivo="diretriz gravada após confirmação humana",
    )
