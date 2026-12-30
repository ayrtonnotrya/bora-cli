"""Elo 3 da Cadeia de Prova Legislativa e recorte priorizado de contexto."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional, Sequence, Union

from .caminhos import CICLOS_DIR, NORMATIVA_PATH
from .petreas import parse_blocos_normativa

CODIGO_BLOQUEIO_PLANO = 2
PRIORIDADES = ("P1", "P2", "P3", "P4")
ROTULOS_PRIORIDADE = {
    "P1": "Ata/Fatos/Vedações",
    "P2": "Lei Nova",
    "P3": "Lei Antiga Ativa",
    "P4": "Dossiê",
}

_RE_ID_BLOCO = re.compile(r"\b([A-Z]{3}-\d{3})\b")
_RE_HEADING_BLOCO = re.compile(r"^###\s+(.+)$", re.MULTILINE)
_RE_VIGENCIA = re.compile(
    r"^\s*-\s*(?:\*\*)?Vigência:(?:\*\*)?\s*(.+?)\s*$", re.MULTILINE
)
_RE_RESOLUCAO = re.compile(
    r"^\s*-\s*(?:\*\*)?Resolução:(?:\*\*)?\s*([A-ZÇÃ]+)\b",
    re.MULTILINE,
)
_RE_SECAO_4 = re.compile(
    r"^##\s*4(?:\b|[.\-:])[^\n]*\n(.*?)(?=^##\s+|\Z)",
    re.MULTILINE | re.DOTALL,
)
_RE_ID_DOS = re.compile(r"\bDOS-\d{3}\b")
_RE_ID_NORMA = re.compile(r"\b[A-Z]{3}-\d{3}\b")
_MARCADOR_COMPACTADO = "[compactado por orçamento]"


def _sha256_texto(texto: str) -> str:
    return hashlib.sha256(texto.encode("utf-8")).hexdigest()


def _fis_id(regra: str, alvo: str) -> str:
    return f"FIS-{int(_sha256_texto(f'{regra}|{alvo}')[:8], 16) % 1000:03d}"


def _nome_ciclo(ciclo: Union[int, str]) -> str:
    if isinstance(ciclo, int):
        return f"{ciclo:02d}"
    return str(ciclo)


def _cortar_utf8(texto: str, limite: int) -> str:
    if limite <= 0:
        return ""
    dados = texto.encode("utf-8")
    if len(dados) <= limite:
        return texto
    cortado = dados[:limite]
    while cortado:
        try:
            return cortado.decode("utf-8")
        except UnicodeDecodeError:
            cortado = cortado[:-1]
    return ""


def _bytes(texto: str) -> int:
    return len(texto.encode("utf-8"))


@dataclass(frozen=True)
class ParteContexto:
    """Parte do contexto classificada em uma das quatro prioridades."""

    prioridade: str
    texto: str
    origem: str = ""
    rotulo: str = ""

    def __post_init__(self) -> None:
        prioridade = str(self.prioridade).strip().upper()
        if prioridade not in PRIORIDADES:
            raise ValueError(f"prioridade de contexto inválida: {self.prioridade!r}")
        object.__setattr__(self, "prioridade", prioridade)

    def to_dict(self) -> dict[str, Any]:
        return {
            "prioridade": self.prioridade,
            "texto": self.texto,
            "origem": self.origem,
            "rotulo": self.rotulo or ROTULOS_PRIORIDADE[self.prioridade],
        }


@dataclass(frozen=True)
class ContextoPlanejamento:
    """Contexto de planejamento priorizado P1 > P2 > P3 > P4."""

    partes: tuple[ParteContexto, ...] = ()

    def por_prioridade(self) -> dict[str, list[ParteContexto]]:
        agrupado: dict[str, list[ParteContexto]] = {p: [] for p in PRIORIDADES}
        for parte in self.partes:
            agrupado[parte.prioridade].append(parte)
        return agrupado

    def texto_prioridade(self, prioridade: str) -> str:
        return "\n\n".join(
            parte.texto
            for parte in self.partes
            if parte.prioridade == prioridade.upper() and parte.texto.strip()
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "prioridades": list(PRIORIDADES),
            "partes": [parte.to_dict() for parte in self.partes],
        }


@dataclass(frozen=True)
class ResultadoRecorte:
    """Resultado determinístico do recorte de contexto para esqueleto."""

    texto: str
    bytes_utilizados: int
    orcamento_bytes: int
    incluidos: tuple[str, ...] = ()
    compactados: tuple[str, ...] = ()
    omitidos: tuple[str, ...] = ()
    truncado_p4: bool = False
    revogadas_excluidas: tuple[str, ...] = ()
    por_prioridade: Mapping[str, tuple[str, ...]] = field(default_factory=dict)

    def __str__(self) -> str:
        return self.texto

    @property
    def ok(self) -> bool:
        return True

    def to_dict(self) -> dict[str, Any]:
        return {
            "texto": self.texto,
            "bytes_utilizados": self.bytes_utilizados,
            "orcamento_bytes": self.orcamento_bytes,
            "incluidos": list(self.incluidos),
            "compactados": list(self.compactados),
            "omitidos": list(self.omitidos),
            "truncado_p4": self.truncado_p4,
            "revogadas_excluidas": list(self.revogadas_excluidas),
            "por_prioridade": {k: list(v) for k, v in self.por_prioridade.items()},
        }


@dataclass(frozen=True)
class AchadoPlano:
    """Achado bloqueante do Elo 3."""

    regra: str
    alvo: str
    mensagem: str
    fis: str

    def to_dict(self) -> dict[str, str]:
        return {
            "regra": self.regra,
            "alvo": self.alvo,
            "mensagem": self.mensagem,
            "fis": self.fis,
        }


@dataclass(frozen=True)
class ResultadoValidacaoPlano:
    """Veredicto fail-closed do Elo 3."""

    ok: bool
    bloqueado: bool
    codigo: int
    achados: tuple[AchadoPlano, ...] = ()
    erros: tuple[str, ...] = ()
    fis: tuple[str, ...] = ()
    status: str = "VALIDO"

    def __bool__(self) -> bool:
        return self.ok

    def __int__(self) -> int:
        return self.codigo

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "bloqueado": self.bloqueado,
            "codigo": self.codigo,
            "status": self.status,
            "fis": list(self.fis),
            "erros": list(self.erros),
            "achados": [achado.to_dict() for achado in self.achados],
        }


def _normalizar_partes(
    contexto: Union[ContextoPlanejamento, Sequence[ParteContexto], Mapping[str, Any], str],
) -> list[ParteContexto]:
    if isinstance(contexto, ContextoPlanejamento):
        return list(contexto.partes)
    if isinstance(contexto, str):
        return [ParteContexto(prioridade="P4", texto=contexto, origem="texto")]
    if isinstance(contexto, Mapping):
        partes: list[ParteContexto] = []
        for chave, valor in contexto.items():
            bruto = str(chave).strip().upper()
            if bruto not in PRIORIDADES:
                continue
            if isinstance(valor, str):
                textos = [valor]
            elif isinstance(valor, Sequence):
                textos = [str(item) for item in valor]
            else:
                textos = [str(valor)]
            for indice, texto in enumerate(textos):
                partes.append(
                    ParteContexto(
                        prioridade=bruto,
                        texto=texto,
                        origem=f"mapa:{bruto}:{indice}",
                    )
                )
        return partes
    if isinstance(contexto, Sequence):
        partes = []
        for indice, item in enumerate(contexto):
            if isinstance(item, ParteContexto):
                partes.append(item)
            elif isinstance(item, Mapping):
                prioridade = item.get("prioridade") or item.get("nivel") or "P4"
                texto = item.get("texto") or item.get("conteudo") or ""
                origem = str(item.get("origem") or f"item:{indice}")
                partes.append(
                    ParteContexto(
                        prioridade=str(prioridade),
                        texto=str(texto),
                        origem=origem,
                    )
                )
            else:
                partes.append(
                    ParteContexto(prioridade="P4", texto=str(item), origem=f"item:{indice}")
                )
        return partes
    raise TypeError("contexto de planejamento em formato inválido")


def _blocos_de_texto(texto: str) -> list[dict[str, Any]]:
    """Divide texto em blocos por cabeçalhos ``###`` preservando IDs."""
    bruto = "" if texto is None else str(texto)
    if not bruto.strip():
        return []
    matches = list(_RE_HEADING_BLOCO.finditer(bruto))
    blocos: list[dict[str, Any]] = []
    if not matches:
        return [
            {
                "id": None,
                "cabecalho": "",
                "texto": bruto.strip(),
                "corpo": bruto.strip(),
            }
        ]
    if matches[0].start() > 0:
        preambulo = bruto[: matches[0].start()].strip()
        if preambulo:
            blocos.append(
                {
                    "id": None,
                    "cabecalho": "",
                    "texto": preambulo,
                    "corpo": preambulo,
                }
            )
    for indice, match in enumerate(matches):
        inicio = match.start()
        fim = matches[indice + 1].start() if indice + 1 < len(matches) else len(bruto)
        trecho = bruto[inicio:fim].strip()
        cabecalho = match.group(0).strip()
        casou_id = _RE_ID_BLOCO.search(cabecalho)
        identificador = casou_id.group(1) if casou_id else None
        corpo = trecho[len(match.group(0)) :].strip()
        blocos.append(
            {
                "id": identificador,
                "cabecalho": cabecalho,
                "texto": trecho,
                "corpo": corpo,
            }
        )
    return blocos


def _vigencia_do_bloco(texto_bloco: str) -> str:
    casou = _RE_VIGENCIA.search(texto_bloco)
    return casou.group(1).strip() if casou else ""


def _bloco_revogado(texto_bloco: str) -> bool:
    return "revogad" in _vigencia_do_bloco(texto_bloco).lower()


def _bloco_inativo_por_substituicao(texto_bloco: str) -> bool:
    vigencia = _vigencia_do_bloco(texto_bloco).lower()
    return (
        "revogad" in vigencia
        or "substitu" in vigencia
        or vigencia.startswith("alterada")
        or "alterada por" in vigencia
    )


def _ids_revogados_de_normativa(normativa_texto: str) -> set[str]:
    revogados: set[str] = set()
    if not normativa_texto:
        return revogados
    for bloco in parse_blocos_normativa(normativa_texto):
        if "revogad" in bloco.vigencia.lower():
            revogados.add(bloco.id)
    return revogados


def _filtrar_revogadas_nas_partes(
    partes: list[ParteContexto], revogados: set[str]
) -> tuple[list[ParteContexto], tuple[str, ...]]:
    if not revogados:
        return partes, ()
    filtradas: list[ParteContexto] = []
    excluidas: list[str] = []
    for parte in partes:
        blocos = _blocos_de_texto(parte.texto)
        mantidos: list[str] = []
        for bloco in blocos:
            identificador = bloco.get("id")
            if identificador in revogados:
                if identificador not in excluidas:
                    excluidas.append(identificador)
                continue
            if bloco.get("id") is None and _bloco_revogado(bloco["texto"]):
                continue
            mantidos.append(bloco["texto"])
        texto_filtrado = "\n\n".join(mantidos).strip()
        if texto_filtrado and texto_filtrado != parte.texto.strip():
            filtradas.append(
                ParteContexto(
                    prioridade=parte.prioridade,
                    texto=texto_filtrado,
                    origem=parte.origem,
                    rotulo=parte.rotulo,
                )
            )
        elif parte.texto.strip():
            filtradas.append(parte)
    return filtradas, tuple(excluidas)


def _compactar_secao(
    partes_texto: Sequence[str],
    orcamento: int,
    incluidos: list[str],
    compactados: list[str],
    omitidos: list[str],
) -> str:
    usado = 0
    saida: list[str] = []
    for texto_parte in partes_texto:
        for bloco in _blocos_de_texto(texto_parte):
            identificador = bloco.get("id")
            texto_bloco = bloco["texto"]
            custo = _bytes(texto_bloco)
            separador = 2 if saida else 0
            if usado + separador + custo <= orcamento:
                saida.append(texto_bloco)
                usado += separador + custo
                if identificador:
                    incluidos.append(identificador)
                continue
            if identificador:
                compacto = f"{bloco['cabecalho']}\n{_MARCADOR_COMPACTADO}"
                custo_compacto = _bytes(compacto)
            else:
                compacto = _cortar_utf8(texto_bloco, max(0, orcamento - usado - separador))
                custo_compacto = _bytes(compacto)
            if compacto and usado + separador + custo_compacto <= orcamento:
                saida.append(compacto)
                usado += separador + custo_compacto
                if identificador:
                    incluidos.append(identificador)
                    compactados.append(identificador)
            else:
                if identificador:
                    omitidos.append(identificador)
                elif compacto:
                    saida.append(compacto)
                    usado += separador + _bytes(compacto)
    return "\n\n".join(saida)


def recortar_contexto_para_esqueleto(
    contexto: Union[ContextoPlanejamento, Sequence[ParteContexto], Mapping[str, Any], str],
    orcamento_bytes: int,
    *,
    normativa_texto: str = "",
    excluir_revogadas: bool = True,
) -> ResultadoRecorte:
    """Recorta contexto respeitando P1 > P2 > P3 > P4 e preservando IDs.

    P1 (Ata/Fatos/Vedações) e P2 (Lei Nova) são sempre preservados integrais;
    P3 e P4 são compactados por cabeçalhos ``###`` sem remover IDs. Apenas P4
    é truncado quando o orçamento é excedido.
    """
    if orcamento_bytes < 0:
        raise ValueError("orcamento_bytes não pode ser negativo")
    partes = _normalizar_partes(contexto)
    revogados = _ids_revogados_de_normativa(normativa_texto)
    for parte in partes:
        if parte.prioridade in ("P2", "P3", "P4"):
            for bloco in _blocos_de_texto(parte.texto):
                if bloco.get("id") and _bloco_revogado(bloco["texto"]):
                    revogados.add(bloco["id"])
    revogadas_excluidas: tuple[str, ...] = ()
    if excluir_revogadas and revogados:
        partes, revogadas_excluidas = _filtrar_revogadas_nas_partes(partes, revogados)

    agrupado: dict[str, list[ParteContexto]] = {p: [] for p in PRIORIDADES}
    for parte in partes:
        if parte.texto.strip():
            agrupado[parte.prioridade].append(parte)

    incluidos: list[str] = []
    compactados: list[str] = []
    omitidos: list[str] = []
    por_prioridade: dict[str, list[str]] = {p: [] for p in PRIORIDADES}

    def _registrar_ids(prioridade: str, texto: str) -> None:
        for bloco in _blocos_de_texto(texto):
            identificador = bloco.get("id")
            if identificador and identificador not in por_prioridade[prioridade]:
                por_prioridade[prioridade].append(identificador)
                if identificador not in incluidos:
                    incluidos.append(identificador)

    secoes: list[str] = []
    usado_total = 0
    for prioridade in ("P1", "P2"):
        if not agrupado[prioridade]:
            continue
        corpo = "\n\n".join(p.texto.strip() for p in agrupado[prioridade] if p.texto.strip())
        if not corpo:
            continue
        cabecalho = f"## {prioridade} — {ROTULOS_PRIORIDADE[prioridade]}"
        bloco_secao = f"{cabecalho}\n\n{corpo}"
        secoes.append(bloco_secao)
        usado_total += _bytes(bloco_secao) + (2 if len(secoes) > 1 else 0)
        _registrar_ids(prioridade, corpo)

    restante = max(0, int(orcamento_bytes) - usado_total)
    truncado_p4 = False
    for prioridade in ("P3", "P4"):
        if not agrupado[prioridade]:
            continue
        textos = [p.texto.strip() for p in agrupado[prioridade] if p.texto.strip()]
        if not textos:
            continue
        cabecalho = f"## {prioridade} — {ROTULOS_PRIORIDADE[prioridade]}"
        custo_cabecalho = _bytes(cabecalho) + 2 + (2 if secoes else 0)
        disponivel = restante - custo_cabecalho
        if disponivel <= 0:
            for texto in textos:
                for bloco in _blocos_de_texto(texto):
                    if bloco.get("id"):
                        omitidos.append(bloco["id"])
            if prioridade == "P4":
                truncado_p4 = True
            continue
        antes_compactados = len(compactados)
        antes_omitidos = len(omitidos)
        corpo = _compactar_secao(
            textos,
            disponivel,
            incluidos,
            compactados,
            omitidos,
        )
        if not corpo:
            if prioridade == "P4":
                truncado_p4 = True
            continue
        bloco_secao = f"{cabecalho}\n\n{corpo}"
        secoes.append(bloco_secao)
        usado_total += _bytes(bloco_secao) + 2
        restante = max(0, int(orcamento_bytes) - usado_total)
        _registrar_ids(prioridade, corpo)
        if prioridade == "P4" and (
            len(compactados) > antes_compactados or len(omitidos) > antes_omitidos
        ):
            truncado_p4 = True
        if prioridade == "P4":
            total_blocos = sum(
                len(_blocos_de_texto(texto)) for texto in textos
            )
            if len(_blocos_de_texto(corpo)) < total_blocos:
                truncado_p4 = True

    texto_final = "\n\n".join(secoes)
    return ResultadoRecorte(
        texto=texto_final,
        bytes_utilizados=_bytes(texto_final),
        orcamento_bytes=int(orcamento_bytes),
        incluidos=tuple(dict.fromkeys(incluidos)),
        compactados=tuple(dict.fromkeys(compactados)),
        omitidos=tuple(dict.fromkeys(omitidos)),
        truncado_p4=truncado_p4,
        revogadas_excluidas=revogadas_excluidas,
        por_prioridade={k: tuple(v) for k, v in por_prioridade.items()},
    )


def _ler_texto(caminho: Path) -> str:
    try:
        return caminho.read_text(encoding="utf-8") if caminho.is_file() else ""
    except OSError:
        return ""


def montar_contexto_planejamento(
    projeto: Union[str, Path],
    ciclo: Union[int, str],
    *,
    deliberacao_texto: Optional[str] = None,
    fatos_texto: Optional[str] = None,
    normativa_texto: Optional[str] = None,
    dossie_textos: Optional[Sequence[str]] = None,
) -> ContextoPlanejamento:
    """Monta o contexto priorizado a partir dos artefatos do ciclo."""
    raiz = Path(projeto)
    nome = _nome_ciclo(ciclo)
    partes: list[ParteContexto] = []

    if deliberacao_texto is None:
        candidatos = [
            raiz / CICLOS_DIR / f"ciclo-{nome}" / "deliberacao.md",
            raiz / "docs" / "auditoria" / "consolidado" / f"deliberacao-ciclo-{nome}.md",
        ]
        deliberacao_texto = next(
            (_ler_texto(caminho) for caminho in candidatos if caminho.is_file()), ""
        )
    if fatos_texto is None:
        fatos_texto = _ler_texto(
            raiz / CICLOS_DIR / f"ciclo-{nome}" / f"fatos-confirmados-ciclo-{nome}.md"
        )
    p1_textos = [texto.strip() for texto in (deliberacao_texto, fatos_texto) if texto and texto.strip()]
    if p1_textos:
        partes.append(
            ParteContexto(
                prioridade="P1",
                texto="\n\n".join(p1_textos),
                origem="ata-fatos-vedacoes",
            )
        )

    if normativa_texto is None:
        normativa_texto = _ler_texto(raiz / NORMATIVA_PATH)
    blocos = parse_blocos_normativa(normativa_texto) if normativa_texto else []
    p2: list[str] = []
    p3: list[str] = []
    for bloco in blocos:
        vigencia = bloco.vigencia
        if "revogad" in vigencia.lower() or _bloco_inativo_por_substituicao(bloco.texto):
            continue
        criada = re.search(r"criad[ao]\s+no\s+ciclo\s+0*([0-9]+)", vigencia, re.IGNORECASE)
        if criada and criada.group(1).lstrip("0") in (nome.lstrip("0"), nome):
            p2.append(bloco.texto.strip())
        else:
            p3.append(bloco.texto.strip())
    if p2:
        partes.append(
            ParteContexto(prioridade="P2", texto="\n\n".join(p2), origem="lei-nova")
        )
    if p3:
        partes.append(
            ParteContexto(prioridade="P3", texto="\n\n".join(p3), origem="lei-antiga-ativa")
        )

    if dossie_textos is None:
        dossie_textos = []
        for caminho in sorted((raiz / "docs").glob("*.md")) if (raiz / "docs").is_dir() else []:
            if caminho.name == "NORMATIVA.md":
                continue
            dossie_textos.append(_ler_texto(caminho))
    p4_textos = [texto.strip() for texto in dossie_textos if texto and texto.strip()]
    if p4_textos:
        partes.append(
            ParteContexto(
                prioridade="P4",
                texto="\n\n".join(p4_textos),
                origem="dossie",
            )
        )
    return ContextoPlanejamento(partes=tuple(partes))


def _resolucoes_dos(texto: str) -> dict[str, str]:
    resolucoes: dict[str, str] = {}
    if not texto:
        return resolucoes
    for bloco in _blocos_de_texto(texto):
        identificador = bloco.get("id")
        if not identificador or not identificador.startswith("DOS-"):
            continue
        casou = _RE_RESOLUCAO.search(bloco["texto"])
        resolucao = casou.group(1).strip().upper() if casou else "PENDENTE"
        resolucoes[identificador] = resolucao
    return resolucoes


def _normalizar_caminho_alvo(item: Any) -> Optional[str]:
    if isinstance(item, str):
        bruto = item
    elif isinstance(item, Mapping):
        bruto = str(item.get("caminho") or item.get("path") or "")
    else:
        bruto = str(getattr(item, "caminho", "") or getattr(item, "path", "") or "")
    bruto = bruto.strip().replace("\\", "/")
    while bruto.startswith("./"):
        bruto = bruto[2:]
    return bruto or None


def _caminho_protegido_elo3(caminho: str) -> bool:
    return caminho == ".gitignore" or caminho == "evidencias" or caminho.startswith(
        "evidencias/"
    )


def _autorizacao_expressa_para(
    caminho: str, autorizacao: Union[bool, str, Sequence[str], None]
) -> bool:
    if autorizacao is True:
        return True
    if not autorizacao:
        return False
    if isinstance(autorizacao, str):
        texto = autorizacao.strip()
        if not texto:
            return False
        baixo = texto.lower()
        if caminho in texto and (
            "autoriz" in baixo or "expressa" in baixo or "aprova" in baixo
        ):
            return True
        return bool(
            re.search(
                r"autoriza(?:ção|cao)?\s+expressa", texto, re.IGNORECASE
            )
        ) and (caminho in texto or "*" in texto)
    if isinstance(autorizacao, (list, tuple, set, frozenset)):
        for item in autorizacao:
            if not item:
                continue
            texto = str(item)
            if texto.strip() in ("*", caminho):
                return True
            if caminho in texto and (
                "autoriz" in texto.lower() or "expressa" in texto.lower()
            ):
                return True
        return False
    return False


def _validar_lei_nova(
    plano: str,
    normativa_texto: str,
    contexto: Optional[Union[ContextoPlanejamento, Mapping[str, Any], Sequence[Any]]],
    leis_novas: Optional[Sequence[str]],
    ciclo: Optional[Union[int, str]],
) -> list[str]:
    ids: list[str] = []
    if leis_novas is not None:
        ids.extend(str(item) for item in leis_novas)
    else:
        for bloco in parse_blocos_normativa(normativa_texto) if normativa_texto else []:
            vigencia = bloco.vigencia.lower()
            if "revogad" in vigencia:
                continue
            if "criada no ciclo" in vigencia:
                if ciclo is None:
                    ids.append(bloco.id)
                else:
                    alvo = _nome_ciclo(ciclo).lstrip("0") or "0"
                    casou = re.search(r"cicl[oa]\s+0*([0-9]+)", vigencia)
                    if casou and casou.group(1) == alvo:
                        ids.append(bloco.id)
    if contexto is not None:
        try:
            partes = _normalizar_partes(contexto)
        except TypeError:
            partes = []
        for parte in partes:
            if parte.prioridade != "P2":
                continue
            for bloco in _blocos_de_texto(parte.texto):
                if bloco.get("id"):
                    ids.append(bloco["id"])
    return list(dict.fromkeys(ids))


def validar_plano_completo(
    plano_texto: str,
    *,
    normativa_texto: str = "",
    decreto_texto: str = "",
    deliberacao_texto: str = "",
    pauta_texto: str = "",
    contexto: Optional[Union[ContextoPlanejamento, Mapping[str, Any], Sequence[Any]]] = None,
    leis_novas: Optional[Sequence[str]] = None,
    ciclo: Optional[Union[int, str]] = None,
    alteracoes: Sequence[Any] = (),
    autorizacao_expressa: Union[bool, str, Sequence[str], None] = False,
    diretriz_texto: str = "",
) -> ResultadoValidacaoPlano:
    """Valida o Elo 3 (Plano) fail-closed contra Lei Nova, DOS e vigência."""
    plano = "" if plano_texto is None else str(plano_texto)
    achados: list[AchadoPlano] = []

    def _registrar(regra: str, alvo: str, mensagem: str) -> None:
        achados.append(
            AchadoPlano(
                regra=regra,
                alvo=alvo,
                mensagem=mensagem,
                fis=_fis_id(regra, alvo),
            )
        )

    if not plano.strip():
        _registrar("PLANO_AUSENTE", "plano", "plano de execução vazio")

    for identificador in _validar_lei_nova(
        plano, normativa_texto, contexto, leis_novas, ciclo
    ):
        if not re.search(
            rf"(?<![A-Za-z0-9-]){re.escape(identificador)}(?![A-Za-z0-9-])", plano
        ):
            _registrar(
                "OMISSAO_LEI_NOVA",
                identificador,
                f"plano omite a Lei Nova {identificador}",
            )

    resolucoes_delib = _resolucoes_dos(deliberacao_texto) if deliberacao_texto else {}
    resolucoes_pauta = _resolucoes_dos(pauta_texto) if pauta_texto else {}
    for identificador in sorted(set(resolucoes_delib) & set(resolucoes_pauta)):
        if resolucoes_delib[identificador] != resolucoes_pauta[identificador]:
            _registrar(
                "DIVERGENCIA_PAUTA_ATA",
                identificador,
                f"divergência Pauta × Ata para {identificador}: "
                f"{resolucoes_pauta[identificador]} != {resolucoes_delib[identificador]}",
            )
    resolucoes = {**resolucoes_pauta, **resolucoes_delib}
    if decreto_texto:
        resolucoes_decreto = _resolucoes_dos(decreto_texto)
        for identificador, resolucao in resolucoes_decreto.items():
            atual = resolucoes.get(identificador)
            if atual is not None and atual != resolucao:
                _registrar(
                    "DIVERGENCIA_PAUTA_ATA",
                    identificador,
                    f"Decreto diverge da Ata para {identificador}",
                )
            resolucoes[identificador] = resolucao

    nao_aprovados = {
        identificador
        for identificador, resolucao in resolucoes.items()
        if resolucao != "APROVADA"
    }
    for identificador in sorted(nao_aprovados):
        if re.search(
            rf"(?<![A-Za-z0-9-]){re.escape(identificador)}(?![A-Za-z0-9-])", plano
        ):
            _registrar(
                "DOS_VEDADO",
                identificador,
                f"plano inclui DOS não aprovado/descartado: {identificador}",
            )
    for texto_fonte, rotulo in (
        (deliberacao_texto, "deliberacao"),
        (decreto_texto, "decreto"),
    ):
        if not texto_fonte:
            continue
        casou_secao = _RE_SECAO_4.search(texto_fonte)
        if not casou_secao:
            continue
        secao = casou_secao.group(1)
        for identificador in sorted(set(_RE_ID_DOS.findall(secao))):
            if identificador in nao_aprovados:
                _registrar(
                    "DOS_NAO_APROVADO_NA_SECAO_4",
                    f"{rotulo}:{identificador}",
                    f"DOS pendente/descartado na Seção 4 ({rotulo}): {identificador}",
                )

    revogados = _ids_revogados_de_normativa(normativa_texto)
    for identificador in sorted(revogados):
        if re.search(
            rf"(?<![A-Za-z0-9-]){re.escape(identificador)}(?![A-Za-z0-9-])", plano
        ):
            _registrar(
                "NORMA_REVOGADA_ATIVA",
                identificador,
                f"plano trata norma revogada como ativa: {identificador}",
            )

    if alteracoes:
        for item in alteracoes:
            caminho = _normalizar_caminho_alvo(item)
            if not caminho or not _caminho_protegido_elo3(caminho):
                continue
            if not _autorizacao_expressa_para(caminho, autorizacao_expressa):
                _registrar(
                    "ALTERACAO_NAO_AUTORIZADA",
                    caminho,
                    f"alteração não autorizada de {caminho} sem autorização expressa",
                )

    erros = tuple(achado.mensagem for achado in achados)
    fis = tuple(dict.fromkeys(achado.fis for achado in achados))
    bloqueado = bool(achados)
    return ResultadoValidacaoPlano(
        ok=not bloqueado,
        bloqueado=bloqueado,
        codigo=CODIGO_BLOQUEIO_PLANO if bloqueado else 0,
        achados=tuple(achados),
        erros=erros,
        fis=fis,
        status="BLOQUEADO" if bloqueado else "APROVADO",
    )
