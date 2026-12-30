"""Fase 3: normatização com Cadeia de Prova (Elos 1 e 2) e guarda pétrea."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Optional, Sequence, Union

from .airlock import ErroAirlockResidual, sanitizar_texto_airlock, verificar_residual_airlock
from .caminhos import (
    CICLOS_DIR,
    NORMATIVA_PATH,
    RUNTIME_DIR,
    escrever_texto_atomico,
    timestamp_iso_local,
)
from .petreas import (
    CODIGO_BLOQUEIO_PETREA,
    aplicar_guarda_petreas,
    capturar_baseline_sem_trava,
    parse_blocos_normativa,
    travar_petreas,
)

CODIGO_BLOQUEIO_ELO = 2
SCHEMA_VERSION = 1
ORIGEM_NORMATIZAR = "bora.core.normatizar:normatizar"

PROMPT_ESPECIFICADOR_NORMATIVO = (
    Path(__file__).resolve().parent / "prompts" / "governanca" / "01-especificador-normativo.md"
)
_SEED_NORMATIVA_INICIAL = "# NORMATIVA\n\n"

_ACOES_NORMATIVAS = ("Criada", "Alterada", "Revogada")
_RE_HEADING_NORMA = re.compile(r"^###\s+([A-Z]{3}-\d{3})\s*(?:[—–-]\s*(.*))?$", re.MULTILINE)
_RE_HEADING_DOS = re.compile(r"^###\s+(DOS-\d{3})\b(.*)$", re.MULTILINE)
_RE_ID_NORMA = re.compile(r"\b([A-Z]{3}-\d{3})\b")
_RE_ID_DOS = re.compile(r"\b(DOS-\d{3})\b")
_RE_RESOLUCAO = re.compile(
    r"^\s*-\s*(?:\*\*)?Resolução:(?:\*\*)?\s*([A-ZÇÃ]+)\b",
    re.MULTILINE | re.IGNORECASE,
)
_RE_VIGENCIA = re.compile(
    r"^(\s*-\s*(?:\*\*)?Vigência:(?:\*\*)?\s*)(.+?)\s*$", re.MULTILINE
)
_RE_CLAUSULA = re.compile(
    r"^\s*-\s*(?:\*\*)?Cláusula Pétrea:(?:\*\*)?\s*(Sim|Não)\s*$",
    re.MULTILINE | re.IGNORECASE,
)
_RE_SECAO_4 = re.compile(
    r"^##\s*4(?:\b|[.\-:])[^\n]*\n(.*?)(?=^##\s+|\Z)",
    re.MULTILINE | re.DOTALL,
)
_RE_SECAO_DELTA = {
    "Criada": re.compile(
        r"^###\s*3\.1[^\n]*\n(.*?)(?=^###\s|\Z)", re.MULTILINE | re.DOTALL
    ),
    "Alterada": re.compile(
        r"^###\s*3\.2[^\n]*\n(.*?)(?=^###\s|\Z)", re.MULTILINE | re.DOTALL
    ),
    "Revogada": re.compile(
        r"^###\s*3\.3[^\n]*\n(.*?)(?=^###\s|\Z)", re.MULTILINE | re.DOTALL
    ),
}
_RE_SUMARIO_ITENS = (
    ("total", re.compile(r"Itens no escopo aprovado:\*\*\s*(\d+)", re.IGNORECASE)),
    ("aprovadas", re.compile(r"Aprovadas:\*\*\s*(\d+)", re.IGNORECASE)),
    ("adiadas", re.compile(r"Adiadas:\*\*\s*(\d+)", re.IGNORECASE)),
    ("descartadas", re.compile(r"Descartadas:\*\*\s*(\d+)", re.IGNORECASE)),
)
_RESOLUCOES_VALIDAS = ("APROVADA", "ADIADA", "DESCARTADA", "PENDENTE")
_MARCADOR_COMPACTADO = "[compactado]"


def _nome_ciclo(ciclo: Union[int, str]) -> str:
    if isinstance(ciclo, int):
        return f"{ciclo:02d}"
    return str(ciclo)


def _sha256_texto(texto: str) -> str:
    return hashlib.sha256(texto.encode("utf-8")).hexdigest()


def _fis_id(regra: str, alvo: str) -> str:
    return f"FIS-{int(_sha256_texto(f'{regra}|{alvo}')[:8], 16) % 1000:03d}"


@dataclass(frozen=True)
class ItemDelta:
    """Item de delta normativo declarado pelo especificador."""

    id: str
    titulo: str
    acao: str
    enunciado: str = ""
    clausula_petrea: bool = False
    substitui: tuple[str, ...] = ()
    dos_origem: tuple[str, ...] = ()
    vigencia: str = ""
    texto_original: str = ""

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[A-Z]{3}-\d{3}", str(self.id).strip()):
            raise ValueError(f"ID normativo inválido: {self.id!r}")
        acao = str(self.acao).strip().capitalize()
        if acao not in _ACOES_NORMATIVAS:
            raise ValueError(f"ação normativa inválida: {self.acao!r}")
        object.__setattr__(self, "id", str(self.id).strip())
        object.__setattr__(self, "acao", acao)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "titulo": self.titulo,
            "acao": self.acao,
            "enunciado": self.enunciado,
            "clausula_petrea": self.clausula_petrea,
            "substitui": list(self.substitui),
            "dos_origem": list(self.dos_origem),
            "vigencia": self.vigencia,
        }


@dataclass(frozen=True)
class ResultadoElo:
    """Resultado fail-closed de um elo da Cadeia de Prova."""

    elo: str
    ok: bool
    bloqueado: bool
    codigo: int
    erros: tuple[str, ...] = ()
    achados: tuple[dict[str, str], ...] = ()
    fis: tuple[str, ...] = ()
    status: str = "VALIDO"

    def __bool__(self) -> bool:
        return self.ok

    def __int__(self) -> int:
        return self.codigo

    def to_dict(self) -> dict[str, Any]:
        return {
            "elo": self.elo,
            "ok": self.ok,
            "bloqueado": self.bloqueado,
            "codigo": self.codigo,
            "status": self.status,
            "erros": list(self.erros),
            "achados": [dict(item) for item in self.achados],
            "fis": list(self.fis),
        }


@dataclass(frozen=True)
class ResultadoAplicacaoNormativa:
    """Resultado da aplicação determinística de um delta ao texto normativo."""

    ok: bool
    codigo: int
    texto: str
    ids_historicos: tuple[str, ...] = ()
    ids_novas: tuple[str, ...] = ()
    ids_alteradas: tuple[str, ...] = ()
    ids_revogadas: tuple[str, ...] = ()
    erros: tuple[str, ...] = ()
    itens: tuple[ItemDelta, ...] = ()

    def __bool__(self) -> bool:
        return self.ok

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "codigo": self.codigo,
            "ids_historicos": list(self.ids_historicos),
            "ids_novas": list(self.ids_novas),
            "ids_alteradas": list(self.ids_alteradas),
            "ids_revogadas": list(self.ids_revogadas),
            "erros": list(self.erros),
            "itens": [item.to_dict() for item in self.itens],
        }


@dataclass(frozen=True)
class ResultadoNormatizacao:
    """Resultado transacional da normatização."""

    ok: bool
    codigo: int
    status: str
    texto: str = ""
    caminho_normativa: Optional[Path] = None
    caminho_rascunho: Optional[Path] = None
    erros: tuple[str, ...] = ()
    fis: tuple[str, ...] = ()
    elo1: Optional[ResultadoElo] = None
    elo2: Optional[ResultadoElo] = None
    guarda_petreas: Optional[Any] = None
    aplicacao: Optional[ResultadoAplicacaoNormativa] = None
    ids_novas: tuple[str, ...] = ()
    ids_alteradas: tuple[str, ...] = ()
    ids_revogadas: tuple[str, ...] = ()
    ids_historicos: tuple[str, ...] = ()
    restaurado: bool = False
    timestamp_iso_local: str = ""

    def __bool__(self) -> bool:
        return self.ok

    def __int__(self) -> int:
        return self.codigo

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "origem": ORIGEM_NORMATIZAR,
            "ok": self.ok,
            "codigo": self.codigo,
            "status": self.status,
            "caminho_normativa": (
                str(self.caminho_normativa) if self.caminho_normativa else None
            ),
            "caminho_rascunho": (
                str(self.caminho_rascunho) if self.caminho_rascunho else None
            ),
            "erros": list(self.erros),
            "fis": list(self.fis),
            "elo1": self.elo1.to_dict() if self.elo1 else None,
            "elo2": self.elo2.to_dict() if self.elo2 else None,
            "aplicacao": self.aplicacao.to_dict() if self.aplicacao else None,
            "ids_novas": list(self.ids_novas),
            "ids_alteradas": list(self.ids_alteradas),
            "ids_revogadas": list(self.ids_revogadas),
            "ids_historicos": list(self.ids_historicos),
            "restaurado": self.restaurado,
            "timestamp_iso_local": self.timestamp_iso_local,
        }


@dataclass(frozen=True)
class _BlocoBruto:
    id: str
    titulo: str
    texto: str


def _dividir_blocos(texto: str) -> tuple[str, list[_BlocoBruto]]:
    bruto = "" if texto is None else str(texto)
    matches = list(_RE_HEADING_NORMA.finditer(bruto))
    if not matches:
        return bruto, []
    preambulo = bruto[: matches[0].start()].rstrip()
    blocos: list[_BlocoBruto] = []
    for indice, match in enumerate(matches):
        inicio = match.start()
        fim = matches[indice + 1].start() if indice + 1 < len(matches) else len(bruto)
        trecho = bruto[inicio:fim].strip()
        blocos.append(
            _BlocoBruto(
                id=match.group(1),
                titulo=(match.group(2) or "").strip(),
                texto=trecho,
            )
        )
    return preambulo, blocos


def _campo_valor(texto: str, nomes: Sequence[str]) -> str:
    for nome in nomes:
        padrao = re.compile(
            rf"^\s*-\s*(?:\*\*)?{re.escape(nome)}:(?:\*\*)?\s*(.+?)\s*$",
            re.MULTILINE | re.IGNORECASE,
        )
        casou = padrao.search(texto)
        if casou:
            return casou.group(1).strip()
    return ""


def _acao_do_item(texto: str, cabecalho: str) -> str:
    bruto = _campo_valor(
        texto,
        ["Ação", "Acao", "Operação", "Operacao", "Tipo", "Modalidade"],
    )
    if not bruto:
        bruto = cabecalho
    baixo = (bruto or "").lower()
    if "revog" in baixo:
        return "Revogada"
    if "alter" in baixo or "substitu" in baixo:
        return "Alterada"
    return "Criada"


def _extrair_ids(texto: str) -> tuple[str, ...]:
    return tuple(dict.fromkeys(_RE_ID_NORMA.findall(texto or "")))


def parse_delta_normativo(texto: str) -> tuple[ItemDelta, ...]:
    """Interpreta blocos de delta normativo em Markdown estruturado."""
    if not texto or not str(texto).strip():
        return ()
    itens: list[ItemDelta] = []
    for casou in _RE_HEADING_NORMA.finditer(str(texto)):
        identificador = casou.group(1)
        if identificador.startswith("DOS-"):
            continue
        inicio = casou.start()
        proximo = _RE_HEADING_NORMA.search(str(texto), casou.end())
        fim = proximo.start() if proximo else len(str(texto))
        trecho = str(texto)[inicio:fim].strip()
        cabecalho = casou.group(0)
        acao = _acao_do_item(trecho, cabecalho)
        substitui_campo = _campo_valor(
            trecho, ["Substitui", "Substituição", "Substituicao", "Altera", "Revoga"]
        )
        substitui = list(_extrair_ids(substitui_campo))
        if acao in ("Alterada", "Revogada") and not substitui:
            substitui = [identificador]
        clausula = _campo_valor(trecho, ["Cláusula Pétrea", "Clausula Petrea"])
        clausula_petrea = clausula.strip().lower() in ("sim", "true", "1")
        enunciado = _campo_valor(trecho, ["Enunciado", "Regra", "Texto"])
        if not enunciado:
            linhas_corpo = []
            for linha in trecho.splitlines()[1:]:
                limpa = linha.strip()
                if not limpa or limpa.startswith("- **") or limpa.startswith("-**"):
                    continue
                if re.match(r"^-\s*(?:\*\*)?[^:]+:", limpa):
                    continue
                linhas_corpo.append(limpa)
            enunciado = " ".join(linhas_corpo).strip()
        dos_origem = tuple(
            dict.fromkeys(
                _RE_ID_DOS.findall(
                    _campo_valor(trecho, ["DOS de origem", "DOS", "Origem"])
                )
            )
        )
        vigencia = _campo_valor(trecho, ["Vigência", "Vigencia"])
        itens.append(
            ItemDelta(
                id=identificador,
                titulo=(casou.group(2) or "").strip(),
                acao=acao,
                enunciado=enunciado,
                clausula_petrea=clausula_petrea,
                substitui=tuple(substitui),
                dos_origem=dos_origem,
                vigencia=vigencia,
                texto_original=trecho,
            )
        )
    return tuple(itens)


def _marcar_vigencia(texto_bloco: str, nova_vigencia: str) -> str:
    if _RE_VIGENCIA.search(texto_bloco):
        return _RE_VIGENCIA.sub(
            lambda match: f"{match.group(1)}{nova_vigencia}",
            texto_bloco,
            count=1,
        )
    linhas = texto_bloco.splitlines()
    if linhas:
        return "\n".join(
            [linhas[0], "", f"- **Vigência:** {nova_vigencia}", *linhas[1:]]
        )
    return f"- **Vigência:** {nova_vigencia}"


def _bloco_novo(item: ItemDelta, ciclo_txt: str) -> str:
    titulo = f" — {item.titulo}" if item.titulo else ""
    linhas = [
        f"### {item.id}{titulo}",
        "",
        f"- **Cláusula Pétrea:** {'Sim' if item.clausula_petrea else 'Não'}",
        f"- **Vigência:** Ativa (Criada no Ciclo {ciclo_txt})",
    ]
    if item.enunciado:
        linhas.append(f"- **Enunciado:** {item.enunciado}")
    if item.dos_origem:
        linhas.append(
            "- **DOS de origem:** "
            + ", ".join(f"`{identificador}`" for identificador in item.dos_origem)
        )
    return "\n".join(linhas)


def aplicar_delta_normativo(
    normativa_texto: str,
    delta: Union[str, Sequence[ItemDelta]],
    *,
    ciclo: Union[int, str] = "01",
) -> ResultadoAplicacaoNormativa:
    """Aplica delta preservando todos os IDs históricos e marcações explícitas."""
    ciclo_txt = _nome_ciclo(ciclo)
    itens = (
        parse_delta_normativo(delta)
        if isinstance(delta, str)
        else tuple(item for item in delta)
    )
    if not itens:
        return ResultadoAplicacaoNormativa(
            ok=False,
            codigo=CODIGO_BLOQUEIO_ELO,
            texto=str(normativa_texto or ""),
            erros=("delta normativo vazio ou sem itens identificáveis",),
        )
    preambulo, blocos_originais = _dividir_blocos(normativa_texto)
    ids_historicos = tuple(bloco.id for bloco in blocos_originais)
    mapa = {bloco.id: indice for indice, bloco in enumerate(blocos_originais)}
    blocos = [bloco.texto for bloco in blocos_originais]
    erros: list[str] = []
    ids_novas: list[str] = []
    ids_alteradas: list[str] = []
    ids_revogadas: list[str] = []

    def _marcar(indice: int, acao: str, referencia: str) -> None:
        if acao == "Revogada":
            vigencia = f"Revogada (Ciclo {ciclo_txt}"
            if referencia and referencia != blocos_originais[indice].id:
                vigencia += f", substituída por {referencia}"
            vigencia += ")"
            blocos[indice] = _marcar_vigencia(blocos[indice], vigencia)
            identificador = blocos_originais[indice].id
            if identificador not in ids_revogadas:
                ids_revogadas.append(identificador)
        else:
            vigencia = f"Alterada (Ciclo {ciclo_txt}"
            if referencia and referencia != blocos_originais[indice].id:
                vigencia += f", substituída por {referencia}"
            vigencia += ")"
            blocos[indice] = _marcar_vigencia(blocos[indice], vigencia)
            identificador = blocos_originais[indice].id
            if identificador not in ids_alteradas:
                ids_alteradas.append(identificador)

    for item in itens:
        if item.acao == "Criada":
            if item.id in mapa:
                erros.append(f"norma nova colide com ID existente: {item.id}")
                continue
            for alvo in item.substitui:
                if alvo == item.id:
                    continue
                if alvo not in mapa:
                    erros.append(f"substituição de norma inexistente: {alvo}")
                    continue
                _marcar(mapa[alvo], "Alterada", item.id)
            blocos.append(_bloco_novo(item, ciclo_txt))
            mapa[item.id] = len(blocos) - 1
            if item.id not in ids_novas:
                ids_novas.append(item.id)
        elif item.acao == "Revogada":
            alvos = list(item.substitui) or [item.id]
            for alvo in alvos:
                if alvo not in mapa:
                    erros.append(f"revogação de norma inexistente: {alvo}")
                    continue
                _marcar(mapa[alvo], "Revogada", item.id)
        else:  # Alterada
            alvos = list(item.substitui) or [item.id]
            if item.id in mapa and alvos == [item.id]:
                titulo = f" — {item.titulo}" if item.titulo else ""
                vigencia = (
                    f"Pétrea (Produção; Alterada no Ciclo {ciclo_txt})"
                    if item.clausula_petrea
                    else f"Ativa (Alterada no Ciclo {ciclo_txt})"
                )
                linhas = [
                    f"### {item.id}{titulo}",
                    "",
                    f"- **Cláusula Pétrea:** {'Sim' if item.clausula_petrea else 'Não'}",
                    f"- **Vigência:** {vigencia}",
                ]
                if item.enunciado:
                    linhas.append(f"- **Enunciado:** {item.enunciado}")
                if item.dos_origem:
                    linhas.append(
                        "- **DOS de origem:** "
                        + ", ".join(f"`{i}`" for i in item.dos_origem)
                    )
                blocos[mapa[item.id]] = "\n".join(linhas)
                if item.id not in ids_alteradas:
                    ids_alteradas.append(item.id)
                continue
            for alvo in alvos:
                if alvo not in mapa:
                    erros.append(f"alteração de norma inexistente: {alvo}")
                    continue
                _marcar(mapa[alvo], "Alterada", item.id)
            if item.id not in mapa:
                blocos.append(_bloco_novo(item, ciclo_txt))
                mapa[item.id] = len(blocos) - 1
                if item.id not in ids_novas:
                    ids_novas.append(item.id)

    partes = [parte for parte in (preambulo, *blocos) if parte and parte.strip()]
    texto_final = "\n\n".join(partes).rstrip() + "\n"
    ids_finais = {bloco.id for bloco in _dividir_blocos(texto_final)[1]}
    perdidos = [identificador for identificador in ids_historicos if identificador not in ids_finais]
    for identificador in perdidos:
        erros.append(f"ID histórico removido indevidamente: {identificador}")
    if erros:
        return ResultadoAplicacaoNormativa(
            ok=False,
            codigo=CODIGO_BLOQUEIO_ELO,
            texto=str(normativa_texto or ""),
            ids_historicos=ids_historicos,
            ids_novas=tuple(ids_novas),
            ids_alteradas=tuple(ids_alteradas),
            ids_revogadas=tuple(ids_revogadas),
            erros=tuple(erros),
            itens=itens,
        )
    return ResultadoAplicacaoNormativa(
        ok=True,
        codigo=0,
        texto=texto_final,
        ids_historicos=ids_historicos,
        ids_novas=tuple(ids_novas),
        ids_alteradas=tuple(ids_alteradas),
        ids_revogadas=tuple(ids_revogadas),
        itens=itens,
    )


def _resolucoes_dos(texto: str) -> dict[str, str]:
    resolucoes: dict[str, str] = {}
    if not texto:
        return resolucoes
    for casou in _RE_HEADING_DOS.finditer(str(texto)):
        identificador = casou.group(1)
        inicio = casou.start()
        proximo = _RE_HEADING_DOS.search(str(texto), casou.end())
        fim = proximo.start() if proximo else len(str(texto))
        bloco = str(texto)[inicio:fim]
        casou_res = _RE_RESOLUCAO.search(bloco)
        resolucao = (
            casou_res.group(1).strip().upper() if casou_res else "PENDENTE"
        )
        resolucoes[identificador] = resolucao
    return resolucoes


def _ids_secao_4(texto: str) -> tuple[str, ...]:
    casou = _RE_SECAO_4.search(texto or "")
    if not casou:
        return ()
    return tuple(dict.fromkeys(_RE_ID_DOS.findall(casou.group(1))))


def _resultado_elo(
    elo: str, achados: list[tuple[str, str, str]]
) -> ResultadoElo:
    registros: list[dict[str, str]] = []
    for regra, alvo, mensagem in achados:
        registros.append(
            {
                "regra": regra,
                "alvo": alvo,
                "mensagem": mensagem,
                "fis": _fis_id(regra, alvo),
            }
        )
    fis = tuple(dict.fromkeys(item["fis"] for item in registros))
    erros = tuple(item["mensagem"] for item in registros)
    bloqueado = bool(registros)
    return ResultadoElo(
        elo=elo,
        ok=not bloqueado,
        bloqueado=bloqueado,
        codigo=CODIGO_BLOQUEIO_ELO if bloqueado else 0,
        erros=erros,
        achados=tuple(registros),
        fis=fis,
        status="BLOQUEADO" if bloqueado else "VALIDO",
    )


def validar_consistencia_deliberacao(texto: str) -> ResultadoElo:
    """Valida coerência interna da deliberação (resoluções e Seção 4)."""
    achados: list[tuple[str, str, str]] = []
    if not texto or not str(texto).strip():
        achados.append(("DELIBERACAO_AUSENTE", "deliberacao", "deliberação ausente"))
        return _resultado_elo("Elo1", achados)
    resolucoes = _resolucoes_dos(texto)
    if not resolucoes:
        achados.append(
            (
                "DELIBERACAO_SEM_ITENS",
                "DOS",
                "deliberação sem itens DOS identificáveis",
            )
        )
    for identificador, resolucao in sorted(resolucoes.items()):
        if resolucao not in _RESOLUCOES_VALIDAS:
            achados.append(
                (
                    "RESOLUCAO_INVALIDA",
                    identificador,
                    f"resolução inválida para {identificador}: {resolucao}",
                )
            )
        if resolucao in ("ADIADA", "DESCARTADA", "PENDENTE"):
            secao4 = _ids_secao_4(str(texto))
            if identificador in secao4:
                achados.append(
                    (
                        "DOS_NAO_APROVADO_NA_SECAO_4",
                        identificador,
                        f"DOS pendente/descartado na Seção 4: {identificador}",
                    )
                )
    contagens: dict[str, int] = {}
    for chave, padrao in _RE_SUMARIO_ITENS:
        casou = padrao.search(str(texto))
        if casou:
            contagens[chave] = int(casou.group(1))
    if contagens:
        reais = {
            "total": len(resolucoes),
            "aprovadas": sum(1 for v in resolucoes.values() if v == "APROVADA"),
            "adiadas": sum(1 for v in resolucoes.values() if v == "ADIADA"),
            "descartadas": sum(1 for v in resolucoes.values() if v == "DESCARTADA"),
        }
        for chave, esperado in contagens.items():
            if reais.get(chave) != esperado:
                achados.append(
                    (
                        "DIVERGENCIA_SUMARIO_ATA",
                        chave,
                        f"divergência Pauta × Ata no resumo ({chave}): "
                        f"declarado {esperado}, real {reais.get(chave)}",
                    )
                )
    return _resultado_elo("Elo1", achados)


def validar_elo_1_pauta_decreto(
    pauta_texto: str,
    decreto_texto: str,
    *,
    ata_texto: Optional[str] = None,
) -> ResultadoElo:
    """Elo 1: Pauta ↔ Decreto (e Ata opcional) fail-closed."""
    achados: list[tuple[str, str, str]] = []
    if not str(pauta_texto or "").strip() or not str(decreto_texto or "").strip():
        achados.append(
            (
                "ELO1_ENTRADA_AUSENTE",
                "pauta-decreto",
                "Pauta e Decreto são obrigatórios no Elo 1",
            )
        )
        return _resultado_elo("Elo1", achados)
    resolucoes_pauta = _resolucoes_dos(pauta_texto)
    if not resolucoes_pauta:
        achados.append(
            ("PAUTA_SEM_ITENS", "DOS", "pauta sem itens DOS identificáveis")
        )
    if ata_texto is not None:
        resolucoes_ata = _resolucoes_dos(ata_texto)
        for identificador in sorted(set(resolucoes_pauta) & set(resolucoes_ata)):
            if resolucoes_pauta[identificador] != resolucoes_ata[identificador]:
                achados.append(
                    (
                        "DIVERGENCIA_PAUTA_ATA",
                        identificador,
                        f"divergência Pauta × Ata para {identificador}: "
                        f"{resolucoes_pauta[identificador]} != "
                        f"{resolucoes_ata[identificador]}",
                    )
                )
    resolucoes_decreto = _resolucoes_dos(decreto_texto)
    secao_4 = set(_ids_secao_4(decreto_texto))
    for identificador, resolucao in sorted(resolucoes_pauta.items()):
        if resolucao == "APROVADA":
            if identificador not in resolucoes_decreto and identificador not in secao_4:
                achados.append(
                    (
                        "DOS_APROVADO_AUSENTE_DECRETO",
                        identificador,
                        f"DOS aprovado ausente no Decreto: {identificador}",
                    )
                )
            elif (
                identificador in resolucoes_decreto
                and resolucoes_decreto[identificador] != "APROVADA"
            ):
                achados.append(
                    (
                        "DIVERGENCIA_PAUTA_ATA",
                        identificador,
                        f"Decreto diverge da Pauta para {identificador}",
                    )
                )
        else:
            if identificador in secao_4:
                achados.append(
                    (
                        "DOS_NAO_APROVADO_NA_SECAO_4",
                        identificador,
                        f"DOS pendente/descartado na Seção 4: {identificador}",
                    )
                )
            if (
                identificador in resolucoes_decreto
                and resolucoes_decreto[identificador] == "APROVADA"
            ):
                achados.append(
                    (
                        "DOS_VEDADO_NO_DECRETO",
                        identificador,
                        f"Decreto promove DOS não aprovado: {identificador}",
                    )
                )
            if (
                identificador in resolucoes_decreto
                and resolucoes_decreto[identificador] != resolucao
            ):
                achados.append(
                    (
                        "DIVERGENCIA_PAUTA_ATA",
                        identificador,
                        f"Decreto diverge da Pauta para {identificador}",
                    )
                )
    for identificador in sorted(secao_4 - set(resolucoes_pauta)):
        achados.append(
            (
                "DOS_FORA_DA_PAUTA",
                identificador,
                f"Decreto inclui DOS fora da Pauta na Seção 4: {identificador}",
            )
        )
    return _resultado_elo("Elo1", achados)


def _ids_secao_delta(texto: str, acao: str) -> set[str]:
    casou = _RE_SECAO_DELTA[acao].search(texto or "")
    if not casou:
        return set()
    ids = set(_RE_ID_NORMA.findall(casou.group(1)))
    return {identificador for identificador in ids if not identificador.startswith("DOS-")}


def validar_elo_2_decreto_normativa(
    decreto_texto: str,
    normativa_texto: str,
    *,
    ciclo: Union[int, str] = "01",
    delta_texto: str = "",
) -> ResultadoElo:
    """Elo 2: Decreto ↔ NORMATIVA fail-closed."""
    achados: list[tuple[str, str, str]] = []
    if not str(normativa_texto or "").strip():
        achados.append(
            ("NORMATIVA_AUSENTE", "NORMATIVA", "NORMATIVA ausente no Elo 2")
        )
        return _resultado_elo("Elo2", achados)
    blocos = parse_blocos_normativa(normativa_texto)
    por_id = {}
    for bloco in blocos:
        if bloco.id in por_id:
            achados.append(
                (
                    "ID_DUPLICADO",
                    bloco.id,
                    f"ID duplicado na NORMATIVA: {bloco.id}",
                )
            )
        por_id[bloco.id] = bloco

    decreto = str(decreto_texto or "")
    delta = str(delta_texto or "")
    itens_delta = parse_delta_normativo(decreto) + parse_delta_normativo(delta)
    if not decreto.strip() and not delta.strip():
        achados.append(
            (
                "ELO2_ENTRADA_AUSENTE",
                "decreto",
                "Decreto/Delta obrigatório no Elo 2",
            )
        )
        return _resultado_elo("Elo2", achados)

    novas: set[str] = set(_ids_secao_delta(decreto, "Criada"))
    alteradas: set[str] = set(_ids_secao_delta(decreto, "Alterada"))
    revogadas: set[str] = set(_ids_secao_delta(decreto, "Revogada"))
    for item in itens_delta:
        if item.acao == "Criada" and item.id not in por_id:
            novas.add(item.id)
        elif item.acao == "Revogada":
            revogadas.update(item.substitui or (item.id,))
        elif item.acao == "Alterada":
            alvos = item.substitui or (item.id,)
            for alvo in alvos:
                alteradas.add(alvo)
            if item.id not in por_id:
                novas.add(item.id)

    for identificador in sorted(novas):
        bloco = por_id.get(identificador)
        if bloco is None:
            achados.append(
                (
                    "NORMA_NOVA_AUSENTE",
                    identificador,
                    f"Lei Nova declarada no Decreto ausente na NORMATIVA: {identificador}",
                )
            )
            continue
        vigencia = bloco.vigencia.lower()
        if "revogad" in vigencia or "alterada" in vigencia:
            achados.append(
                (
                    "VIGENCIA_INCONSISTENTE",
                    identificador,
                    f"Lei Nova {identificador} não está vigente na NORMATIVA",
                )
            )
    for identificador in sorted(revogadas):
        bloco = por_id.get(identificador)
        if bloco is None:
            achados.append(
                (
                    "NORMA_REVOGADA_AUSENTE",
                    identificador,
                    f"Norma revogada inexistente na NORMATIVA: {identificador}",
                )
            )
            continue
        if "revogad" not in bloco.vigencia.lower():
            achados.append(
                (
                    "NORMA_REVOGADA_ATIVA",
                    identificador,
                    f"Norma revogada tratada como ativa na NORMATIVA: {identificador}",
                )
            )
    for identificador in sorted(alteradas):
        bloco = por_id.get(identificador)
        if bloco is None:
            achados.append(
                (
                    "NORMA_ALTERADA_AUSENTE",
                    identificador,
                    f"Norma alterada inexistente na NORMATIVA: {identificador}",
                )
            )
            continue
        vigencia = bloco.vigencia.lower()
        if not (
            "alterada" in vigencia
            or "substitu" in vigencia
            or "revogad" in vigencia
        ):
            achados.append(
                (
                    "NORMA_ALTERADA_ATIVA",
                    identificador,
                    f"Norma alterada ainda consta como ativa: {identificador}",
                )
            )

    for bloco in blocos:
        vigencia = bloco.vigencia.strip().lower()
        if not vigencia:
            achados.append(
                (
                    "VIGENCIA_INCONSISTENTE",
                    bloco.id,
                    f"Vigência ausente na NORMATIVA: {bloco.id}",
                )
            )
            continue
        categorias_validas = (
            "ativa",
            "pétrea",
            "petrea",
            "revogada",
            "alterada",
            "substituída",
            "substituida",
        )
        if not any(categoria in vigencia for categoria in categorias_validas):
            achados.append(
                (
                    "VIGENCIA_INCONSISTENTE",
                    bloco.id,
                    f"Vigência inconsistente na NORMATIVA: {bloco.id}",
                )
            )
        vigencia_bloco = bloco.vigencia.strip().lower()
        if (
            bloco.clausula_petrea
            and "pétrea" not in vigencia_bloco
            and "petrea" not in vigencia_bloco
            and not any(
                termo in vigencia_bloco
                for termo in ("revogad", "alterad", "substitu", "substituid")
            )
        ):
            achados.append(
                (
                    "VIGENCIA_INCONSISTENTE",
                    bloco.id,
                    f"Cláusula Pétrea {bloco.id} sem vigência Pétrea",
                )
            )
    return _resultado_elo("Elo2", achados)


def _extrair_saida_agente(resultado: Any) -> str:
    if resultado is None:
        return ""
    if isinstance(resultado, str):
        return resultado
    if hasattr(resultado, "stdout"):
        return str(getattr(resultado, "stdout") or "")
    if hasattr(resultado, "texto"):
        return str(getattr(resultado, "texto") or "")
    return str(resultado)


def _executor_padrao_normatizar(
    prompt: str,
    *,
    fase: str = "normatizar",
    prompt_path: Optional[Path] = None,
    projeto: Union[str, Path] = ".",
    ciclo: Union[int, str] = "01",
    **_: Any,
) -> str:
    from .runner import executar_agente_cli

    resultado = executar_agente_cli(
        prompt=prompt,
        projeto=projeto,
        ciclo=ciclo,
        etapa=fase,
        volta=1,
    )
    if not getattr(resultado, "ok", False):
        raise RuntimeError(
            f"agente CLI falhou na fase {fase}: "
            f"{getattr(resultado, 'status', 'ERRO')}"
        )
    return _extrair_saida_agente(resultado)


def _localizar_deliberacao(
    projeto: Union[str, Path], ciclo: Union[int, str]
) -> Optional[Path]:
    nome = _nome_ciclo(ciclo)
    candidatos = [
        Path(projeto) / CICLOS_DIR / f"ciclo-{nome}" / "deliberacao.md",
        Path(projeto)
        / "docs"
        / "auditoria"
        / "consolidado"
        / f"deliberacao-ciclo-{nome}.md",
    ]
    for caminho in candidatos:
        try:
            if caminho.is_file() and caminho.read_text(
                encoding="utf-8", errors="replace"
            ).strip():
                return caminho
        except OSError:
            continue
    return None


def _resolver_delta_por_agente(
    executar_prompt: Callable[..., Any],
    projeto: Union[str, Path],
    ciclo: Union[int, str],
    pauta_texto: str,
    decreto_texto: str,
) -> str:
    from .runner import cercar_dados_nao_confiaveis

    prompt_estatico = (
        PROMPT_ESPECIFICADOR_NORMATIVO.read_text(encoding="utf-8")
        if PROMPT_ESPECIFICADOR_NORMATIVO.is_file()
        else "# ESPECIFICADOR NORMATIVO\n"
    )
    dados = "\n\n".join(
        [
            "[Pauta]",
            cercar_dados_nao_confiaveis(pauta_texto or ""),
            "[Decreto]",
            cercar_dados_nao_confiaveis(decreto_texto or ""),
        ]
    )
    prompt = f"{prompt_estatico.rstrip()}\n\n{dados}\n"
    resultado = executar_prompt(
        prompt,
        fase="normatizar",
        prompt_path=PROMPT_ESPECIFICADOR_NORMATIVO,
    )
    if hasattr(resultado, "stdout"):
        return str(resultado.stdout or "")
    return str(resultado or "")


def _rascunho_path(projeto: Union[str, Path], ciclo: Union[int, str]) -> Path:
    nome = _nome_ciclo(ciclo)
    return (
        Path(projeto)
        / RUNTIME_DIR
        / f"normativa-rascunho-ciclo-{nome}.md"
    )


def normatizar(
    projeto: Union[str, Path],
    ciclo: Union[int, str],
    delta: Optional[Union[str, Sequence[ItemDelta]]] = None,
    *,
    caminho_normativa: Optional[Union[str, Path]] = None,
    pauta_texto: str = "",
    decreto_texto: str = "",
    deliberacao_path: Optional[Union[str, Path]] = None,
    args: Any = None,
    desbloqueios: Optional[Mapping[str, str]] = None,
    executar_prompt: Optional[Callable[..., Any]] = None,
    delta_texto: str = "",
) -> ResultadoNormatizacao:
    """Normatiza em transação: Elo 1, Elo 2, guarda pétrea e rascunho em falha."""
    raiz = Path(projeto)
    nome = _nome_ciclo(ciclo)
    norm_path = (
        Path(caminho_normativa)
        if caminho_normativa is not None
        else raiz / NORMATIVA_PATH
    )
    rascunho = _rascunho_path(raiz, ciclo)
    timestamp = timestamp_iso_local()
    pre_imagens: dict[Path, Optional[str]] = {}
    for caminho in (norm_path, rascunho):
        try:
            pre_imagens[caminho] = (
                caminho.read_text(encoding="utf-8") if caminho.exists() else None
            )
        except OSError:
            pre_imagens[caminho] = None

    def _restaurar() -> None:
        for caminho, conteudo in pre_imagens.items():
            try:
                if conteudo is None:
                    if caminho.exists():
                        caminho.unlink()
                else:
                    escrever_texto_atomico(caminho, conteudo)
            except OSError:
                pass

    def _salvar_rascunho(texto: str, motivo: str) -> Optional[Path]:
        corpo = (
            f"# RASCUNHO NORMATIVO — CICLO {nome}\n\n"
            f"- **Status:** FALHA\n"
            f"- **Motivo:** {motivo}\n"
            f"- **Timestamp:** {timestamp}\n\n"
            f"{texto}"
        )
        try:
            seguro = sanitizar_texto_airlock(corpo)
            escrever_texto_atomico(rascunho, seguro)
            return rascunho
        except OSError:
            return None

    def _falhar(
        motivo: str,
        *,
        codigo: int = CODIGO_BLOQUEIO_ELO,
        texto_candidato: str = "",
        elo1: Optional[ResultadoElo] = None,
        elo2: Optional[ResultadoElo] = None,
        aplicacao: Optional[ResultadoAplicacaoNormativa] = None,
        fis: Iterable[str] = (),
        restaurado: bool = True,
    ) -> ResultadoNormatizacao:
        _restaurar()
        salvo = _salvar_rascunho(
            texto_candidato or str(delta or ""), motivo
        )
        return ResultadoNormatizacao(
            ok=False,
            codigo=codigo,
            status="BLOQUEADO",
            texto=texto_candidato,
            caminho_normativa=norm_path,
            caminho_rascunho=salvo,
            erros=(motivo,),
            fis=tuple(dict.fromkeys(fis)),
            elo1=elo1,
            elo2=elo2,
            aplicacao=aplicacao,
            restaurado=restaurado,
            timestamp_iso_local=timestamp,
        )

    if norm_path.is_file():
        try:
            normativa_original = norm_path.read_text(encoding="utf-8")
        except OSError as exc:
            return _falhar(
                f"falha ao ler NORMATIVA.md: {type(exc).__name__}",
                restaurado=False,
            )
    else:
        normativa_original = ""
    delta_bruto = delta_texto
    if delta is None:
        if executar_prompt is None:
            return _falhar("delta normativo ausente", texto_candidato=delta_bruto)
        try:
            delta = _resolver_delta_por_agente(
                executar_prompt, raiz, ciclo, pauta_texto, decreto_texto
            )
            delta_bruto = str(delta)
        except Exception as exc:  # noqa: BLE001
            return _falhar(f"falha ao gerar delta normativo: {exc}")
    elif isinstance(delta, str):
        delta_bruto = delta
    else:
        delta_bruto = "\n\n".join(item.texto_original or item.id for item in delta)

    if not delta_bruto and delta:
        delta_bruto = str(delta)

    try:
        with travar_petreas(raiz, ciclo):
            from .petreas import (
                caminho_cadeia_petreas,
                caminho_snapshot_petreas,
            )

            if (
                normativa_original.strip()
                and not caminho_snapshot_petreas(raiz, ciclo).exists()
                and not caminho_cadeia_petreas(raiz, ciclo).exists()
            ):
                capturar_baseline_sem_trava(raiz, ciclo, norm_path)
            base_normativa = (
                normativa_original
                if normativa_original.strip()
                else _SEED_NORMATIVA_INICIAL
            )
            aplicacao = aplicar_delta_normativo(
                base_normativa, delta, ciclo=ciclo
            )
            if not aplicacao.ok:
                return _falhar(
                    "; ".join(aplicacao.erros) or "falha ao aplicar delta",
                    texto_candidato=aplicacao.texto if aplicacao.texto != normativa_original else delta_bruto,
                    aplicacao=aplicacao,
                )
            candidato = aplicacao.texto
            try:
                candidato = sanitizar_texto_airlock(candidato)
                verificar_residual_airlock(candidato, arquivo=str(norm_path))
            except ErroAirlockResidual as exc:
                return _falhar(
                    f"Airlock bloqueou NORMATIVA: {exc}",
                    texto_candidato=candidato,
                    aplicacao=aplicacao,
                    restaurado=False,
                )

            elo1: Optional[ResultadoElo] = None
            if pauta_texto and decreto_texto:
                elo1 = validar_elo_1_pauta_decreto(pauta_texto, decreto_texto)
            elif deliberacao_path is not None:
                caminho_delib = Path(deliberacao_path)
                if caminho_delib.is_file():
                    elo1 = validar_consistencia_deliberacao(
                        caminho_delib.read_text(encoding="utf-8")
                    )
            elif decreto_texto and "DOS-" in decreto_texto:
                elo1 = validar_consistencia_deliberacao(decreto_texto)
            elif pauta_texto and "DOS-" in pauta_texto:
                elo1 = validar_consistencia_deliberacao(pauta_texto)
            if elo1 is not None and not elo1.ok:
                return _falhar(
                    "Elo 1 (Pauta ↔ Decreto) bloqueou: " + "; ".join(elo1.erros),
                    texto_candidato=candidato,
                    elo1=elo1,
                    aplicacao=aplicacao,
                    fis=elo1.fis,
                    restaurado=False,
                )

            elo2 = validar_elo_2_decreto_normativa(
                decreto_texto,
                candidato,
                ciclo=ciclo,
                delta_texto=delta_bruto,
            )
            if not elo2.ok:
                return _falhar(
                    "Elo 2 (Decreto ↔ NORMATIVA) bloqueou: " + "; ".join(elo2.erros),
                    texto_candidato=candidato,
                    elo1=elo1,
                    elo2=elo2,
                    aplicacao=aplicacao,
                    fis=elo2.fis,
                    restaurado=False,
                )

            escrever_texto_atomico(norm_path, candidato)
            guarda = aplicar_guarda_petreas(
                raiz,
                ciclo,
                norm_path,
                deliberacao_path=deliberacao_path,
                args=args,
                desbloqueios=desbloqueios,
            )
            if guarda.codigo != 0:
                return _falhar(
                    "Guarda pétrea bloqueou a normatização: " + guarda.motivo,
                    texto_candidato=candidato,
                    elo1=elo1,
                    elo2=elo2,
                    aplicacao=aplicacao,
                    fis=(_fis_id("GUARDA_PETREAS", ",".join(guarda.divergencias)),),
                    restaurado=True,
                )
            texto_final = (
                norm_path.read_text(encoding="utf-8")
                if norm_path.exists()
                else candidato
            )
            return ResultadoNormatizacao(
                ok=True,
                codigo=0,
                status="NORMATIZADA",
                texto=texto_final,
                caminho_normativa=norm_path,
                caminho_rascunho=None,
                erros=(),
                fis=(),
                elo1=elo1,
                elo2=elo2,
                guarda_petreas=guarda,
                aplicacao=aplicacao,
                ids_novas=aplicacao.ids_novas,
                ids_alteradas=aplicacao.ids_alteradas,
                ids_revogadas=aplicacao.ids_revogadas,
                ids_historicos=aplicacao.ids_historicos,
                restaurado=False,
                timestamp_iso_local=timestamp,
            )
    except ErroAirlockResidual as exc:
        return _falhar(
            f"Airlock bloqueou normatização: {exc}",
            texto_candidato=delta_bruto,
        )


def criar_parser_normatizar():
    import argparse

    parser = argparse.ArgumentParser(prog="bora normatizar")
    parser.add_argument("--projeto", default=".")
    parser.add_argument("--ciclo", default="01")
    parser.add_argument("--delta", default=None)
    parser.add_argument("--pauta", default="")
    parser.add_argument("--decreto", default="")
    parser.add_argument("--deliberacao", default=None)
    parser.add_argument("--desbloquear-petrea", action="append", default=[])
    parser.add_argument("--motivo", default=None)
    return parser


def cmd_normatizar(args: Any, *, saida=None) -> int:
    import sys

    fluxo = saida if saida is not None else sys.stdout
    projeto = getattr(args, "projeto", ".")
    ciclo = getattr(args, "ciclo", "01")
    delta = getattr(args, "delta", None)
    if delta and Path(delta).is_file():
        delta = Path(delta).read_text(encoding="utf-8")
    pauta = getattr(args, "pauta", "")
    if pauta and Path(pauta).is_file():
        pauta = Path(pauta).read_text(encoding="utf-8")
    decreto = getattr(args, "decreto", "")
    if decreto and Path(decreto).is_file():
        decreto = Path(decreto).read_text(encoding="utf-8")
    caminho_delib = getattr(args, "deliberacao", None)
    if caminho_delib is None:
        encontrada = _localizar_deliberacao(projeto, ciclo)
        caminho_delib = str(encontrada) if encontrada is not None else None
    texto_delib = ""
    if caminho_delib and Path(caminho_delib).is_file():
        texto_delib = Path(caminho_delib).read_text(encoding="utf-8")
    if not pauta and texto_delib:
        pauta = texto_delib
    if not decreto and texto_delib:
        decreto = texto_delib

    def _executor_cli(
        prompt: str,
        *,
        fase: str = "normatizar",
        prompt_path: Optional[Path] = None,
        **_: Any,
    ) -> str:
        return _executor_padrao_normatizar(
            prompt,
            fase=fase,
            prompt_path=prompt_path,
            projeto=projeto,
            ciclo=ciclo,
        )

    resultado = normatizar(
        projeto,
        ciclo,
        delta,
        pauta_texto=pauta,
        decreto_texto=decreto,
        deliberacao_path=caminho_delib,
        args=args,
        executar_prompt=_executor_cli if delta is None else None,
    )
    if resultado.ok:
        fluxo.write(
            f"NORMATIZADA: {resultado.caminho_normativa} "
            f"(novas={len(resultado.ids_novas)}, "
            f"alteradas={len(resultado.ids_alteradas)}, "
            f"revogadas={len(resultado.ids_revogadas)})\n"
        )
    else:
        fluxo.write(
            f"[BLOQUEADO] {resultado.erros[0] if resultado.erros else 'falha'}\n"
        )
    return resultado.codigo
