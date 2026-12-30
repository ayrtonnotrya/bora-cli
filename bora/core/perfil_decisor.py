"""Perfil decisório read-only multi-projeto: conselho, nunca autoridade."""

from __future__ import annotations

import hashlib
import json
import os
import re
import unicodedata
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional, Sequence, Union

from .airlock import sanitizar_texto_airlock
from .caminhos import escrever_texto_atomico, timestamp_iso_local

SCHEMA_VERSION = 1
ORIGEM_PERFIL = "bora.core.perfil_decisor:coletar_perfil_de_projetos"
NOME_ARQ_PERFIL = "perfil-decisor.json"

SECOES_ESTAVEIS = (
    "1. Aviso — Conselho, Nunca Autoridade",
    "2. Perfil Local",
    "3. Perfil Global",
    "4. Padrões Consolidados por Peso",
    "5. Padrões de Vedação Recorrentes",
    "6. Divergências e Alertas",
)

_PRIORIDADE_LOCAL_EXPLICITO = 100
_PRIORIDADE_LOCAL_DELIBERACAO = 80
_PRIORIDADE_GLOBAL = 40

_RE_CONDICIONANTES = re.compile(
    r"^\s*-\s*\*\*Condicionantes do decisor:\*\*\s*(.+?)\s*$", re.MULTILINE
)
_RE_VEDACOES = re.compile(
    r"^\s*-\s*\*\*Vedações(?: \(opções rejeitadas\))?:\*\*\s*(.+?)\s*$",
    re.MULTILINE,
)
_RE_VEDADO = re.compile(r"^\s*vedad[oa]\b", re.IGNORECASE)
_RE_TOKEN = re.compile(r"[a-z0-9]{4,}")
_STOPWORDS = frozenset(
    {
        "para",
        "com",
        "sem",
        "uma",
        "que",
        "dos",
        "das",
        "nos",
        "nas",
        "pelo",
        "pela",
        "como",
        "mais",
        "muito",
        "todo",
        "toda",
        "este",
        "esta",
        "esse",
        "essa",
        "isso",
        "tambem",
        "apenas",
        "deve",
        "sera",
        "sao",
        "seu",
        "sua",
    }
)


@dataclass(frozen=True)
class PadraoDecisorio:
    """Padrão decisório coletado de fonte local ou global do operador."""

    texto: str
    escopo: str
    fonte: str
    prioridade_fonte: int
    timestamp_iso_local: str
    peso: float
    categoria: str = "padrao"
    vedacao: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "texto": sanitizar_texto_airlock(self.texto),
            "escopo": self.escopo,
            "fonte": sanitizar_texto_airlock(self.fonte),
            "prioridade_fonte": self.prioridade_fonte,
            "timestamp_iso_local": self.timestamp_iso_local,
            "peso": round(self.peso, 4),
            "categoria": self.categoria,
            "vedacao": self.vedacao,
        }


@dataclass(frozen=True)
class PerfilDecisor:
    """Perfil consolidado advisory do operador."""

    local: tuple[PadraoDecisorio, ...]
    globais: tuple[PadraoDecisorio, ...]
    divergencias: tuple[str, ...]
    timestamp_iso_local: str
    origem: str = ORIGEM_PERFIL

    @property
    def global_(self) -> tuple[PadraoDecisorio, ...]:
        return self.globais

    @property
    def padroes(self) -> tuple[PadraoDecisorio, ...]:
        combinados = list(self.local) + list(self.globais)
        combinados.sort(key=lambda item: (-item.peso, item.texto))
        return tuple(combinados)

    @property
    def autoridade(self) -> str:
        return "conselho"


def _normalizar(texto: str) -> str:
    bruto = unicodedata.normalize("NFC", " " if texto is None else str(texto))
    return re.sub(r"\s+", " ", bruto).strip()


def _chave_texto(texto: str) -> str:
    return unicodedata.normalize("NFKD", _normalizar(texto)).lower()


def decaimento_recencia(
    timestamp: str,
    referencia: Optional[Union[str, datetime]] = None,
    meia_vida_dias: float = 180.0,
) -> float:
    """Fator determinístico de decaimento por recência (meia-vida em dias)."""
    if not timestamp:
        return 1.0
    try:
        momento = datetime.fromisoformat(str(timestamp).replace("Z", "+00:00"))
    except ValueError:
        return 1.0
    if referencia is None:
        agora = datetime.now().astimezone()
    elif isinstance(referencia, datetime):
        agora = referencia
    else:
        try:
            agora = datetime.fromisoformat(str(referencia).replace("Z", "+00:00"))
        except ValueError:
            agora = datetime.now().astimezone()
    if momento.tzinfo is None and agora.tzinfo is not None:
        momento = momento.replace(tzinfo=agora.tzinfo)
    elif momento.tzinfo is not None and agora.tzinfo is None:
        agora = agora.replace(tzinfo=momento.tzinfo)
    dias = max(0.0, (agora - momento).total_seconds() / 86400.0)
    if meia_vida_dias <= 0:
        return 1.0
    return float(0.5 ** (dias / meia_vida_dias))


def caminho_perfil_global(base_config: Optional[Union[str, Path]] = None) -> Path:
    if base_config is not None:
        base = Path(base_config)
    else:
        xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
        base = Path(xdg) if xdg else Path.home() / ".config"
    return base / "bora" / NOME_ARQ_PERFIL


def _entrada_de_mapping(
    item: Mapping[str, Any],
    *,
    escopo: str,
    fonte: str,
    prioridade_padrao: int,
    timestamp_padrao: str,
) -> Optional[PadraoDecisorio]:
    texto = _normalizar(
        item.get("texto")
        or item.get("padrao")
        or item.get("descricao")
        or ""
    )
    if not texto:
        return None
    categoria = str(item.get("categoria") or "padrao")
    vedacao = bool(
        item.get("vedacao")
        or categoria.lower() == "vedacao"
        or _RE_VEDADO.match(texto)
    )
    timestamp = str(
        item.get("timestamp_iso_local")
        or item.get("timestamp")
        or item.get("data")
        or timestamp_padrao
    )
    try:
        prioridade = int(item.get("prioridade_fonte", prioridade_padrao))
    except (TypeError, ValueError):
        prioridade = prioridade_padrao
    return PadraoDecisorio(
        texto=texto,
        escopo=escopo,
        fonte=str(item.get("fonte") or fonte),
        prioridade_fonte=prioridade,
        timestamp_iso_local=timestamp,
        peso=float(prioridade),
        categoria=categoria,
        vedacao=vedacao,
    )


def ler_fonte_perfil_json(
    caminho: Union[str, Path],
    *,
    escopo: str,
    prioridade_padrao: int,
    timestamp_padrao: Optional[str] = None,
) -> list[PadraoDecisorio]:
    caminho_path = Path(caminho)
    if not caminho_path.exists():
        return []
    try:
        dados = json.loads(caminho_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    if isinstance(dados, Mapping):
        brutos = (
            dados.get("padroes")
            or dados.get("entradas")
            or dados.get("patterns")
            or []
        )
    elif isinstance(dados, list):
        brutos = dados
    else:
        brutos = []
    if not isinstance(brutos, list):
        return []
    base_ts = timestamp_padrao or _timestamp_arquivo(caminho_path)
    padroes: list[PadraoDecisorio] = []
    for item in brutos:
        if isinstance(item, Mapping):
            padrao = _entrada_de_mapping(
                item,
                escopo=escopo,
                fonte=str(caminho_path),
                prioridade_padrao=prioridade_padrao,
                timestamp_padrao=base_ts,
            )
            if padrao is not None:
                padroes.append(padrao)
    return padroes


def _timestamp_arquivo(caminho: Path) -> str:
    try:
        momento = datetime.fromtimestamp(caminho.stat().st_mtime).astimezone()
        return momento.isoformat(timespec="seconds")
    except OSError:
        return timestamp_iso_local()


def extrair_padroes_de_deliberacao(caminho: Union[str, Path]) -> list[PadraoDecisorio]:
    caminho_path = Path(caminho)
    if not caminho_path.exists():
        return []
    try:
        texto = caminho_path.read_text(encoding="utf-8")
    except OSError:
        return []
    base_ts = _timestamp_arquivo(caminho_path)
    padroes: list[PadraoDecisorio] = []
    for casou in _RE_CONDICIONANTES.finditer(texto):
        conteudo = _normalizar(casou.group(1))
        for parte in re.split(r";", conteudo):
            texto_parte = _normalizar(parte)
            if not texto_parte:
                continue
            padroes.append(
                PadraoDecisorio(
                    texto=texto_parte,
                    escopo="local",
                    fonte=str(caminho_path),
                    prioridade_fonte=_PRIORIDADE_LOCAL_DELIBERACAO,
                    timestamp_iso_local=base_ts,
                    peso=float(_PRIORIDADE_LOCAL_DELIBERACAO),
                    categoria="condicionante",
                    vedacao=bool(_RE_VEDADO.match(texto_parte)),
                )
            )
    for casou in _RE_VEDACOES.finditer(texto):
        conteudo = _normalizar(casou.group(1))
        if not conteudo:
            continue
        padroes.append(
            PadraoDecisorio(
                texto=conteudo,
                escopo="local",
                fonte=str(caminho_path),
                prioridade_fonte=_PRIORIDADE_LOCAL_DELIBERACAO,
                timestamp_iso_local=base_ts,
                peso=float(_PRIORIDADE_LOCAL_DELIBERACAO),
                categoria="vedacao",
                vedacao=True,
            )
        )
    return padroes


def fontes_locais_do_projeto(projeto: Union[str, Path]) -> list[Path]:
    raiz = Path(projeto)
    candidatos: list[Path] = [
        raiz / "docs" / "auditoria" / "consolidado" / NOME_ARQ_PERFIL,
        raiz / ".bora" / NOME_ARQ_PERFIL,
    ]
    candidatos.extend(
        sorted(raiz.glob("docs/auditoria/consolidado/deliberacao-ciclo-*.md"))
    )
    candidatos.extend(
        sorted(raiz.glob("docs/ciclos/ciclo-*/deliberacao-ciclo-*.md"))
    )
    vistos: set[str] = set()
    resultado: list[Path] = []
    for caminho in candidatos:
        chave = str(caminho)
        if chave in vistos or not caminho.exists():
            continue
        vistos.add(chave)
        resultado.append(caminho)
    return resultado


def _coletar_locais(projetos: Sequence[Union[str, Path]]) -> list[PadraoDecisorio]:
    padroes: list[PadraoDecisorio] = []
    for projeto in projetos:
        for caminho in fontes_locais_do_projeto(projeto):
            if caminho.name == NOME_ARQ_PERFIL:
                padroes.extend(
                    ler_fonte_perfil_json(
                        caminho,
                        escopo="local",
                        prioridade_padrao=_PRIORIDADE_LOCAL_EXPLICITO,
                    )
                )
            else:
                padroes.extend(extrair_padroes_de_deliberacao(caminho))
    return padroes


def deduplicar_padroes(
    padroes: Iterable[PadraoDecisorio],
    *,
    referencia: Optional[Union[str, datetime]] = None,
    meia_vida_dias: float = 180.0,
) -> list[PadraoDecisorio]:
    """Deduplica por prioridade de fonte (local > global) e recência."""
    vencedores: dict[str, PadraoDecisorio] = {}
    for padrao in padroes:
        chave = _chave_texto(padrao.texto)
        atual = vencedores.get(chave)
        if atual is None:
            vencedores[chave] = padrao
            continue
        if padrao.prioridade_fonte > atual.prioridade_fonte:
            vencedores[chave] = padrao
        elif padrao.prioridade_fonte == atual.prioridade_fonte:
            if padrao.timestamp_iso_local > atual.timestamp_iso_local:
                vencedores[chave] = padrao
    resultado: list[PadraoDecisorio] = []
    for padrao in vencedores.values():
        fator = decaimento_recencia(
            padrao.timestamp_iso_local, referencia, meia_vida_dias
        )
        resultado.append(
            PadraoDecisorio(
                texto=padrao.texto,
                escopo=padrao.escopo,
                fonte=padrao.fonte,
                prioridade_fonte=padrao.prioridade_fonte,
                timestamp_iso_local=padrao.timestamp_iso_local,
                peso=float(padrao.prioridade_fonte) * fator,
                categoria=padrao.categoria,
                vedacao=padrao.vedacao,
            )
        )
    resultado.sort(key=lambda item: (-item.peso, item.texto))
    return resultado


def coletar_perfil_de_projetos(
    projetos: Sequence[Union[str, Path]] = (),
    *,
    caminho_global: Optional[Union[str, Path]] = None,
    referencia: Optional[Union[str, datetime]] = None,
    meia_vida_dias: float = 180.0,
) -> PerfilDecisor:
    """Coleta read-only multi-projeto e separa padrões locais vs. globais."""
    locais = _coletar_locais(list(projetos))
    global_caminho = (
        Path(caminho_global) if caminho_global is not None else caminho_perfil_global()
    )
    globais = ler_fonte_perfil_json(
        global_caminho,
        escopo="global",
        prioridade_padrao=_PRIORIDADE_GLOBAL,
    )
    consolidados = deduplicar_padroes(
        locais + globais,
        referencia=referencia,
        meia_vida_dias=meia_vida_dias,
    )
    local_final = tuple(item for item in consolidados if item.escopo == "local")
    global_final = tuple(item for item in consolidados if item.escopo == "global")
    return PerfilDecisor(
        local=local_final,
        globais=global_final,
        divergencias=(),
        timestamp_iso_local=timestamp_iso_local(),
    )


def _tokens_significativos(texto: str) -> set[str]:
    normalizado = unicodedata.normalize("NFKD", _normalizar(texto)).encode(
        "ascii", "ignore"
    ).decode("ascii").lower()
    return {
        token
        for token in _RE_TOKEN.findall(normalizado)
        if token not in _STOPWORDS
    }


def _nucleo_vedacao(texto: str) -> str:
    limpo = re.sub(
        r"^\s*vedad[oa](?:\s+(?:a\s+)?opção)?\s*(?:\[[A-Z]\]\s*)?[:—-]?\s*",
        "",
        _normalizar(texto),
        flags=re.IGNORECASE,
    )
    return limpo


def detectar_divergencia(
    perfil_ou_padroes: Union[PerfilDecisor, Iterable[PadraoDecisorio]],
    proposta: str,
    *,
    limiar: float = 0.6,
) -> list[str]:
    """Detecta proposta fora do padrão decisório (conselho, nunca bloqueio)."""
    padroes = (
        perfil_ou_padroes.padroes
        if isinstance(perfil_ou_padroes, PerfilDecisor)
        else tuple(perfil_ou_padroes)
    )
    tokens_proposta = _tokens_significativos(proposta)
    if not tokens_proposta:
        return []
    divergencias: list[str] = []
    for padrao in padroes:
        if not padrao.vedacao:
            continue
        tokens_vedacao = _tokens_significativos(_nucleo_vedacao(padrao.texto))
        if not tokens_vedacao:
            continue
        intersectados = tokens_vedacao & tokens_proposta
        cobertura = len(intersectados) / len(tokens_vedacao)
        if cobertura >= limiar:
            divergencias.append(
                "A proposta está fora do seu padrão decisório: "
                f"{sanitizar_texto_airlock(padrao.texto)}"
            )
    return divergencias


def _render_linhas(padroes: Sequence[PadraoDecisorio], vazio: str) -> list[str]:
    if not padroes:
        return [vazio]
    linhas = []
    for padrao in padroes:
        texto = sanitizar_texto_airlock(padrao.texto)
        linhas.append(
            f"- [{padrao.escopo}] peso={padrao.peso:.2f} — {texto} "
            f"(categoria: {padrao.categoria}; fonte: {sanitizar_texto_airlock(padrao.fonte)}; "
            f"timestamp: {padrao.timestamp_iso_local})"
        )
    return linhas


def renderizar_perfil_markdown(perfil: PerfilDecisor) -> str:
    """Renderiza as 6 seções estáveis e sanitizadas do perfil (conselho)."""
    ordenados = list(perfil.padroes)
    vedacoes = [item for item in ordenados if item.vedacao]
    linhas = [
        "# PERFIL DECISÓRIO DO OPERADOR",
        "",
        "> Conselho consultivo, nunca autoridade. Decisões vinculantes pertencem ao operador.",
        "",
        f"## {SECOES_ESTAVEIS[0]}",
        "",
        "Este perfil é conselho, nunca autoridade; não dispensa deliberação humana.",
        "",
        f"## {SECOES_ESTAVEIS[1]}",
        "",
        *_render_linhas(perfil.local, "Nenhum padrão local coletado."),
        "",
        f"## {SECOES_ESTAVEIS[2]}",
        "",
        *_render_linhas(perfil.globais, "Nenhum padrão global coletado."),
        "",
        f"## {SECOES_ESTAVEIS[3]}",
        "",
        *_render_linhas(ordenados, "Nenhum padrão consolidado coletado."),
        "",
        f"## {SECOES_ESTAVEIS[4]}",
        "",
        *_render_linhas(vedacoes, "Nenhuma vedação recorrente coletada."),
        "",
        f"## {SECOES_ESTAVEIS[5]}",
        "",
        *(
            [f"- {sanitizar_texto_airlock(item)}" for item in perfil.divergencias]
            or ["Nenhuma divergência detectada."]
        ),
    ]
    return sanitizar_texto_airlock("\n".join(linhas) + "\n")


def perfil_para_json(perfil: PerfilDecisor) -> dict[str, Any]:
    """Serializa perfil em JSON com envelope DTC-001 e aviso de conselho."""
    ordenados = list(perfil.padroes)
    vedacoes = [item for item in ordenados if item.vedacao]
    corpo = {
        "autoridade": "conselho",
        "aviso": "Conselho, nunca autoridade.",
        "escopo": "padroes_decisorios_do_proprio_operador",
        "secoes": list(SECOES_ESTAVEIS),
        "local": [item.to_dict() for item in perfil.local],
        "global": [item.to_dict() for item in perfil.globais],
        "padroes": [item.to_dict() for item in ordenados],
        "vedacoes": [item.to_dict() for item in vedacoes],
        "divergencias": [sanitizar_texto_airlock(item) for item in perfil.divergencias],
    }
    canonico = json.dumps(corpo, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    envelope = {
        "schema_version": SCHEMA_VERSION,
        "origem": perfil.origem,
        "hash_referencia": hashlib.sha256(canonico.encode("utf-8")).hexdigest(),
        "timestamp_iso_local": perfil.timestamp_iso_local,
        "status": "CONSELHO_PERFIL_DECISOR",
    }
    return {**envelope, **corpo}


def preparar_perfil_para_prompt(perfil: PerfilDecisor) -> str:
    """Versão injetada em prompts: sanitizada pelo Airlock no ponto de uso."""
    markdown = renderizar_perfil_markdown(perfil)
    return sanitizar_texto_airlock(markdown)


def gravar_perfil_decisor(
    perfil: PerfilDecisor,
    caminho: Union[str, Path],
) -> Path:
    """Persiste perfil sanitizado pelo Airlock em ponto de escrita atômico."""
    dados = perfil_para_json(perfil)
    payload = json.dumps(dados, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    return escrever_texto_atomico(Path(caminho), sanitizar_texto_airlock(payload))


def gravar_perfil_markdown(
    perfil: PerfilDecisor,
    caminho: Union[str, Path],
) -> Path:
    return escrever_texto_atomico(
        Path(caminho),
        preparar_perfil_para_prompt(perfil),
    )
