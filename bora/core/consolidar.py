"""Fase 2 (parte 1): índice determinístico do pack e consolidação em naturezas."""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional, Sequence, Union

from . import packs as _mod_packs
from .airlock import ErroAirlockResidual, sanitizar_texto_airlock, verificar_residual_airlock
from .caminhos import escrever_texto_atomico, timestamp_iso_local
from .config import ConfigProjeto, carregar_config
from .diretriz import (
    carregar_diretriz_ativa,
    escopo_e_estrito,
    extrair_ids_diretriz,
)
from .pauta import NATUREZAS

SCHEMA_VERSION = 1
ORIGEM_INDICE = "bora.core.consolidar:gerar_indice_pack"
ORIGEM_CONSOLIDACAO = "bora.core.consolidar:consolidar_achados"
CODIGO_BLOQUEIO = 2

PackCarregado = _mod_packs.PackCarregado
carregar_pack = _mod_packs.carregar_pack

_RE_DIR = re.compile(r"\bDIR-\d{3}\b")


def _nome_ciclo(ciclo: Union[int, str]) -> str:
    if isinstance(ciclo, int):
        return f"{ciclo:02d}"
    return str(ciclo)


def _sha256_texto(texto: str) -> str:
    return hashlib.sha256(texto.encode("utf-8")).hexdigest()


def _sem_acentos(texto: str) -> str:
    return (
        unicodedata.normalize("NFKD", str(texto or ""))
        .encode("ascii", "ignore")
        .decode("ascii")
        .lower()
    )


def _normalizar_lista(valor: Any) -> list[str]:
    if valor is None:
        return []
    if isinstance(valor, str):
        return [valor]
    if isinstance(valor, (list, tuple, set, frozenset)):
        return [str(item) for item in valor]
    return [str(valor)]


def _campo_lente(lente: Mapping[str, Any], *nomes: str) -> str:
    for nome in nomes:
        valor = lente.get(nome)
        if isinstance(valor, str) and valor.strip():
            return valor.strip()
    return ""


def _linha_tabela(celulas: Sequence[Any]) -> str:
    return "| " + " | ".join(
        str(celula).replace("|", "/").replace("\n", " ").strip() for celula in celulas
    ) + " |"


def gerar_indice_pack(pack: PackCarregado) -> str:
    """Gera índice determinístico derivado exclusivamente do pack carregado."""
    linhas: list[str] = [
        f"# ÍNDICE DETERMINÍSTICO DO PACK — {getattr(pack, 'nome', '')}",
        "",
        f"- **Versão:** {getattr(pack, 'versao', '')}",
        f"- **Hash do manifesto:** {getattr(pack, 'hash_referencia', '')}",
        f"- **Cerimônia padrão:** {getattr(pack, 'cerimonia_padrao', '')}",
        f"- **Padrão de evidência:** {getattr(pack, 'padrao_evidencia', '')}",
        f"- **Sujeitos EARS:** {', '.join(getattr(pack, 'sujeitos_ears', ()) or ())}",
        "",
        "## Lentes",
        "",
        "| Sigla | Título | Placeholders |",
        "|---|---|---|",
    ]
    lentes = sorted(
        getattr(pack, "lentes", ()) or (),
        key=lambda item: (
            _campo_lente(item, "sigla", "codigo", "id", "nome", "titulo")
        ),
    )
    for indice, lente in enumerate(lentes):
        sigla = _campo_lente(lente, "sigla", "codigo", "id") or f"LENTE-{indice + 1:03d}"
        titulo = _campo_lente(lente, "titulo", "nome", "descricao")
        placeholders = ", ".join(
            sorted(str(item) for item in (lente.get("placeholders") or ()))
        ) or "(nenhum)"
        linhas.append(_linha_tabela([sigla, titulo, placeholders]))
    linhas.extend(["", "## Placeholders", ""])
    placeholders_pack = sorted(str(item) for item in (getattr(pack, "placeholders", ()) or ()))
    if placeholders_pack:
        linhas.extend(f"- `{item}`" for item in placeholders_pack)
    else:
        linhas.append("- (nenhum)")
    linhas.extend(["", "## Skills (Progressive Disclosure)", ""])
    skills = sorted(
        getattr(pack, "skills", ()) or (),
        key=lambda item: str(getattr(item, "nome", "") or getattr(item, "name", "")),
    )
    if skills:
        linhas.append("| Nome | Descrição |")
        linhas.append("|---|---|")
        for skill in skills:
            linhas.append(
                _linha_tabela(
                    [
                        getattr(skill, "nome", "") or getattr(skill, "name", ""),
                        getattr(skill, "descricao", "")
                        or getattr(skill, "description", ""),
                    ]
                )
            )
    else:
        linhas.append("- (nenhuma)")
    linhas.extend(["", "## Papéis", ""])
    for rotulo, campo in (("Revisores", "revisores"), ("Verificadores", "verificadores")):
        linhas.extend([f"### {rotulo}", ""])
        itens = getattr(pack, campo, ()) or ()
        if itens:
            for item in sorted(
                itens,
                key=lambda valor: str(
                    valor.get("nome") or valor.get("id") or valor.get("prompt") or ""
                ),
            ):
                nome = item.get("nome") or item.get("id") or item.get("prompt") or ""
                prompt = item.get("prompt") or ""
                linhas.append(f"- {nome}: {prompt}".rstrip(": "))
        else:
            linhas.append("- (nenhum)")
        linhas.append("")
    linhas.extend(["## Sensores e Guardas", ""])
    for rotulo, campo in (("Sensores", "sensores"), ("Guardas Custom", "guardas_custom")):
        itens = getattr(pack, campo, ()) or ()
        linhas.append(f"### {rotulo}")
        linhas.append("")
        if itens:
            for item in sorted(
                itens,
                key=lambda valor: str(valor.get("nome") or valor.get("script") or ""),
            ):
                linhas.append(
                    f"- {item.get('nome', '')}: script={item.get('script', '')}; "
                    f"modo={item.get('modo', 'consultivo')}"
                )
        else:
            linhas.append("- (nenhum)")
        linhas.append("")
    linhas.extend(["## Produção e Verificação", ""])
    linhas.append(
        "- **Extensões de produção:** "
        + (", ".join(sorted(getattr(pack, "extensoes_producao", ()) or ())) or "(nenhuma)")
    )
    linhas.append(
        "- **Diretórios de produção:** "
        + (", ".join(sorted(getattr(pack, "diretorios_producao", ()) or ())) or "(nenhum)")
    )
    linhas.append(
        "- **Extensões de verificação:** "
        + (", ".join(sorted(getattr(pack, "extensoes_verificacao", ()) or ())) or "(nenhuma)")
    )
    linhas.append(
        "- **Diretórios de verificação:** "
        + (", ".join(sorted(getattr(pack, "diretorios_verificacao", ()) or ())) or "(nenhum)")
    )
    return "\n".join(linhas).rstrip() + "\n"


def classificar_natureza(item: Any) -> str:
    """Classifica deterministicamente um achado nas quatro naturezas."""
    if isinstance(item, Mapping):
        explicita = item.get("natureza")
        if isinstance(explicita, str):
            normalizada = explicita.strip().upper()
            if normalizada in NATUREZAS:
                return normalizada
        texto = " ".join(
            str(item.get(chave) or "")
            for chave in ("titulo", "texto", "descricao", "achado", "mensagem", "regra")
        )
    else:
        texto = str(item or "")
    base = _sem_acentos(texto)
    if str(texto or "").strip().upper() in NATUREZAS:
        return str(texto).strip().upper()
    if "unanim" in base or (
        "correcao" in base and ("tecnica" in base or "unanimidade" in base)
    ):
        return "CORRECAO_TECNICA_UNANIME"
    if re.search(
        r"\b(?:incerteza|ilegivel|fatos?|confirmar|confirmacao|duvida factual|dado ausente|rodada 0)\b",
        base,
    ):
        return "INCERTEZA_FACTUAL"
    if any(
        termo in base
        for termo in (
            "diretriz tecnica",
            "tecnica recomendada",
            "recomenda",
            "implementar",
            "refator",
            "arquitetura",
        )
    ):
        return "DIRETRIZ_TECNICA_RECOMENDADA"
    return "DELIBERACAO_POLITICA_NEGOCIO"


def _ids_diretriz_item(item: Any) -> tuple[str, ...]:
    ids: list[str] = []
    if isinstance(item, Mapping):
        for chave in ("dir_ids", "dirs", "diretriz", "diretrizes", "dir"):
            valor = item.get(chave)
            for entrada in _normalizar_lista(valor):
                ids.extend(_RE_DIR.findall(entrada))
        texto = " ".join(
            str(item.get(chave) or "")
            for chave in ("titulo", "texto", "descricao", "achado", "mensagem")
        )
        ids.extend(_RE_DIR.findall(texto))
    else:
        ids.extend(_RE_DIR.findall(str(item or "")))
    return tuple(dict.fromkeys(ids))


@dataclass(frozen=True)
class ItemConsolidado:
    """Achado consolidado em uma das quatro naturezas."""

    id: str
    natureza: str
    titulo: str
    texto: str
    dir_ids: tuple[str, ...] = ()
    evidencia: str = ""
    origem: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "natureza": self.natureza,
            "titulo": self.titulo,
            "texto": self.texto,
            "dir_ids": list(self.dir_ids),
            "evidencia": self.evidencia,
            "origem": self.origem,
        }


@dataclass(frozen=True)
class ResultadoConsolidacao:
    """Resultado da consolidação determinística."""

    ok: bool
    codigo: int
    status: str
    indice: str = ""
    texto: str = ""
    caminho: Optional[Path] = None
    itens: tuple[ItemConsolidado, ...] = ()
    grupos: Mapping[str, tuple[ItemConsolidado, ...]] = field(default_factory=dict)
    descartados_escopo: tuple[dict[str, str], ...] = ()
    erros: tuple[str, ...] = ()
    escopo: str = "estrito"
    timestamp_iso_local: str = ""

    def __bool__(self) -> bool:
        return self.ok

    def __int__(self) -> int:
        return self.codigo

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "origem": ORIGEM_CONSOLIDACAO,
            "ok": self.ok,
            "codigo": self.codigo,
            "status": self.status,
            "caminho": str(self.caminho) if self.caminho else None,
            "escopo": self.escopo,
            "itens": [item.to_dict() for item in self.itens],
            "grupos": {
                natureza: [item.to_dict() for item in itens]
                for natureza, itens in self.grupos.items()
            },
            "descartados_escopo": list(self.descartados_escopo),
            "erros": list(self.erros),
            "timestamp_iso_local": self.timestamp_iso_local,
        }


def _normalizar_item(
    item: Any, indice: int, *, dir_ids: tuple[str, ...] | None = None
) -> ItemConsolidado:
    if isinstance(item, ItemConsolidado):
        return item
    if isinstance(item, Mapping):
        identificador = str(
            item.get("id") or item.get("identificador") or ""
        ).strip() or f"ACH-{indice + 1:03d}"
        titulo = str(item.get("titulo") or item.get("nome") or identificador).strip()
        texto = str(
            item.get("texto")
            or item.get("descricao")
            or item.get("achado")
            or item.get("mensagem")
            or ""
        ).strip()
        evidencia = str(item.get("evidencia") or item.get("referencia") or "").strip()
        origem = str(item.get("origem") or "").strip()
        ids = dir_ids if dir_ids is not None else _ids_diretriz_item(item)
        return ItemConsolidado(
            id=identificador,
            natureza=classificar_natureza(item),
            titulo=titulo,
            texto=texto,
            dir_ids=tuple(ids),
            evidencia=evidencia,
            origem=origem,
        )
    texto = str(item or "").strip()
    return ItemConsolidado(
        id=f"ACH-{indice + 1:03d}",
        natureza=classificar_natureza(item),
        titulo=texto[:80],
        texto=texto,
        dir_ids=tuple(dir_ids or _ids_diretriz_item(item)),
    )


def _resolver_ids_diretriz(
    projeto: Union[str, Path],
    diretriz_texto: Optional[str],
) -> tuple[str, ...]:
    if diretriz_texto is not None:
        ids = extrair_ids_diretriz(diretriz_texto)
        if ids:
            return ids
    ativa = carregar_diretriz_ativa(projeto)
    if ativa is not None and ativa.ids:
        return tuple(ativa.ids)
    return ()


def consolidar_achados(
    pack: PackCarregado,
    achados: Sequence[Any],
    *,
    projeto: Union[str, Path] = ".",
    ciclo: Union[int, str] = "01",
    config: Optional[ConfigProjeto] = None,
    diretriz_texto: Optional[str] = None,
    escopo: Optional[str] = None,
    caminho: Optional[Union[str, Path]] = None,
    escrever: bool = True,
) -> ResultadoConsolidacao:
    """Consolida achados em 4 naturezas respeitando o escopo estrito da diretriz."""
    timestamp = timestamp_iso_local()
    cfg = config if config is not None else carregar_config(projeto)
    if cfg.erro_critico:
        return ResultadoConsolidacao(
            ok=False,
            codigo=CODIGO_BLOQUEIO,
            status="BLOQUEADO",
            erros=(f"configuração inválida: {cfg.erro_critico}",),
            timestamp_iso_local=timestamp,
        )
    indice = gerar_indice_pack(pack)
    modo_escopo = (
        str(escopo).strip().lower()
        if escopo is not None
        else ("estrito" if escopo_e_estrito() else "amplo")
    )
    if modo_escopo not in ("estrito", "amplo"):
        return ResultadoConsolidacao(
            ok=False,
            codigo=1,
            status="ERRO_USO",
            erros=(f"escopo inválido: {escopo}",),
            timestamp_iso_local=timestamp,
        )
    ids_diretriz = _resolver_ids_diretriz(projeto, diretriz_texto)
    itens: list[ItemConsolidado] = []
    descartados: list[dict[str, str]] = []
    for indice_item, bruto in enumerate(achados or ()):
        normalizado = _normalizar_item(bruto, indice_item)
        if modo_escopo == "estrito":
            if not normalizado.dir_ids or (
                ids_diretriz and not set(normalizado.dir_ids).intersection(ids_diretriz)
            ):
                descartados.append(
                    {
                        "id": normalizado.id,
                        "motivo": "FORA_ESCOPO_DIRETRIZ",
                        "dirs": ", ".join(normalizado.dir_ids) or "(nenhum)",
                    }
                )
                continue
            if ids_diretriz and set(normalizado.dir_ids).difference(ids_diretriz):
                normalizado = ItemConsolidado(
                    id=normalizado.id,
                    natureza=normalizado.natureza,
                    titulo=normalizado.titulo,
                    texto=normalizado.texto,
                    dir_ids=tuple(
                        item
                        for item in normalizado.dir_ids
                        if item in ids_diretriz
                    ),
                    evidencia=normalizado.evidencia,
                    origem=normalizado.origem,
                )
        itens.append(normalizado)

    grupos: dict[str, list[ItemConsolidado]] = {n: [] for n in NATUREZAS}
    for item in itens:
        grupos[item.natureza].append(item)

    linhas: list[str] = [
        f"# CONSOLIDAÇÃO DE ACHADOS — CICLO {_nome_ciclo(ciclo)}",
        "",
        f"- **Escopo da diretriz:** {modo_escopo}",
        f"- **DIRs ativas:** {', '.join(ids_diretriz) or '(nenhuma declarada)'}",
        f"- **Itens consolidados:** {len(itens)}",
        f"- **Itens descartados por escopo:** {len(descartados)}",
        "",
        "## Índice Determinístico do Pack",
        "",
        indice.strip(),
        "",
    ]
    for natureza in NATUREZAS:
        linhas.extend([f"## {natureza}", ""])
        if not grupos[natureza]:
            linhas.append("- (nenhum achado)")
            linhas.append("")
            continue
        for item in grupos[natureza]:
            cabecalho = f"### {item.id} — {item.titulo}"
            linhas.append(cabecalho)
            linhas.append("")
            linhas.append(f"- **Natureza:** {item.natureza}")
            if item.dir_ids:
                linhas.append(f"- **Diretrizes:** {', '.join(item.dir_ids)}")
            if item.evidencia:
                linhas.append(f"- **Evidência:** {item.evidencia}")
            if item.origem:
                linhas.append(f"- **Origem:** {item.origem}")
            linhas.append(f"- **Achado:** {item.texto}")
            linhas.append("")
    if descartados:
        linhas.extend(["## Descartados por Escopo Estrito", ""])
        for descartado in descartados:
            linhas.append(
                f"- {descartado['id']}: {descartado['motivo']} "
                f"(DIRs: {descartado['dirs']})"
            )
        linhas.append("")
    corpo = "\n".join(linhas).rstrip() + "\n"
    envelope = (
        f"<!-- DTC-001 schema_version={SCHEMA_VERSION}; origem={ORIGEM_CONSOLIDACAO}; "
        f"hash_referencia={_sha256_texto(corpo)}; "
        f"timestamp_iso_local={timestamp}; status=CONSOLIDACAO -->\n"
    )
    completo = envelope + corpo
    try:
        sanitizado = sanitizar_texto_airlock(completo, cfg.airlock)
        verificar_residual_airlock(sanitizado, arquivo="<consolidacao>")
    except ErroAirlockResidual as exc:
        return ResultadoConsolidacao(
            ok=False,
            codigo=exc.codigo,
            status="BLOQUEADO_AIRLOCK",
            indice=indice,
            itens=tuple(itens),
            grupos={k: tuple(v) for k, v in grupos.items()},
            descartados_escopo=tuple(descartados),
            erros=(str(exc),),
            escopo=modo_escopo,
            timestamp_iso_local=timestamp,
        )
    destino: Optional[Path] = None
    if escrever:
        destino = (
            Path(caminho)
            if caminho is not None
            else Path(projeto)
            / "docs"
            / "auditoria"
            / "consolidado"
            / f"consolidacao-ciclo-{_nome_ciclo(ciclo)}.md"
        )
        escrever_texto_atomico(destino, sanitizado)
    return ResultadoConsolidacao(
        ok=True,
        codigo=0,
        status="CONSOLIDADA",
        indice=indice,
        texto=sanitizado,
        caminho=destino,
        itens=tuple(itens),
        grupos={k: tuple(v) for k, v in grupos.items()},
        descartados_escopo=tuple(descartados),
        erros=(),
        escopo=modo_escopo,
        timestamp_iso_local=timestamp,
    )


def criar_parser_consolidar():
    import argparse

    parser = argparse.ArgumentParser(prog="bora consolidar")
    parser.add_argument("--projeto", default=".")
    parser.add_argument("--ciclo", default="01")
    parser.add_argument("--pack", default=None)
    parser.add_argument("--achados", default=None)
    parser.add_argument("--diretriz", default=None)
    parser.add_argument("--saida", default=None)
    return parser


def cmd_consolidar(args: Any, *, saida=None) -> int:
    import sys

    fluxo = saida if saida is not None else sys.stdout
    projeto = getattr(args, "projeto", ".")
    cfg = carregar_config(projeto)
    nome_pack = getattr(args, "pack", None) or cfg.dominio.pack
    pack = carregar_pack(str(nome_pack), projeto, cfg)
    if not pack.ok:
        fluxo.write(
            f"[BLOQUEADO] pack inválido: {pack.erro or 'erro'}\n"
        )
        return CODIGO_BLOQUEIO
    achados: list[Any] = []
    caminho_achados = getattr(args, "achados", None)
    if caminho_achados and Path(caminho_achados).is_file():
        conteudo = Path(caminho_achados).read_text(encoding="utf-8")
        try:
            dados = json.loads(conteudo)
            if isinstance(dados, list):
                achados = dados
            elif isinstance(dados, Mapping) and isinstance(dados.get("achados"), list):
                achados = list(dados["achados"])
        except json.JSONDecodeError:
            achados = [linha for linha in conteudo.splitlines() if linha.strip()]
    diretriz_texto = None
    caminho_diretriz = getattr(args, "diretriz", None)
    if caminho_diretriz and Path(caminho_diretriz).is_file():
        diretriz_texto = Path(caminho_diretriz).read_text(encoding="utf-8")
    resultado = consolidar_achados(
        pack,
        achados,
        projeto=projeto,
        ciclo=getattr(args, "ciclo", "01"),
        config=cfg,
        diretriz_texto=diretriz_texto,
        caminho=getattr(args, "saida", None),
    )
    if resultado.ok:
        fluxo.write(
            f"CONSOLIDACAO: {resultado.caminho} (itens={len(resultado.itens)}, "
            f"descartados={len(resultado.descartados_escopo)})\n"
        )
    else:
        fluxo.write(
            f"[BLOQUEADO] {resultado.erros[0] if resultado.erros else 'falha'}\n"
        )
    return resultado.codigo
