"""Visão consolidada read-only das Fases 0 a 5, artefatos e telemetria."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional, Sequence, Union

from . import packs as _mod_packs
from .airlock import sanitizar_texto_airlock
from .caminhos import CICLOS_DIR, timestamp_iso_local
from .ciclos_manifesto import NOME_CADERNO
from .config import ConfigProjeto, carregar_config
from .diretriz import (
    CAMINHO_DIRETRIZ_ATIVA,
    carregar_diretriz_ativa,
    extrair_ids_diretriz,
)
from .executar import caminho_plano_padrao, parse_etapas_plano
from .runner import (
    caminho_telemetria,
    contar_chamadas_telemetria,
    custo_medio_por_etapa,
)

PackCarregado = _mod_packs.PackCarregado
carregar_pack = _mod_packs.carregar_pack

SCHEMA_VERSION = 1
ORIGEM_STATUS = "bora.core.status:coletar_status"
CODIGO_BLOQUEIO = 2

_RE_STATUS_GATE = re.compile(r"STATUS_GATE\s*:\s*([A-Za-zÇÃ]+)", re.IGNORECASE)
_RE_SELO = re.compile(r"\bSTATUS_[A-Z0-9_]+\b")
_RE_RRS = re.compile(r"\bRRS-\d{3}\b")
_RE_DLB = re.compile(r"\bDLB-\d{3}\b")
_RE_TITULO_ENTRADA = re.compile(r"^###\s+", re.MULTILINE)


@dataclass(frozen=True)
class ResultadoStatus:
    ok: bool
    status: str
    codigo: int
    ciclo: str
    texto: str
    dados: dict[str, Any]
    timestamp_iso_local: str = ""

    def __bool__(self) -> bool:
        return self.ok

    def __int__(self) -> int:
        return self.codigo

    def __getitem__(self, chave: str) -> Any:
        return self.to_dict()[chave]

    def get(self, chave: str, padrao: Any = None) -> Any:
        return self.to_dict().get(chave, padrao)

    def to_dict(self) -> dict[str, Any]:
        corpo = {
            "ok": self.ok,
            "codigo": self.codigo,
            "ciclo": self.ciclo,
            "dados": dict(self.dados),
            "texto": self.texto,
        }
        canonico = json.dumps(corpo, ensure_ascii=False, sort_keys=True, default=str)
        envelope = {
            "schema_version": SCHEMA_VERSION,
            "origem": ORIGEM_STATUS,
            "hash_referencia": hashlib.sha256(canonico.encode("utf-8")).hexdigest(),
            "timestamp_iso_local": self.timestamp_iso_local,
            "status": self.status,
        }
        return {**envelope, **corpo}


def _nome_ciclo(ciclo: Union[int, str]) -> str:
    if isinstance(ciclo, int):
        return f"{ciclo:02d}"
    return str(ciclo)


def _ler_texto(caminho: Path) -> str:
    try:
        return (
            caminho.read_text(encoding="utf-8", errors="replace")
            if caminho.is_file()
            else ""
        )
    except OSError:
        return ""


def _primeiro_existente(candidatos: Sequence[Path]) -> Optional[Path]:
    return next((caminho for caminho in candidatos if caminho.is_file()), None)


def _localizar_diretriz(raiz: Path, ciclo_txt: str) -> Optional[Path]:
    return _primeiro_existente(
        [
            raiz / CAMINHO_DIRETRIZ_ATIVA,
            raiz / "docs" / "auditoria" / "_diretriz_ativa.md",
            raiz / "docs" / "diretrizes" / f"diretriz-ciclo-{ciclo_txt}.md",
        ]
    )


def _localizar_pacote(raiz: Path, ciclo_txt: str) -> Optional[Path]:
    consolidado = raiz / "docs" / "auditoria" / "consolidado"
    return _primeiro_existente(
        [
            consolidado / f"pacote-auditoria-ciclo-{ciclo_txt}.md",
            consolidado / "dossie-consolidado.md",
        ]
    )


def _localizar_deliberacao(raiz: Path, ciclo_txt: str) -> Optional[Path]:
    return _primeiro_existente(
        [
            raiz / CICLOS_DIR / f"ciclo-{ciclo_txt}" / "deliberacao.md",
            raiz
            / "docs"
            / "auditoria"
            / "consolidado"
            / f"deliberacao-ciclo-{ciclo_txt}.md",
        ]
    )


def _localizar_pauta(raiz: Path, ciclo_txt: str) -> Optional[Path]:
    return _primeiro_existente(
        [
            raiz / CICLOS_DIR / f"ciclo-{ciclo_txt}" / f"pauta-ciclo-{ciclo_txt}.md",
        ]
    )


def _localizar_gate(raiz: Path, ciclo_txt: str) -> Optional[Path]:
    return _primeiro_existente(
        [
            raiz / CICLOS_DIR / f"ciclo-{ciclo_txt}" / "gate.md",
            raiz
            / "docs"
            / "auditoria"
            / "consolidado"
            / f"gate-ciclo-{ciclo_txt}.md",
        ]
    )


def _localizar_fatos(raiz: Path, ciclo_txt: str) -> Optional[Path]:
    return _primeiro_existente(
        [
            raiz
            / CICLOS_DIR
            / f"ciclo-{ciclo_txt}"
            / f"fatos-confirmados-ciclo-{ciclo_txt}.md",
            raiz
            / "docs"
            / "auditoria"
            / "consolidado"
            / f"fatos-confirmados-ciclo-{ciclo_txt}.md",
        ]
    )


def _coletar_tokens(
    raiz: Path, ciclo_txt: str, padrao: re.Pattern[str]
) -> tuple[str, ...]:
    diretorios = [
        raiz / CICLOS_DIR / f"ciclo-{ciclo_txt}",
        raiz / "docs" / "auditoria" / "consolidado",
    ]
    encontrados: list[str] = []
    for base in diretorios:
        if not base.is_dir() or base.is_symlink():
            continue
        for caminho in sorted(base.glob("*.md")):
            if caminho.is_symlink() or not caminho.is_file():
                continue
            for token in padrao.findall(_ler_texto(caminho)):
                if token not in encontrados:
                    encontrados.append(token)
    return tuple(encontrados)


def _coletar_selos(raiz: Path, ciclo_txt: str, gate_texto: str) -> tuple[str, ...]:
    selos: list[str] = []
    for token in _coletar_tokens(raiz, ciclo_txt, _RE_SELO):
        if token not in selos:
            selos.append(token)
    for token in _RE_SELO.findall(gate_texto):
        if token not in selos:
            selos.append(token)
    return tuple(selos)


def _ciclos_duraveis(raiz: Path) -> tuple[dict[str, str], ...]:
    base = raiz / CICLOS_DIR
    if not base.is_dir() or base.is_symlink():
        return ()
    itens: list[dict[str, str]] = []
    for diretorio in sorted(base.iterdir(), key=lambda item: item.name):
        if not diretorio.is_dir() or diretorio.is_symlink():
            continue
        if not diretorio.name.startswith("ciclo-"):
            continue
        manifesto = diretorio / "manifesto.md"
        status = "sem_manifesto"
        if manifesto.is_file():
            texto = _ler_texto(manifesto)
            casou = re.search(r"\*\*Status:\*\*\s*(.+)", texto)
            status = casou.group(1).strip() if casou else "presente"
        itens.append(
            {
                "ciclo": diretorio.name,
                "manifesto": "sim" if manifesto.is_file() else "nao",
                "status": status,
            }
        )
    return tuple(itens)


def coletar_status(
    projeto: Union[str, Path] = ".",
    ciclo: Union[int, str] = "01",
    *,
    config: Optional[ConfigProjeto] = None,
    pack: Optional[PackCarregado] = None,
    pack_nome: Optional[str] = None,
) -> ResultadoStatus:
    """Coleta visão consolidada das Fases 0 a 5 sem escrever em disco."""
    raiz = Path(projeto).resolve()
    ciclo_txt = _nome_ciclo(ciclo)
    timestamp = timestamp_iso_local()
    cfg = config if config is not None else carregar_config(raiz)
    nome_pack = str(pack_nome or cfg.dominio.pack or "").strip()
    pack_eff = pack
    if pack_eff is None and nome_pack:
        pack_eff = carregar_pack(nome_pack, raiz, cfg)
    cerimonia = str(
        cfg.dominio.cerimonia
        or getattr(pack_eff, "cerimonia_padrao", "")
        or "enxuto"
    )

    caminho_diretriz = _localizar_diretriz(raiz, ciclo_txt)
    diretriz_ids: tuple[str, ...] = ()
    diretriz_hash = ""
    if caminho_diretriz is not None:
        ativa = carregar_diretriz_ativa(raiz, caminho=caminho_diretriz)
        if ativa is not None:
            diretriz_ids = ativa.ids
            diretriz_hash = ativa.hash_declarado or ativa.hash_calculado
        else:
            diretriz_ids = extrair_ids_diretriz(_ler_texto(caminho_diretriz))

    pacote = _localizar_pacote(raiz, ciclo_txt)
    deliberacao = _localizar_deliberacao(raiz, ciclo_txt)
    pauta = _localizar_pauta(raiz, ciclo_txt)
    plano_path = caminho_plano_padrao(raiz, ciclo_txt)
    plano_texto = _ler_texto(plano_path)
    etapas = parse_etapas_plano(plano_texto) if plano_texto.strip() else ()
    gate_path = _localizar_gate(raiz, ciclo_txt)
    gate_texto = _ler_texto(gate_path) if gate_path is not None else ""
    casou_gate = _RE_STATUS_GATE.search(gate_texto)
    gate_status = (
        casou_gate.group(1).upper() if casou_gate else "AUSENTE"
    )
    gate_ok = gate_status == "APROVADO"
    if gate_ok:
        gate_label = "[OK]"
    elif gate_status in ("BLOQUEADO", "REPROVADO", "REJEITADO"):
        gate_label = "[BLOQUEADO]"
    else:
        gate_label = "[PENDENTE]"

    fatos_path = _localizar_fatos(raiz, ciclo_txt)
    fatos_texto = _ler_texto(fatos_path) if fatos_path is not None else ""
    fatos_total = len(_RE_TITULO_ENTRADA.findall(fatos_texto))

    caminho_tel = caminho_telemetria(raiz, ciclo_txt)
    chamadas = contar_chamadas_telemetria(caminho_tel)
    media_tokens = round(custo_medio_por_etapa(caminho_tel))
    etapas_concluidas = sum(1 for item in etapas if item.concluida)
    etapas_total = len(etapas)

    signoff = _primeiro_existente(
        [
            raiz / CICLOS_DIR / f"ciclo-{ciclo_txt}" / f"signoff-ciclo-{ciclo_txt}.md",
        ]
    )
    caderno = raiz / CICLOS_DIR / f"ciclo-{ciclo_txt}" / NOME_CADERNO.format(
        ciclo=ciclo_txt
    )
    caderno_existe = caderno.is_file()

    fases: dict[str, dict[str, Any]] = {
        "0": {
            "status": "OK" if caminho_diretriz is not None else "PENDENTE",
            "detalhe": (
                str(caminho_diretriz.relative_to(raiz))
                if caminho_diretriz is not None
                else "diretriz ativa ausente"
            ),
        },
        "1": {
            "status": "OK" if pacote is not None else "PENDENTE",
            "detalhe": (
                str(pacote.relative_to(raiz))
                if pacote is not None
                else "pacote de auditoria ausente"
            ),
        },
        "2": {
            "status": (
                "OK"
                if deliberacao is not None or pauta is not None
                else "PENDENTE"
            ),
            "detalhe": (
                str(
                    (deliberacao or pauta).relative_to(raiz)
                )
                if (deliberacao or pauta) is not None
                else "deliberação/pauta ausente"
            ),
        },
        "3": {
            "status": (
                "OK"
                if plano_texto.strip() and gate_ok
                else ("EM_ANDAMENTO" if plano_texto.strip() else "PENDENTE")
            ),
            "detalhe": (
                f"plano={'sim' if plano_texto.strip() else 'nao'}; "
                f"gate={gate_status}"
            ),
        },
        "4": {
            "status": (
                "OK"
                if (etapas_total and etapas_concluidas == etapas_total)
                else (
                    "EM_ANDAMENTO"
                    if etapas_concluidas > 0 or chamadas > 0
                    else "PENDENTE"
                )
            ),
            "detalhe": (
                f"etapas={etapas_concluidas}/{etapas_total}; "
                f"chamadas={chamadas}"
            ),
        },
        "5": {
            "status": (
                "OK" if signoff is not None or caderno_existe else "PENDENTE"
            ),
            "detalhe": (
                f"signoff={'sim' if signoff is not None else 'nao'}; "
                f"caderno={'sim' if caderno_existe else 'nao'}"
            ),
        },
    }

    selos = _coletar_selos(raiz, ciclo_txt, gate_texto)
    rrs = _coletar_tokens(raiz, ciclo_txt, _RE_RRS)
    dlb = _coletar_tokens(raiz, ciclo_txt, _RE_DLB)
    ciclos = _ciclos_duraveis(raiz)

    dados: dict[str, Any] = {
        "ciclo": ciclo_txt,
        "pack": nome_pack or "(nenhum)",
        "pack_valido": bool(pack_eff.ok) if pack_eff is not None else None,
        "pack_erro": pack_eff.erro if pack_eff is not None and not pack_eff.ok else None,
        "cerimonia": cerimonia,
        "config_erro": cfg.erro_critico,
        "fases": fases,
        "diretriz": {
            "caminho": str(caminho_diretriz.relative_to(raiz))
            if caminho_diretriz is not None
            else None,
            "ids": list(diretriz_ids),
            "hash": diretriz_hash,
        },
        "fatos_rodada0": {
            "caminho": str(fatos_path.relative_to(raiz))
            if fatos_path is not None
            else None,
            "total": fatos_total,
        },
        "gate": {"status": gate_status, "ok": gate_ok, "caminho": str(gate_path.relative_to(raiz)) if gate_path else None},
        "etapas": [item.to_dict() for item in etapas],
        "selos": list(selos),
        "rrs": list(rrs),
        "dlb": list(dlb),
        "telemetria": {
            "caminho": str(caminho_tel.relative_to(raiz)) if caminho_tel.exists() else None,
            "chamadas": chamadas,
            "tokens_medio_etapa": media_tokens,
        },
        "ciclos_duraveis": list(ciclos),
    }

    linhas = [
        f"# STATUS BORA — CICLO {ciclo_txt}",
        "",
        f"- **Pack ativo:** {nome_pack or '(nenhum)'}"
        + (
            " [OK]"
            if pack_eff is not None and pack_eff.ok
            else (" [BLOQUEADO]" if pack_eff is not None else " [INFO]")
        ),
        f"- **Cerimônia:** {cerimonia}",
    ]
    if cfg.erro_critico:
        linhas.append(f"- **Configuração:** [BLOQUEADO] {cfg.erro_critico}")
    if pack_eff is not None and not pack_eff.ok and pack_eff.erro:
        linhas.append(f"- **Pack:** [BLOQUEADO] {pack_eff.erro}")
    linhas.extend(["", "## Fases 0 a 5", ""])
    for numero in ("0", "1", "2", "3", "4", "5"):
        info = fases[numero]
        linhas.append(
            f"- **Fase {numero}:** [{info['status']}] {info['detalhe']}"
        )
    linhas.extend(
        [
            "",
            "## Diretriz",
            "",
            f"- **Caminho:** {dados['diretriz']['caminho'] or 'ausente'}",
            "- **IDs:** "
            + (", ".join(diretriz_ids) if diretriz_ids else "nenhum"),
            f"- **DIRETRIZ_HASH:** {diretriz_hash or 'ausente'}",
            "",
            "## Rodada 0",
            "",
            f"- **Fatos confirmados:** {fatos_total}",
            f"- **Caminho:** {dados['fatos_rodada0']['caminho'] or 'ausente'}",
            "",
            f"## Gate: {gate_label} ({gate_status})",
            "",
            "## Etapas",
            "",
            f"- **Total:** {etapas_total}",
            f"- **Concluídas:** {etapas_concluidas}",
        ]
    )
    for etapa in etapas:
        marca = "x" if etapa.concluida else " "
        linhas.append(f"- [{marca}] {etapa.id} — {etapa.titulo} ({etapa.status_texto})")
    linhas.extend(
        [
            "",
            "## Selos",
            "",
            "- " + (", ".join(selos) if selos else "nenhum"),
            "",
            "## RRS / DLB",
            "",
            "- **RRS:** " + (", ".join(rrs) if rrs else "nenhum"),
            "- **DLB:** " + (", ".join(dlb) if dlb else "nenhum"),
            "",
            "## Telemetria",
            "",
            f"- **Chamadas:** {chamadas}",
            f"- **Custo por etapa:** ~{media_tokens} tok/etapa",
            f"- **Arquivo:** {dados['telemetria']['caminho'] or 'ausente'}",
            "",
            "## Ciclos Duráveis",
            "",
        ]
    )
    if ciclos:
        for item in ciclos:
            linhas.append(
                f"- {item['ciclo']} — manifesto={item['manifesto']} ({item['status']})"
            )
    else:
        linhas.append("- nenhum")
    texto = sanitizar_texto_airlock("\n".join(linhas) + "\n")
    return ResultadoStatus(
        ok=True,
        status="OK",
        codigo=0,
        ciclo=ciclo_txt,
        texto=texto,
        dados=dados,
        timestamp_iso_local=timestamp,
    )


def criar_parser_status() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="bora status")
    parser.add_argument("--projeto", default=".")
    parser.add_argument("--ciclo", default="01")
    parser.add_argument("--pack", default=None)
    parser.add_argument("--json", action="store_true")
    return parser


def cmd_status(args: Any, *, saida=None) -> int:
    resultado = coletar_status(
        getattr(args, "projeto", "."),
        getattr(args, "ciclo", "01"),
        pack_nome=getattr(args, "pack", None),
    )
    if bool(getattr(args, "json", False)):
        texto = (
            json.dumps(resultado.to_dict(), ensure_ascii=False, sort_keys=True)
            + "\n"
        )
    else:
        texto = resultado.texto
    destino = saida if saida is not None else sys.stdout
    destino.write(texto)
    return resultado.codigo


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = criar_parser_status()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        codigo = exc.code
        if isinstance(codigo, int) and codigo != 0:
            return 1
        raise
    return cmd_status(args)


if __name__ == "__main__":
    sys.exit(main())
