"""Varredura determinística de rastreabilidade normativa (read-only)."""

from __future__ import annotations

import argparse
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence, Union

from . import packs as _mod_packs
from .airlock import (
    ErroAirlockResidual,
    sanitizar_texto_airlock,
    verificar_residual_airlock,
)
from .caminhos import NORMATIVA_PATH, timestamp_iso_local
from .config import ConfigProjeto, carregar_config
from .petreas import parse_blocos_normativa

PackCarregado = _mod_packs.PackCarregado
carregar_pack = _mod_packs.carregar_pack

SCHEMA_VERSION = 1
ORIGEM_RASTREAR = "bora.core.rastrear:rastrear"
CODIGO_USO = 1
CODIGO_BLOQUEIO = 2
LIMITE_BYTES_ARQUIVO = 1024 * 1024  # 1 MiB
_DIRETORIOS_VERIFICACAO_PADRAO = ("docs",)
_EXTENSOES_VERIFICACAO_PADRAO = (".md", ".txt", ".py", ".json", ".csv", ".yaml", ".yml")
_RE_TOKEN_ID = re.compile(r"\b[A-Z]{2,4}-\d{3}\b")


@dataclass(frozen=True)
class ProvaNorma:
    id: str
    petrea: bool
    vigencia: str
    provas: tuple[str, ...] = ()
    status: str = "SEM_PROVA"

    @property
    def tem_prova(self) -> bool:
        return bool(self.provas)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "petrea": self.petrea,
            "vigencia": self.vigencia,
            "provas": list(self.provas),
            "status": self.status,
        }


@dataclass(frozen=True)
class ResultadoRastreamento:
    ok: bool
    status: str
    ciclo: str
    estrito: bool = False
    normas: tuple[ProvaNorma, ...] = ()
    revogadas: tuple[str, ...] = ()
    sem_prova: tuple[str, ...] = ()
    petreas_sem_prova: tuple[str, ...] = ()
    arquivos_varridos: tuple[str, ...] = ()
    relatorio: str = ""
    fis: tuple[str, ...] = ()
    erros: tuple[str, ...] = ()
    diretorios: tuple[str, ...] = ()
    extensoes: tuple[str, ...] = ()
    timestamp_iso_local: str = ""

    @property
    def codigo(self) -> int:
        return 0 if self.ok else CODIGO_BLOQUEIO

    def __bool__(self) -> bool:
        return self.ok

    def __int__(self) -> int:
        return self.codigo

    def __getitem__(self, chave: str) -> Any:
        return self.to_dict()[chave]

    def get(self, chave: str, padrao: Any = None) -> Any:
        return self.to_dict().get(chave, padrao)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "origem": ORIGEM_RASTREAR,
            "ok": self.ok,
            "status": self.status,
            "codigo": self.codigo,
            "ciclo": self.ciclo,
            "estrito": self.estrito,
            "normas": [item.to_dict() for item in self.normas],
            "revogadas": list(self.revogadas),
            "sem_prova": list(self.sem_prova),
            "petreas_sem_prova": list(self.petreas_sem_prova),
            "arquivos_varridos": list(self.arquivos_varridos),
            "relatorio": self.relatorio,
            "fis": list(self.fis),
            "erros": list(self.erros),
            "diretorios": list(self.diretorios),
            "extensoes": list(self.extensoes),
            "timestamp_iso_local": self.timestamp_iso_local,
        }


def _nome_ciclo(ciclo: Union[int, str]) -> str:
    if isinstance(ciclo, int):
        return f"{ciclo:02d}"
    return str(ciclo)


def _sha256_texto(texto: str) -> str:
    import hashlib

    return hashlib.sha256(texto.encode("utf-8")).hexdigest()


def _fis_id(rotulo: str) -> str:
    return f"FIS-{int(_sha256_texto(rotulo)[:8], 16) % 1000:03d}"


def _revogada(vigencia: str) -> bool:
    return "revogad" in str(vigencia or "").lower()


def _diretorios_e_extensoes(
    pack: Optional[PackCarregado], config: ConfigProjeto
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    diretorios: tuple[str, ...] = ()
    extensoes: tuple[str, ...] = ()
    if pack is not None:
        diretorios = tuple(pack.diretorios_verificacao) or tuple(
            pack.diretorios_producao
        )
        extensoes = tuple(pack.extensoes_verificacao) or tuple(
            pack.extensoes_producao
        )
    if not diretorios:
        diretorios = _DIRETORIOS_VERIFICACAO_PADRAO
    if not extensoes:
        extensoes = _EXTENSOES_VERIFICACAO_PADRAO
    return tuple(diretorios), tuple(
        item if item.startswith(".") else "." + item for item in extensoes
    )


def _seguro_relativo(projeto: Path, relativo: str) -> bool:
    bruto = Path(str(relativo))
    if bruto.is_absolute() or any(parte == ".." for parte in bruto.parts):
        return False
    return True


def _varrer_arquivos(
    projeto: Path,
    diretorios: Sequence[str],
    extensoes: Sequence[str],
) -> tuple[tuple[Path, ...], tuple[str, ...]]:
    extensoes_lower = {ext.lower() for ext in extensoes}
    arquivos: list[Path] = []
    avisos: list[str] = []
    normativa = (projeto / NORMATIVA_PATH).resolve()
    for diretorio in diretorios:
        if not _seguro_relativo(projeto, diretorio):
            avisos.append(f"diretório ignorado por inseguro: {diretorio}")
            continue
        base = projeto / diretorio
        if base.is_symlink() or not base.is_dir():
            continue
        for pasta, subpastas, nomes in os.walk(base, followlinks=False):
            pasta_path = Path(pasta)
            subpastas[:] = sorted(
                nome
                for nome in subpastas
                if not (pasta_path / nome).is_symlink()
            )
            for nome in sorted(nomes):
                caminho = pasta_path / nome
                if caminho.is_symlink() or not caminho.is_file():
                    continue
                try:
                    if caminho.resolve() == normativa:
                        continue
                except OSError:
                    continue
                if extensoes_lower and caminho.suffix.lower() not in extensoes_lower:
                    continue
                try:
                    tamanho = caminho.stat().st_size
                except OSError:
                    continue
                if tamanho > LIMITE_BYTES_ARQUIVO:
                    avisos.append(
                        f"arquivo acima de 1 MiB ignorado: {caminho.relative_to(projeto).as_posix()}"
                    )
                    continue
                arquivos.append(caminho)
    return tuple(arquivos), tuple(avisos)


def _provas_do_mapa(
    projeto: Path, identificador: str, mapa: Mapping[str, Any]
) -> tuple[str, ...]:
    if not isinstance(mapa, Mapping) or identificador not in mapa:
        return ()
    bruto = mapa.get(identificador)
    itens = [bruto] if isinstance(bruto, str) else list(bruto or ())
    provas: list[str] = []
    for item in itens:
        texto = str(item).strip()
        if not texto or not _seguro_relativo(projeto, texto):
            continue
        caminho = projeto / texto
        if caminho.is_file() and not caminho.is_symlink():
            provas.append(f"mapa:{Path(texto).as_posix()}")
    return tuple(provas)


def rastrear(
    projeto: Union[str, Path] = ".",
    ciclo: Union[int, str] = "01",
    *,
    config: Optional[ConfigProjeto] = None,
    pack: Optional[PackCarregado] = None,
    pack_nome: Optional[str] = None,
    normativa: Optional[Union[str, Path]] = None,
    estrito: bool = False,
    diretorios: Optional[Sequence[str]] = None,
    extensoes: Optional[Sequence[str]] = None,
) -> ResultadoRastreamento:
    """Varre provas de normas ativas sem seguir symlinks e com limite de 1 MiB."""
    raiz = Path(projeto).resolve()
    ciclo_txt = _nome_ciclo(ciclo)
    cfg = config if config is not None else carregar_config(raiz)
    if cfg.erro_critico:
        achado = _fis_id(f"rastrear-config:{cfg.erro_critico}")
        return ResultadoRastreamento(
            ok=False,
            status="BLOQUEADO_CONFIG",
            ciclo=ciclo_txt,
            estrito=estrito,
            fis=(achado,),
            erros=(f"configuração inválida: {cfg.erro_critico}",),
            timestamp_iso_local=timestamp_iso_local(),
        )
    pack_eff = pack
    if pack_eff is None and (pack_nome or cfg.dominio.pack):
        nome = str(pack_nome or cfg.dominio.pack).strip()
        pack_eff = carregar_pack(nome, raiz, cfg)
        if not pack_eff.ok:
            achado = _fis_id(f"rastrear-pack:{nome}")
            return ResultadoRastreamento(
                ok=False,
                status="BLOQUEADO_PACK",
                ciclo=ciclo_txt,
                estrito=estrito,
                fis=(achado,),
                erros=tuple(pack_eff.erros) or (f"pack inválido: {nome}",),
                timestamp_iso_local=timestamp_iso_local(),
            )
    dirs_pack, exts_pack = _diretorios_e_extensoes(pack_eff, cfg)
    dirs_eff = tuple(diretorios) if diretorios is not None else dirs_pack
    exts_eff = tuple(
        item if str(item).startswith(".") else "." + str(item)
        for item in (extensoes if extensoes is not None else exts_pack)
    )
    caminho_normativa = (
        Path(normativa)
        if normativa is not None
        else raiz / NORMATIVA_PATH
    )
    if not caminho_normativa.is_file():
        achado = _fis_id("rastrear-normativa-ausente")
        return ResultadoRastreamento(
            ok=False,
            status="BLOQUEADO_NORMATIVA",
            ciclo=ciclo_txt,
            estrito=estrito,
            fis=(achado,),
            erros=("NORMATIVA.md ausente",),
            diretorios=dirs_eff,
            extensoes=exts_eff,
            timestamp_iso_local=timestamp_iso_local(),
        )
    texto_normativa = caminho_normativa.read_text(encoding="utf-8", errors="replace")
    blocos = parse_blocos_normativa(texto_normativa)
    ativos = [bloco for bloco in blocos if not _revogada(bloco.vigencia)]
    revogadas = tuple(
        bloco.id for bloco in blocos if _revogada(bloco.vigencia)
    )
    arquivos, avisos = _varrer_arquivos(raiz, dirs_eff, exts_eff)
    mapa = dict(cfg.rastreabilidade.mapa or {})
    provas_por_id: dict[str, list[str]] = {bloco.id: [] for bloco in ativos}
    ids_ativos = set(provas_por_id)
    for arquivo in arquivos:
        try:
            conteudo = arquivo.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        relativo = arquivo.relative_to(raiz).as_posix()
        for numero, linha in enumerate(conteudo.splitlines(), start=1):
            for identificador in _RE_TOKEN_ID.findall(linha):
                if identificador in ids_ativos:
                    registro = f"{relativo}:{numero}"
                    if registro not in provas_por_id[identificador]:
                        provas_por_id[identificador].append(registro)
    normas: list[ProvaNorma] = []
    sem_prova: list[str] = []
    petreas_sem_prova: list[str] = []
    fis: list[str] = []
    for bloco in ativos:
        provas = list(provas_por_id.get(bloco.id, ()))
        provas.extend(_provas_do_mapa(raiz, bloco.id, mapa))
        provas_unicas = tuple(dict.fromkeys(provas))
        status = "PROVA_ENCONTRADA" if provas_unicas else "SEM_PROVA"
        if not provas_unicas:
            sem_prova.append(bloco.id)
            if bloco.petrea:
                petreas_sem_prova.append(bloco.id)
                fis.append(_fis_id(f"rastrear-petrea-sem-prova:{bloco.id}"))
        normas.append(
            ProvaNorma(
                id=bloco.id,
                petrea=bloco.petrea,
                vigencia=bloco.vigencia,
                provas=provas_unicas,
                status=status,
            )
        )
    bloqueado = bool(estrito and petreas_sem_prova)
    status = "BLOQUEADO" if bloqueado else ("ALERTA" if petreas_sem_prova else "OK")
    linhas = [
        f"# Relatório de Rastreabilidade — Ciclo {ciclo_txt}",
        "",
        f"- **Ciclo:** {ciclo_txt}",
        f"- **Modo:** {'estrito' if estrito else 'consultivo'}",
        f"- **Normas ativas:** {len(ativos)}",
        f"- **Normas com prova:** {len(ativos) - len(sem_prova)}",
        f"- **Normas sem prova:** {len(sem_prova)}",
        f"- **Cláusulas pétreas sem prova:** {len(petreas_sem_prova)}",
        f"- **Normas revogadas ignoradas:** {len(revogadas)}",
        "",
        "## Normas Ativas",
        "",
        "| ID | Pétrea | Vigência | Status | Provas |",
        "| --- | --- | --- | --- | --- |",
    ]
    for norma in normas:
        provas_txt = ", ".join(norma.provas[:5]) if norma.provas else "-"
        linhas.append(
            "| "
            + " | ".join(
                [
                    norma.id,
                    "sim" if norma.petrea else "nao",
                    str(norma.vigencia or "-").replace("|", "/"),
                    norma.status,
                    provas_txt.replace("|", "/"),
                ]
            )
            + " |"
        )
    if petreas_sem_prova:
        linhas.extend(
            [
                "",
                "## Cláusulas Pétreas sem Prova",
                "",
                *[f"- {identificador}" for identificador in petreas_sem_prova],
            ]
        )
    bruto = "\n".join(linhas) + "\n"
    try:
        relatorio = sanitizar_texto_airlock(bruto)
        verificar_residual_airlock(relatorio, arquivo="relatorio-rastreabilidade")
    except ErroAirlockResidual as exc:
        return ResultadoRastreamento(
            ok=False,
            status="BLOQUEADO_AIRLOCK",
            ciclo=ciclo_txt,
            estrito=estrito,
            normas=tuple(normas),
            revogadas=revogadas,
            sem_prova=tuple(sem_prova),
            petreas_sem_prova=tuple(petreas_sem_prova),
            arquivos_varridos=tuple(
                arquivo.relative_to(raiz).as_posix() for arquivo in arquivos
            ),
            fis=(_fis_id(f"rastrear-airlock:{exc.categoria}:{exc.linha}"),),
            erros=(str(exc),),
            diretorios=dirs_eff,
            extensoes=exts_eff,
            timestamp_iso_local=timestamp_iso_local(),
        )
    return ResultadoRastreamento(
        ok=not bloqueado,
        status=status,
        ciclo=ciclo_txt,
        estrito=estrito,
        normas=tuple(normas),
        revogadas=revogadas,
        sem_prova=tuple(sem_prova),
        petreas_sem_prova=tuple(petreas_sem_prova),
        arquivos_varridos=tuple(
            arquivo.relative_to(raiz).as_posix() for arquivo in arquivos
        ),
        relatorio=relatorio,
        fis=tuple(dict.fromkeys(fis)),
        erros=tuple(avisos),
        diretorios=dirs_eff,
        extensoes=exts_eff,
        timestamp_iso_local=timestamp_iso_local(),
    )


def criar_parser_rastrear() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="bora rastrear")
    parser.add_argument("--projeto", default=".")
    parser.add_argument("--ciclo", default="01")
    parser.add_argument("--pack", default=None)
    parser.add_argument("--normativa", default=None)
    parser.add_argument("--estrito", action="store_true")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = criar_parser_rastrear()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else CODIGO_USO
    resultado = rastrear(
        projeto=args.projeto,
        ciclo=args.ciclo,
        pack_nome=args.pack,
        normativa=args.normativa,
        estrito=bool(args.estrito),
    )
    saida = resultado.relatorio or "\n".join(resultado.erros)
    if saida:
        sys.stdout.write(saida if saida.endswith("\n") else saida + "\n")
    return resultado.codigo


rastrear_provas = rastrear
gerar_relatorio_rastreabilidade = rastrear


if __name__ == "__main__":
    sys.exit(main())
