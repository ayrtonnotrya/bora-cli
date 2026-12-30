"""Validação determinística read-only (0 tokens) das Fases 0 a 5 e artefatos."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence, Union

from . import packs as _mod_packs
from .airlock import sanitizar_texto_airlock
from .caminhos import (
    CICLOS_DIR,
    NORMATIVA_PATH,
    RUNTIME_DIR,
    timestamp_iso_local,
)
from .config import ConfigProjeto, carregar_config
from .diretriz import (
    CAMINHO_DIRETRIZ_ATIVA,
    carregar_diretriz_ativa,
    validar_qualidade_diretriz,
)
from .evidencias import (
    caminho_manifesto_evidencias,
    verificar_integridade_evidencias,
)
from .normatizar import (
    aplicar_delta_normativo,
    parse_delta_normativo,
    validar_consistencia_deliberacao,
    validar_elo_1_pauta_decreto,
    validar_elo_2_decreto_normativa,
)
from .petreas import (
    parse_blocos_normativa,
    validar_sintaxe_ears,
    verificar_head_contaminado,
)
from .rastrear import rastrear
from .validar_plano import validar_plano_completo

PackCarregado = _mod_packs.PackCarregado
carregar_pack = _mod_packs.carregar_pack

SCHEMA_VERSION = 1
ORIGEM_VALIDAR = "bora.core.validar:validar"
CODIGO_USO = 1
CODIGO_BLOQUEIO = 2

_CAMPOS_DTC001 = (
    "schema_version",
    "origem",
    "hash_referencia",
    "timestamp_iso_local",
    "status",
)
_RE_DIRETRIZ_HASH = re.compile(
    r"DIRETRIZ_HASH[^\n]*?([0-9a-fA-F]{64})", re.IGNORECASE
)
_RE_ENUNCIADO = re.compile(
    r"^\s*-\s*(?:\*\*)?Enunciado(?:\*\*)?:", re.MULTILINE | re.IGNORECASE
)
_RE_STATUS_GATE = re.compile(r"STATUS_GATE\s*:\s*([A-Za-zÇÃ]+)", re.IGNORECASE)


@dataclass(frozen=True)
class AchadoValidacao:
    regra: str
    alvo: str
    mensagem: str
    severidade: str = "ERRO"

    def to_dict(self) -> dict[str, str]:
        return {
            "regra": self.regra,
            "alvo": self.alvo,
            "mensagem": self.mensagem,
            "severidade": self.severidade,
        }


@dataclass(frozen=True)
class ResultadoValidacao:
    ok: bool
    status: str
    codigo: int
    estrito: bool = False
    ciclo: str = "01"
    achados: tuple[AchadoValidacao, ...] = ()
    erros: tuple[str, ...] = ()
    avisos: tuple[str, ...] = ()
    fis: tuple[str, ...] = ()
    checks: tuple[str, ...] = ()
    aviso_modo: bool = False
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
            "estrito": self.estrito,
            "ciclo": self.ciclo,
            "achados": [item.to_dict() for item in self.achados],
            "erros": list(self.erros),
            "avisos": list(self.avisos),
            "fis": list(self.fis),
            "checks": list(self.checks),
            "aviso_modo": self.aviso_modo,
        }
        canônico = json.dumps(corpo, ensure_ascii=False, sort_keys=True)
        envelope = {
            "schema_version": SCHEMA_VERSION,
            "origem": ORIGEM_VALIDAR,
            "hash_referencia": hashlib.sha256(canônico.encode("utf-8")).hexdigest(),
            "timestamp_iso_local": self.timestamp_iso_local,
            "status": self.status,
        }
        return {**envelope, **corpo}


def _nome_ciclo(ciclo: Union[int, str]) -> str:
    if isinstance(ciclo, int):
        return f"{ciclo:02d}"
    return str(ciclo)


def _sha256_texto(texto: str) -> str:
    return hashlib.sha256(texto.encode("utf-8")).hexdigest()


def _fis_id(regra: str, alvo: str) -> str:
    return f"FIS-{int(_sha256_texto(f'{regra}|{alvo}')[:8], 16) % 1000:03d}"


def _ler_texto(caminho: Path) -> str:
    try:
        return (
            caminho.read_text(encoding="utf-8", errors="replace")
            if caminho.is_file()
            else ""
        )
    except OSError:
        return ""


def _timestamp_iso_valido(valor: Any) -> bool:
    texto = str(valor or "").strip()
    if not texto:
        return False
    try:
        data = datetime.fromisoformat(texto)
    except ValueError:
        return False
    return data.utcoffset() is not None


def _localizar_diretriz(raiz: Path, ciclo_txt: str) -> Optional[Path]:
    candidatos = [
        raiz / CAMINHO_DIRETRIZ_ATIVA,
        raiz / "docs" / "auditoria" / "_diretriz_ativa.md",
        raiz / "docs" / "diretrizes" / f"diretriz-ciclo-{ciclo_txt}.md",
    ]
    for caminho in candidatos:
        if caminho.is_file():
            return caminho
    return None


def _localizar_deliberacao(raiz: Path, ciclo_txt: str) -> Optional[Path]:
    candidatos = [
        raiz / CICLOS_DIR / f"ciclo-{ciclo_txt}" / "deliberacao.md",
        raiz
        / "docs"
        / "auditoria"
        / "consolidado"
        / f"deliberacao-ciclo-{ciclo_txt}.md",
    ]
    return next((caminho for caminho in candidatos if caminho.is_file()), None)


def _localizar_plano(
    raiz: Path, ciclo_txt: str, plano_path: Optional[Union[str, Path]]
) -> Optional[Path]:
    if plano_path is not None:
        candidato = Path(plano_path)
        return candidato if candidato.is_file() else None
    candidatos = [
        raiz
        / "docs"
        / "auditoria"
        / "consolidado"
        / f"plano-implementacao-ciclo-{ciclo_txt}.md",
        raiz / CICLOS_DIR / f"ciclo-{ciclo_txt}" / "plano.md",
    ]
    return next((caminho for caminho in candidatos if caminho.is_file()), None)


def _localizar_pauta(raiz: Path, ciclo_txt: str) -> Optional[Path]:
    caminho = raiz / CICLOS_DIR / f"ciclo-{ciclo_txt}" / f"pauta-ciclo-{ciclo_txt}.md"
    return caminho if caminho.is_file() else None


def _localizar_decreto(raiz: Path, ciclo_txt: str) -> Optional[Path]:
    candidatos = [
        raiz / CICLOS_DIR / f"ciclo-{ciclo_txt}" / f"decreto-ciclo-{ciclo_txt}.md",
        raiz
        / "docs"
        / "auditoria"
        / "consolidado"
        / f"decreto-ciclo-{ciclo_txt}.md",
    ]
    return next((caminho for caminho in candidatos if caminho.is_file()), None)


def _coletar_envelopes(
    raiz: Path,
    ciclo_txt: str,
    erros: list[str],
    avisos: list[str],
    fis: list[str],
    achados: list[AchadoValidacao],
) -> None:
    diretorios = [
        raiz / CICLOS_DIR / f"ciclo-{ciclo_txt}",
        raiz / "docs" / "auditoria" / "consolidado",
        raiz / RUNTIME_DIR,
    ]
    vistos: set[Path] = set()
    for base in diretorios:
        if not base.is_dir() or base.is_symlink():
            continue
        for caminho in sorted(base.rglob("*")):
            if caminho in vistos or caminho.is_symlink() or not caminho.is_file():
                continue
            vistos.add(caminho)
            relativo = caminho.relative_to(raiz).as_posix()
            if caminho.suffix.lower() == ".json":
                try:
                    dados = json.loads(caminho.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    if caminho.name.endswith("_manifesto_evidencias.json"):
                        continue
                    avisos.append(f"JSON inválido em artefato determinístico: {relativo}")
                    continue
                if not isinstance(dados, Mapping) or "schema_version" not in dados:
                    continue
                faltantes = [
                    campo for campo in _CAMPOS_DTC001 if campo not in dados
                ]
                if faltantes:
                    msg = (
                        f"envelope DTC-001 incompleto em {relativo}: "
                        + ", ".join(faltantes)
                    )
                    erros.append(msg)
                    fis.append(_fis_id("dtc001", relativo))
                    achados.append(
                        AchadoValidacao("DTC-001", relativo, msg, "ERRO")
                    )
                elif not _timestamp_iso_valido(dados.get("timestamp_iso_local")):
                    msg = f"timestamp_iso_local inválido em {relativo}"
                    erros.append(msg)
                    fis.append(_fis_id("dtc001-timestamp", relativo))
                    achados.append(
                        AchadoValidacao("DTC-001", relativo, msg, "ERRO")
                    )
            elif caminho.suffix.lower() == ".md":
                texto = _ler_texto(caminho)
                if "<!-- DTC-001" not in texto:
                    continue
                inicio = texto.find("<!-- DTC-001")
                fim = texto.find("-->", inicio)
                cabecalho = texto[inicio : fim if fim != -1 else None]
                faltantes = [
                    campo
                    for campo in _CAMPOS_DTC001
                    if not re.search(rf"\b{re.escape(campo)}=", cabecalho)
                ]
                if faltantes:
                    msg = (
                        f"envelope DTC-001 incompleto em {relativo}: "
                        + ", ".join(faltantes)
                    )
                    erros.append(msg)
                    fis.append(_fis_id("dtc001", relativo))
                    achados.append(
                        AchadoValidacao("DTC-001", relativo, msg, "ERRO")
                    )
                else:
                    casou = re.search(
                        r"timestamp_iso_local=([^;\s]+)", cabecalho
                    )
                    if casou and not _timestamp_iso_valido(casou.group(1)):
                        msg = f"timestamp_iso_local inválido em {relativo}"
                        erros.append(msg)
                        fis.append(_fis_id("dtc001-timestamp", relativo))
                        achados.append(
                            AchadoValidacao("DTC-001", relativo, msg, "ERRO")
                        )


def _validar_fase0(
    raiz: Path,
    ciclo_txt: str,
    erros: list[str],
    avisos: list[str],
    fis: list[str],
    achados: list[AchadoValidacao],
    checks: list[str],
) -> Optional[str]:
    caminho = _localizar_diretriz(raiz, ciclo_txt)
    if caminho is None:
        avisos.append("Fase 0: diretriz ativa ausente")
        checks.append("fase0:ausente")
        return ""
    checks.append("fase0:presente")
    texto = _ler_texto(caminho)
    ativa = carregar_diretriz_ativa(raiz, caminho=caminho)
    if ativa is not None:
        escopo = str(ativa.meta.get("ESCOPO", "") or "").strip().lower()
        if escopo and escopo != "estrito":
            msg = f"escopo persistido da diretriz não é estrito: {escopo}"
            erros.append(msg)
            fis.append(_fis_id("diretriz-escopo", escopo))
            achados.append(AchadoValidacao("Fase 0", str(caminho), msg))
        if ativa.hash_declarado:
            if ativa.hash_declarado.lower() != ativa.hash_calculado.lower():
                msg = "DIRETRIZ_HASH declarado diverge do corpo da diretriz ativa"
                erros.append(msg)
                fis.append(_fis_id("diretriz-hash", caminho.name))
                achados.append(AchadoValidacao("Fase 0", str(caminho), msg))
        else:
            avisos.append("Fase 0: DIRETRIZ_HASH ausente na diretriz ativa")
    linter = validar_qualidade_diretriz(texto, raiz)
    for erro in linter.erros:
        erros.append(f"Fase 0 linter: {erro}")
        fis.append(_fis_id("diretriz-linter", erro))
        achados.append(AchadoValidacao("Fase 0", str(caminho), erro))
    for aviso in linter.avisos:
        avisos.append(f"Fase 0 linter: {aviso}")
    meta_hash = ativa.hash_declarado if ativa is not None else ""
    return meta_hash.lower()


def _validar_evidencias(
    raiz: Path,
    ciclo_txt: str,
    cfg: ConfigProjeto,
    erros: list[str],
    avisos: list[str],
    fis: list[str],
    achados: list[AchadoValidacao],
    checks: list[str],
) -> None:
    diretorios = tuple(cfg.evidencias.diretorios or ("evidencias",))
    existe_dir = any((raiz / item).is_dir() for item in diretorios)
    manifesto = caminho_manifesto_evidencias(raiz, ciclo_txt)
    if not manifesto.is_file():
        if existe_dir or manifesto.exists():
            avisos.append("manifesto de evidências ausente")
        checks.append("evidencias:sem_manifesto")
        return
    resultado = verificar_integridade_evidencias(
        raiz, ciclo_txt, diretorios=diretorios, verificar_ancora=True
    )
    if not resultado.ok:
        msg = resultado.erro or "manifesto de evidências divergente"
        erros.append(f"manifesto de evidências: {msg}")
        fis.extend(resultado.fis)
        achados.append(
            AchadoValidacao("evidencias", str(resultado.caminho or ""), msg)
        )
        checks.append("evidencias:bloqueado")
    else:
        checks.append("evidencias:integro")


def _validar_ears(
    normativa_texto: str,
    pack: Optional[PackCarregado],
    erros: list[str],
    fis: list[str],
    achados: list[AchadoValidacao],
    checks: list[str],
) -> None:
    if not normativa_texto.strip():
        return
    sujeitos = tuple(getattr(pack, "sujeitos_ears", ()) or ()) or ("O SISTEMA",)
    blocos = parse_blocos_normativa(normativa_texto)
    invalidos_total = 0
    for bloco in blocos:
        if not _RE_ENUNCIADO.search(bloco.texto):
            continue
        resultado = validar_sintaxe_ears(bloco.texto, sujeitos=sujeitos)
        for enunciado, motivo in resultado.invalidos:
            invalidos_total += 1
            msg = f"EARS inválido em {bloco.id}: {motivo}"
            erros.append(msg)
            fis.append(_fis_id("ears", f"{bloco.id}:{motivo}"))
            achados.append(AchadoValidacao("EARS", bloco.id, msg))
    checks.append(
        "ears:ok" if invalidos_total == 0 else f"ears:invalidos={invalidos_total}"
    )


def _validar_cadeia_prova(
    raiz: Path,
    ciclo_txt: str,
    normativa_texto: str,
    plano_texto: str,
    deliberacao_texto: str,
    pauta_texto: str,
    decreto_texto: str,
    erros: list[str],
    avisos: list[str],
    fis: list[str],
    achados: list[AchadoValidacao],
    checks: list[str],
    *,
    validar_elo3: bool = True,
) -> None:
    if pauta_texto and decreto_texto:
        elo1 = validar_elo_1_pauta_decreto(
            pauta_texto, decreto_texto, ata_texto=deliberacao_texto or None
        )
        if not elo1.ok:
            for erro in elo1.erros:
                erros.append(f"Elo 1: {erro}")
            fis.extend(elo1.fis)
            achados.append(
                AchadoValidacao("Cadeia de Prova", "Elo1", "; ".join(elo1.erros))
            )
        checks.append("elo1:ok" if elo1.ok else "elo1:bloqueado")
    elif deliberacao_texto:
        elo1 = validar_consistencia_deliberacao(deliberacao_texto)
        if not elo1.ok:
            for erro in elo1.erros:
                erros.append(f"Elo 1 (deliberação): {erro}")
            fis.extend(elo1.fis)
            achados.append(
                AchadoValidacao(
                    "Cadeia de Prova", "Elo1", "; ".join(elo1.erros)
                )
            )
        checks.append("elo1:ok" if elo1.ok else "elo1:bloqueado")
    elif normativa_texto or plano_texto:
        avisos.append("Elo 1 não verificável: deliberação/pauta ausente")
        checks.append("elo1:ausente")

    if normativa_texto:
        if decreto_texto:
            elo2 = validar_elo_2_decreto_normativa(
                decreto_texto,
                normativa_texto,
                ciclo=ciclo_txt,
                delta_texto="",
            )
            if not elo2.ok:
                for erro in elo2.erros:
                    erros.append(f"Elo 2: {erro}")
                fis.extend(elo2.fis)
                achados.append(
                    AchadoValidacao(
                        "Cadeia de Prova", "Elo2", "; ".join(elo2.erros)
                    )
                )
            checks.append("elo2:ok" if elo2.ok else "elo2:bloqueado")
        else:
            avisos.append("Elo 2 não verificável: decreto ausente")
            checks.append("elo2:ausente")
    if validar_elo3 and plano_texto:
        elo3 = validar_plano_completo(
            plano_texto,
            normativa_texto=normativa_texto,
            decreto_texto=decreto_texto,
            deliberacao_texto=deliberacao_texto,
            pauta_texto=pauta_texto,
            ciclo=ciclo_txt,
        )
        if not elo3.ok:
            for erro in elo3.erros:
                erros.append(f"Elo 3: {erro}")
            fis.extend(elo3.fis)
            achados.append(
                AchadoValidacao(
                    "Cadeia de Prova", "Elo3", "; ".join(elo3.erros)
                )
            )
        checks.append("elo3:ok" if elo3.ok else "elo3:bloqueado")
    elif validar_elo3 and normativa_texto:
        avisos.append("Elo 3 não verificável: plano ausente")
        checks.append("elo3:ausente")


def _validar_plano_avulso(
    caminho: Path,
    normativa_texto: str,
    deliberacao_texto: str,
    pauta_texto: str,
    decreto_texto: str,
    ciclo_txt: str,
    erros: list[str],
    fis: list[str],
    achados: list[AchadoValidacao],
) -> None:
    texto = _ler_texto(caminho)
    if not texto.strip():
        erros.append(f"plano avulso ausente ou vazio: {caminho}")
        fis.append(_fis_id("plano-avulso", str(caminho)))
        achados.append(AchadoValidacao("plano", str(caminho), "plano vazio"))
        return
    if not re.search(r"^###\s+[A-Z]{2,4}-\d{3}\s+[—\-–]\s+.+$", texto, re.MULTILINE):
        msg = "plano avulso sem etapas identificáveis"
        erros.append(msg)
        fis.append(_fis_id("plano-avulso-etapas", str(caminho)))
        achados.append(AchadoValidacao("plano", str(caminho), msg))
    resultado = validar_plano_completo(
        texto,
        normativa_texto=normativa_texto,
        decreto_texto=decreto_texto,
        deliberacao_texto=deliberacao_texto,
        pauta_texto=pauta_texto,
        ciclo=ciclo_txt,
    )
    if not resultado.ok:
        for erro in resultado.erros:
            erros.append(f"plano avulso: {erro}")
        fis.extend(resultado.fis)
        achados.append(
            AchadoValidacao(
                "plano", str(caminho), "; ".join(resultado.erros)
            )
        )


def _validar_delta_avulso(
    caminho: Path,
    normativa_texto: str,
    ciclo_txt: str,
    erros: list[str],
    fis: list[str],
    achados: list[AchadoValidacao],
) -> None:
    texto = _ler_texto(caminho)
    if not texto.strip():
        msg = f"delta normativo avulso ausente ou vazio: {caminho}"
        erros.append(msg)
        fis.append(_fis_id("delta-avulso", str(caminho)))
        achados.append(AchadoValidacao("delta", str(caminho), msg))
        return
    itens = parse_delta_normativo(texto)
    if not itens:
        msg = "delta normativo sem itens identificáveis"
        erros.append(msg)
        fis.append(_fis_id("delta-avulso-itens", str(caminho)))
        achados.append(AchadoValidacao("delta", str(caminho), msg))
        return
    for item in itens:
        if item.acao in ("Criada", "Alterada") and not item.enunciado.strip():
            msg = f"delta {item.id} sem enunciado"
            erros.append(msg)
            fis.append(_fis_id("delta-enunciado", item.id))
            achados.append(AchadoValidacao("delta", item.id, msg))
    if normativa_texto.strip():
        aplicacao = aplicar_delta_normativo(
            normativa_texto, texto, ciclo=ciclo_txt
        )
        if not aplicacao.ok:
            for erro in aplicacao.erros:
                erros.append(f"delta normativo: {erro}")
            fis.append(_fis_id("delta-aplicacao", str(caminho)))
            achados.append(
                AchadoValidacao(
                    "delta", str(caminho), "; ".join(aplicacao.erros)
                )
            )
        else:
            elo2 = validar_elo_2_decreto_normativa(
                "", aplicacao.texto, ciclo=ciclo_txt, delta_texto=texto
            )
            if not elo2.ok:
                for erro in elo2.erros:
                    erros.append(f"delta Elo 2: {erro}")
                fis.extend(elo2.fis)
                achados.append(
                    AchadoValidacao(
                        "delta", str(caminho), "; ".join(elo2.erros)
                    )
                )


def validar(
    projeto: Union[str, Path] = ".",
    ciclo: Union[int, str] = "01",
    *,
    config: Optional[ConfigProjeto] = None,
    pack: Optional[PackCarregado] = None,
    pack_nome: Optional[str] = None,
    estrito: bool = False,
    caminho_plano: Optional[Union[str, Path]] = None,
    caminho_delta_normativo: Optional[Union[str, Path]] = None,
    normativa_path: Optional[Union[str, Path]] = None,
) -> ResultadoValidacao:
    """Valida read-only todos os artefatos do ciclo e modos avulsos."""
    raiz = Path(projeto).resolve()
    ciclo_txt = _nome_ciclo(ciclo)
    timestamp = timestamp_iso_local()
    estrito = bool(estrito)
    erros: list[str] = []
    avisos: list[str] = []
    fis: list[str] = []
    achados: list[AchadoValidacao] = []
    checks: list[str] = []

    cfg = config if config is not None else carregar_config(raiz)
    if cfg.erro_critico:
        erros.append(f"configuração inválida: {cfg.erro_critico}")
        fis.append(_fis_id("config", cfg.erro_critico))
        achados.append(
            AchadoValidacao("config", ".bora.toml", cfg.erro_critico)
        )
        checks.append("config:bloqueado")
    else:
        checks.append("config:ok")

    pack_eff = pack
    nome_pack = str(pack_nome or cfg.dominio.pack or "").strip()
    if pack_eff is None and nome_pack:
        pack_eff = carregar_pack(nome_pack, raiz, cfg)
    if pack_eff is not None:
        if not pack_eff.ok:
            for erro in pack_eff.erros:
                erros.append(f"pack inválido: {erro}")
            fis.append(_fis_id("pack", nome_pack or pack_eff.nome))
            achados.append(
                AchadoValidacao(
                    "pack", nome_pack or pack_eff.nome, pack_eff.erro or "inválido"
                )
            )
            checks.append("pack:bloqueado")
        else:
            checks.append(f"pack:ok:{pack_eff.nome}")
    else:
        avisos.append("pack ativo não configurado em [dominio].pack")
        checks.append("pack:ausente")

    caminho_normativa = (
        Path(normativa_path)
        if normativa_path is not None
        else raiz / NORMATIVA_PATH
    )
    normativa_texto = _ler_texto(caminho_normativa)
    if not normativa_texto.strip():
        avisos.append("docs/NORMATIVA.md ausente")
        checks.append("normativa:ausente")
    else:
        checks.append("normativa:presente")

    hash_diretriz = _validar_fase0(
        raiz, ciclo_txt, erros, avisos, fis, achados, checks
    )

    _coletar_envelopes(raiz, ciclo_txt, erros, avisos, fis, achados)
    _validar_evidencias(raiz, ciclo_txt, cfg, erros, avisos, fis, achados, checks)
    _validar_ears(normativa_texto, pack_eff, erros, fis, achados, checks)

    if normativa_texto.strip():
        guarda = verificar_head_contaminado(
            raiz,
            ciclo_txt,
            normativa_path=caminho_normativa,
        )
        if guarda.bloqueado:
            msg = f"guarda pétrea bloqueou: {guarda.motivo}"
            erros.append(msg)
            fis.append(_fis_id("guarda-petreas", ",".join(guarda.divergencias)))
            achados.append(
                AchadoValidacao("guarda-petreas", "NORMATIVA", msg)
            )
            checks.append("petreas:bloqueado")
        elif guarda.contaminado and guarda.autorizado:
            checks.append("petreas:autorizado")
        elif "sem baseline" in guarda.motivo:
            avisos.append("guarda pétrea sem baseline canônica capturada")
            checks.append("petreas:sem_baseline")
        else:
            checks.append("petreas:ok")
        rast = rastrear(
            raiz,
            ciclo_txt,
            config=cfg,
            pack=pack_eff,
            normativa=caminho_normativa,
            estrito=False,
        )
        if not rast.ok:
            msg = "; ".join(rast.erros) or "rastreabilidade bloqueada"
            erros.append(f"rastreabilidade: {msg}")
            fis.extend(rast.fis)
            achados.append(
                AchadoValidacao("rastreabilidade", "NORMATIVA", msg)
            )
            checks.append("rastreabilidade:bloqueado")
        else:
            if rast.petreas_sem_prova:
                avisos.append(
                    "rastreabilidade: Cláusulas Pétreas sem prova — "
                    + ", ".join(rast.petreas_sem_prova)
                )
            checks.append("rastreabilidade:ok")

    caminho_delib = _localizar_deliberacao(raiz, ciclo_txt)
    caminho_pauta = _localizar_pauta(raiz, ciclo_txt)
    caminho_decreto = _localizar_decreto(raiz, ciclo_txt)
    plano_explicito = caminho_plano is not None
    caminho_plano_eff = _localizar_plano(raiz, ciclo_txt, caminho_plano)
    deliberacao_texto = _ler_texto(caminho_delib) if caminho_delib else ""
    pauta_texto = _ler_texto(caminho_pauta) if caminho_pauta else ""
    decreto_texto = _ler_texto(caminho_decreto) if caminho_decreto else ""
    plano_texto = _ler_texto(caminho_plano_eff) if caminho_plano_eff else ""

    if not deliberacao_texto:
        avisos.append(f"Fase 2: deliberação do ciclo {ciclo_txt} ausente")
    if plano_explicito:
        if caminho_plano_eff is None:
            msg = f"plano avulso não encontrado: {caminho_plano}"
            erros.append(msg)
            fis.append(_fis_id("plano-avulso", str(caminho_plano)))
            achados.append(AchadoValidacao("plano", str(caminho_plano), msg))
            checks.append("plano:avulso_ausente")
        else:
            _validar_plano_avulso(
                caminho_plano_eff,
                normativa_texto,
                deliberacao_texto,
                pauta_texto,
                decreto_texto,
                ciclo_txt,
                erros,
                fis,
                achados,
            )
            checks.append("plano:avulso")
    else:
        if not plano_texto and caminho_plano_eff is None:
            avisos.append(f"Fase 3: plano do ciclo {ciclo_txt} ausente")
        if plano_texto:
            checks.append("plano:presente")
            if not re.search(
                r"^###\s+[A-Z]{2,4}-\d{3}\s+[—\-–]\s+.+$", plano_texto, re.MULTILINE
            ):
                msg = "plano sem etapas identificáveis"
                erros.append(msg)
                fis.append(_fis_id("plano-etapas", ciclo_txt))
                achados.append(AchadoValidacao("plano", "plano", msg))
            casou_hash = _RE_DIRETRIZ_HASH.search(plano_texto)
            if not casou_hash:
                avisos.append("DIRETRIZ_HASH ausente no plano")
            elif hash_diretriz and casou_hash.group(1).lower() != hash_diretriz:
                msg = "DIRETRIZ_HASH do plano diverge da diretriz ativa"
                erros.append(msg)
                fis.append(_fis_id("diretriz-hash-plano", ciclo_txt))
                achados.append(AchadoValidacao("plano", "plano", msg))
            gate = (
                raiz / CICLOS_DIR / f"ciclo-{ciclo_txt}" / "gate.md"
            )
            gate_texto = _ler_texto(gate)
            if not gate_texto:
                avisos.append("Fase 3: gate de planejamento ausente")
            else:
                casou_gate = _RE_STATUS_GATE.search(gate_texto)
                status_gate = (
                    casou_gate.group(1).upper() if casou_gate else ""
                )
                if status_gate != "APROVADO":
                    msg = f"gate de planejamento não está APROVADO: {status_gate or 'ausente'}"
                    erros.append(msg)
                    fis.append(_fis_id("gate", status_gate or "ausente"))
                    achados.append(AchadoValidacao("gate", "gate.md", msg))
                checks.append("gate:ok" if status_gate == "APROVADO" else "gate:bloqueado")

    _validar_cadeia_prova(
        raiz,
        ciclo_txt,
        normativa_texto,
        plano_texto,
        deliberacao_texto,
        pauta_texto,
        decreto_texto,
        erros,
        avisos,
        fis,
        achados,
        checks,
        validar_elo3=not plano_explicito,
    )

    if caminho_delta_normativo is not None:
        caminho_delta = Path(caminho_delta_normativo)
        if not caminho_delta.is_file():
            erros.append(f"delta normativo avulso não encontrado: {caminho_delta}")
            fis.append(_fis_id("delta-avulso", str(caminho_delta)))
        else:
            _validar_delta_avulso(
                caminho_delta,
                normativa_texto,
                ciclo_txt,
                erros,
                fis,
                achados,
            )
            checks.append("delta:avulso")

    return _finalizar(
        erros,
        avisos,
        fis,
        achados,
        checks,
        estrito=estrito,
        ciclo_txt=ciclo_txt,
        timestamp=timestamp,
    )


def _finalizar(
    erros: Sequence[str],
    avisos: Sequence[str],
    fis: Sequence[str],
    achados: Sequence[AchadoValidacao],
    checks: Sequence[str],
    *,
    estrito: bool,
    ciclo_txt: str,
    timestamp: str,
) -> ResultadoValidacao:
    erros_finais = [sanitizar_texto_airlock(item) for item in erros]
    avisos_finais = [sanitizar_texto_airlock(item) for item in avisos]
    if estrito and avisos_finais:
        erros_finais.extend(avisos_finais)
        avisos_finais = []
    bloqueado = bool(erros_finais)
    status = "BLOQUEADO" if bloqueado else ("ALERTA" if avisos_finais else "OK")
    achados_finais = list(achados)
    for aviso in avisos:
        achados_finais.append(AchadoValidacao("aviso", "", aviso, "AVISO"))
    if estrito and avisos:
        for aviso in list(achados_finais):
            if aviso.severidade == "AVISO":
                achados_finais[achados_finais.index(aviso)] = AchadoValidacao(
                    aviso.regra, aviso.alvo, aviso.mensagem, "ERRO"
                )
    return ResultadoValidacao(
        ok=not bloqueado,
        status=status,
        codigo=CODIGO_BLOQUEIO if bloqueado else 0,
        estrito=estrito,
        ciclo=ciclo_txt,
        achados=tuple(achados_finais),
        erros=tuple(dict.fromkeys(erros_finais)),
        avisos=tuple(dict.fromkeys(avisos_finais)),
        fis=tuple(dict.fromkeys(fis)),
        checks=tuple(dict.fromkeys(checks)),
        aviso_modo=estrito,
        timestamp_iso_local=timestamp,
    )


def criar_parser_validar() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="bora validar")
    parser.add_argument("--projeto", default=".")
    parser.add_argument("--ciclo", default="01")
    parser.add_argument("--pack", default=None)
    parser.add_argument("--estrito", action="store_true")
    parser.add_argument("--plano", default=None)
    parser.add_argument("--delta-normativo", default=None)
    parser.add_argument("--normativa", default=None)
    parser.add_argument("--json", action="store_true")
    return parser


def formatar_resultado(resultado: ResultadoValidacao) -> str:
    linhas = [
        f"VALIDAR: {resultado.status} (codigo {resultado.codigo})"
        + (" [estrito]" if resultado.estrito else ""),
        f"- **Ciclo:** {resultado.ciclo}",
    ]
    if resultado.checks:
        linhas.append("- **Checks:** " + ", ".join(resultado.checks))
    if resultado.erros:
        linhas.append("## Erros")
        linhas.extend(f"- {item}" for item in resultado.erros)
    if resultado.avisos:
        linhas.append("## Avisos")
        linhas.extend(f"- {item}" for item in resultado.avisos)
    if resultado.fis:
        linhas.append("- **FIS:** " + ", ".join(resultado.fis))
    return "\n".join(linhas) + "\n"


def cmd_validar(args: Any, *, saida=None) -> int:
    resultado = validar(
        getattr(args, "projeto", "."),
        getattr(args, "ciclo", "01"),
        pack_nome=getattr(args, "pack", None),
        estrito=bool(getattr(args, "estrito", False)),
        caminho_plano=getattr(args, "plano", None),
        caminho_delta_normativo=getattr(args, "delta_normativo", None),
        normativa_path=getattr(args, "normativa", None),
    )
    if bool(getattr(args, "json", False)):
        texto = (
            json.dumps(resultado.to_dict(), ensure_ascii=False, sort_keys=True)
            + "\n"
        )
    else:
        texto = formatar_resultado(resultado)
    destino = saida if saida is not None else sys.stdout
    destino.write(texto)
    return resultado.codigo


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = criar_parser_validar()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        codigo = exc.code
        if isinstance(codigo, int) and codigo != 0:
            return CODIGO_USO
        raise
    return cmd_validar(args)


if __name__ == "__main__":
    sys.exit(main())
