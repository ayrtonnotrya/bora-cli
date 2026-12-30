"""Fase 5: trava epistemológica, Sign-Off exato, Caderno HTML e arquivamento."""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import os
import re
import shutil
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence, Union

from . import notificador as _notificador
from . import packs as _mod_packs
from .airlock import (
    ErroAirlockResidual,
    sanitizar_texto_airlock,
    verificar_residual_airlock,
)
from .caderno_html import consolidar_selos_sensores, gerar_caderno_html
from .caminhos import (
    CICLOS_DIR,
    CODIGO_TRAVA_CONCORRENTE,
    escrever_texto_atomico,
    timestamp_iso_local,
)
from .ciclos_manifesto import (
    NOME_MANIFESTO,
    caminho_diretorio_ciclo,
    preservar_ciclo,
    verificar_ancora_evidencias,
)
from .config import ConfigProjeto, carregar_config
from .git_workspace import (
    detectar_referencias_efemeras,
    executar_git,
    sanear_referencias_duradouras,
    validar_branch_commit,
    validar_referencias_duradouras,
)
from .runner import (
    STATUS_FERRAMENTA_AUSENTE,
    STATUS_OK,
    executar_comando_monitorado,
)

PackCarregado = _mod_packs.PackCarregado
carregar_pack = _mod_packs.carregar_pack

SCHEMA_VERSION = 1
ORIGEM_FECHAR = "bora.core.fechar:fechar"
CODIGO_USO = 1
CODIGO_BLOQUEIO = 2

APTO_PARA_SIGNOFF = "APTO_PARA_SIGNOFF"
APTO_COM_RESSALVAS = "APTO_COM_RESSALVAS"
BLOQUEADO = "BLOQUEADO"

MENSAGEM_PUSH_NAO_CONFIRMADO = "push exige --confirmar-publicacao"


@dataclass(frozen=True)
class ResultadoVerificacaoGlobal:
    executado: bool
    ok: bool
    status: str
    comando: str = ""
    returncode: Optional[int] = None
    saida: str = ""
    erro: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "executado": self.executado,
            "ok": self.ok,
            "status": self.status,
            "comando": self.comando,
            "returncode": self.returncode,
            "saida": self.saida,
            "erro": self.erro,
        }


@dataclass(frozen=True)
class ResultadoTravaEpistemologica:
    ok: bool
    status: str
    status_solicitado: str
    rebaixado: bool
    bloqueado: bool
    motivo: str = ""
    ressalvas: tuple[str, ...] = ()
    fis: tuple[str, ...] = ()
    verificacao_global: Optional[Mapping[str, Any]] = None

    @property
    def codigo(self) -> int:
        return CODIGO_BLOQUEIO if self.bloqueado else 0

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
            "origem": "bora.core.fechar:aplicar_trava_epistemologica",
            "ok": self.ok,
            "codigo": self.codigo,
            "status": self.status,
            "status_solicitado": self.status_solicitado,
            "rebaixado": self.rebaixado,
            "bloqueado": self.bloqueado,
            "motivo": self.motivo,
            "ressalvas": list(self.ressalvas),
            "fis": list(self.fis),
            "verificacao_global": (
                dict(self.verificacao_global) if self.verificacao_global else None
            ),
        }


@dataclass(frozen=True)
class ResultadoSignoff:
    valido: bool
    status_fechamento: str
    esperado: str
    resposta: str
    autor: str = ""
    timestamp_iso_local: str = ""
    caminho: Optional[Path] = None
    motivo: str = ""
    fis: tuple[str, ...] = ()

    @property
    def codigo(self) -> int:
        return 0 if self.valido else CODIGO_BLOQUEIO

    def __bool__(self) -> bool:
        return self.valido

    def __int__(self) -> int:
        return self.codigo

    def to_dict(self) -> dict[str, Any]:
        return {
            "valido": self.valido,
            "codigo": self.codigo,
            "status_fechamento": self.status_fechamento,
            "esperado": self.esperado,
            "resposta": self.resposta,
            "autor": self.autor,
            "timestamp_iso_local": self.timestamp_iso_local,
            "caminho": str(self.caminho) if self.caminho is not None else None,
            "motivo": self.motivo,
            "fis": list(self.fis),
        }


@dataclass(frozen=True)
class ResultadoArquivamento:
    ok: bool
    status: str
    caminho_diretorio: Optional[Path] = None
    arquivos: tuple[str, ...] = ()
    commit: Optional[str] = None
    rollback: bool = False
    ls_files_verificados: tuple[str, ...] = ()
    mensagem: str = ""
    erros: tuple[str, ...] = ()
    fis: tuple[str, ...] = ()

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
            "origem": ORIGEM_FECHAR,
            "ok": self.ok,
            "codigo": self.codigo,
            "status": self.status,
            "caminho_diretorio": (
                str(self.caminho_diretorio)
                if self.caminho_diretorio is not None
                else None
            ),
            "arquivos": list(self.arquivos),
            "commit": self.commit,
            "rollback": self.rollback,
            "ls_files_verificados": list(self.ls_files_verificados),
            "mensagem": self.mensagem,
            "erros": list(self.erros),
            "fis": list(self.fis),
        }


@dataclass(frozen=True)
class ResultadoFechamento:
    ok: bool
    status: str
    codigo: int
    ciclo: str
    trava: Optional[ResultadoTravaEpistemologica] = None
    signoff: Optional[ResultadoSignoff] = None
    caderno: Optional[Path] = None
    nota: Optional[Path] = None
    resumo_pr: Optional[Path] = None
    arquivamento: Optional[ResultadoArquivamento] = None
    telegram_envios: tuple[str, ...] = ()
    push_executado: bool = False
    temporarios_removidos: tuple[str, ...] = ()
    erros: tuple[str, ...] = ()
    fis: tuple[str, ...] = ()
    timestamp_iso_local: str = ""

    @property
    def bloqueado(self) -> bool:
        return self.codigo == CODIGO_BLOQUEIO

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
            "origem": ORIGEM_FECHAR,
            "ok": self.ok,
            "status": self.status,
            "codigo": self.codigo,
            "ciclo": self.ciclo,
            "trava": self.trava.to_dict() if self.trava else None,
            "signoff": self.signoff.to_dict() if self.signoff else None,
            "caderno": str(self.caderno) if self.caderno else None,
            "nota": str(self.nota) if self.nota else None,
            "resumo_pr": str(self.resumo_pr) if self.resumo_pr else None,
            "arquivamento": (
                self.arquivamento.to_dict() if self.arquivamento else None
            ),
            "telegram_envios": list(self.telegram_envios),
            "push_executado": self.push_executado,
            "temporarios_removidos": list(self.temporarios_removidos),
            "erros": list(self.erros),
            "fis": list(self.fis),
            "timestamp_iso_local": self.timestamp_iso_local,
        }


def _nome_ciclo(ciclo: Union[int, str]) -> str:
    if isinstance(ciclo, int):
        return f"{ciclo:02d}"
    return str(ciclo)


def _sha256_texto(texto: str) -> str:
    return hashlib.sha256(texto.encode("utf-8")).hexdigest()


def _fis_id(rotulo: str) -> str:
    return f"FIS-{int(_sha256_texto(rotulo)[:8], 16) % 1000:03d}"


def _normalizar_verificacao_global(
    valor: Any, comando: str = ""
) -> ResultadoVerificacaoGlobal:
    if isinstance(valor, ResultadoVerificacaoGlobal):
        return valor
    if valor is None:
        return ResultadoVerificacaoGlobal(
            executado=False,
            ok=False,
            status="NAO_EXECUTADA",
            comando=comando,
            erro="verificação dinâmica global não executada",
        )
    if isinstance(valor, bool):
        return ResultadoVerificacaoGlobal(
            executado=True,
            ok=valor,
            status="OK" if valor else "FALHA",
            comando=comando,
            erro=None if valor else "verificação dinâmica global falhou",
        )
    if isinstance(valor, Mapping):
        executado = valor.get("executado", valor.get("executed", True))
        if not executado:
            return ResultadoVerificacaoGlobal(
                executado=False,
                ok=False,
                status=str(valor.get("status") or "NAO_EXECUTADA"),
                comando=str(valor.get("comando", comando)),
                erro=valor.get("erro") or "verificação dinâmica global não executada",
            )
        status = str(valor.get("status", "")).upper()
        if "ok" in valor:
            ok = bool(valor.get("ok"))
        elif status in ("", "OK", "APROVADO", "LIMPO", "SUCESSO"):
            ok = status != ""
        elif status in ("NAO_EXECUTADA", "PENDENTE", "NAO_APLICAVEL"):
            return ResultadoVerificacaoGlobal(
                executado=False,
                ok=False,
                status=status,
                comando=str(valor.get("comando", comando)),
                erro=valor.get("erro") or "verificação dinâmica global não executada",
            )
        else:
            ok = False
        if status in ("NAO_EXECUTADA", "PENDENTE"):
            executado = False
        return ResultadoVerificacaoGlobal(
            executado=bool(executado),
            ok=ok,
            status=status or ("OK" if ok else "FALHA"),
            comando=str(valor.get("comando", comando)),
            returncode=valor.get("returncode"),
            saida=str(valor.get("saida", valor.get("stdout", "")) or ""),
            erro=valor.get("erro"),
        )
    if hasattr(valor, "ok"):
        status = str(getattr(valor, "status", "") or "")
        if status == STATUS_FERRAMENTA_AUSENTE:
            return ResultadoVerificacaoGlobal(
                executado=False,
                ok=False,
                status="NAO_EXECUTADA",
                comando=comando,
                returncode=getattr(valor, "returncode", None),
                erro="ferramenta da verificação global ausente",
            )
        ok = bool(getattr(valor, "ok"))
        return ResultadoVerificacaoGlobal(
            executado=True,
            ok=ok,
            status="OK" if ok else (status or "FALHA"),
            comando=comando,
            returncode=getattr(valor, "returncode", None),
            saida=str(getattr(valor, "stdout", "") or ""),
            erro=getattr(valor, "erro", None),
        )
    return ResultadoVerificacaoGlobal(
        executado=True,
        ok=bool(valor),
        status="OK" if valor else "FALHA",
        comando=comando,
    )


def executar_verificacao_global(
    projeto: Union[str, Path] = ".",
    *,
    config: Optional[ConfigProjeto] = None,
    comando: Optional[str] = None,
    timeout: Optional[float] = None,
) -> ResultadoVerificacaoGlobal:
    """Executa ``cmd_global`` com ``shell=False`` e retry único de infra."""
    raiz = Path(projeto)
    cfg = config if config is not None else carregar_config(raiz)
    cmd = str(comando if comando is not None else (cfg.verificacao.cmd_global or "")).strip()
    if not cmd:
        return ResultadoVerificacaoGlobal(
            executado=False,
            ok=False,
            status="NAO_EXECUTADA",
            erro="cmd_global não definido",
        )
    timeout_eff = float(timeout if timeout is not None else cfg.limites.timeout_padrao_s)
    resultado = executar_comando_monitorado(
        cmd,
        cwd=raiz,
        timeout=timeout_eff,
        retries_infra=1,
    )
    if resultado.status == STATUS_FERRAMENTA_AUSENTE:
        return ResultadoVerificacaoGlobal(
            executado=False,
            ok=False,
            status="NAO_EXECUTADA",
            comando=cmd,
            returncode=resultado.returncode,
            erro="ferramenta da verificação global ausente",
        )
    ok = bool(resultado.ok and resultado.status == STATUS_OK)
    return ResultadoVerificacaoGlobal(
        executado=True,
        ok=ok,
        status="OK" if ok else "FALHA",
        comando=cmd,
        returncode=resultado.returncode,
        saida=sanitizar_texto_airlock((resultado.stdout or "")[-4000:]),
        erro=(sanitizar_texto_airlock(resultado.erro) if resultado.erro else None),
    )


def aplicar_trava_epistemologica(
    verificacao_global: Any = None,
    *,
    status_solicitado: str = APTO_PARA_SIGNOFF,
    comando: str = "",
) -> ResultadoTravaEpistemologica:
    """Rebaixa APTO_PARA_SIGNOFF sem verificação global e bloqueia em falha."""
    verificacao = _normalizar_verificacao_global(verificacao_global, comando=comando)
    solicitado = str(status_solicitado or APTO_PARA_SIGNOFF).strip().upper()
    if verificacao.executado and not verificacao.ok:
        fis = _fis_id("trava-global-falha")
        return ResultadoTravaEpistemologica(
            ok=False,
            status=BLOQUEADO,
            status_solicitado=solicitado,
            rebaixado=False,
            bloqueado=True,
            motivo="verificação dinâmica global falhou; fechamento bloqueado",
            ressalvas=("verificação dinâmica global falhou",),
            fis=(fis,),
            verificacao_global=verificacao.to_dict(),
        )
    if not verificacao.executado:
        if solicitado == BLOQUEADO:
            return ResultadoTravaEpistemologica(
                ok=False,
                status=BLOQUEADO,
                status_solicitado=solicitado,
                rebaixado=False,
                bloqueado=True,
                motivo="fechamento já bloqueado",
                ressalvas=("fechamento bloqueado",),
                fis=(_fis_id("trava-bloqueado"),),
                verificacao_global=verificacao.to_dict(),
            )
        return ResultadoTravaEpistemologica(
            ok=True,
            status=APTO_COM_RESSALVAS,
            status_solicitado=solicitado,
            rebaixado=solicitado == APTO_PARA_SIGNOFF,
            bloqueado=False,
            motivo=(
                "verificação dinâmica global não executada: "
                "APTO_PARA_SIGNOFF rebaixado para APTO_COM_RESSALVAS"
            ),
            ressalvas=("verificação dinâmica global não executada",),
            fis=(),
            verificacao_global=verificacao.to_dict(),
        )
    if solicitado == BLOQUEADO:
        return ResultadoTravaEpistemologica(
            ok=False,
            status=BLOQUEADO,
            status_solicitado=solicitado,
            rebaixado=False,
            bloqueado=True,
            motivo="fechamento solicitado como BLOQUEADO",
            fis=(_fis_id("trava-bloqueado"),),
            verificacao_global=verificacao.to_dict(),
        )
    return ResultadoTravaEpistemologica(
        ok=True,
        status=APTO_PARA_SIGNOFF,
        status_solicitado=solicitado,
        rebaixado=False,
        bloqueado=False,
        motivo="verificação dinâmica global aprovada",
        verificacao_global=verificacao.to_dict(),
    )


def validar_signoff(
    resposta: str,
    status_fechamento: str = APTO_PARA_SIGNOFF,
    *,
    autor: str = "",
) -> ResultadoSignoff:
    """Sign-Off exige igualdade exata: ``A`` ou ``CONFIRMAR`` se BLOQUEADO."""
    status_norm = str(status_fechamento or APTO_PARA_SIGNOFF).strip().upper()
    esperado = "CONFIRMAR" if status_norm == BLOQUEADO else "A"
    bruto = resposta if isinstance(resposta, str) else ""
    valido = isinstance(resposta, str) and bruto == esperado
    motivo = ""
    fis: tuple[str, ...] = ()
    if not valido:
        motivo = (
            f"resposta de Sign-Off inválida: era esperado exatamente "
            f"{esperado!r}"
        )
        fis = (_fis_id(f"signoff-recusado:{status_norm}:{bruto}"),)
    return ResultadoSignoff(
        valido=valido,
        status_fechamento=status_norm,
        esperado=esperado,
        resposta=bruto,
        autor=sanitizar_texto_airlock(str(autor or "operador")),
        timestamp_iso_local=timestamp_iso_local(),
        motivo=motivo,
        fis=fis,
    )


def registrar_signoff(
    projeto: Union[str, Path],
    ciclo: Union[int, str],
    resposta: str,
    status_fechamento: str = APTO_PARA_SIGNOFF,
    *,
    autor: str = "operador",
    validar: bool = True,
) -> ResultadoSignoff:
    """Valida e grava o Sign-Off (autor e timestamp ISO local) em disco."""
    resultado = validar_signoff(resposta, status_fechamento, autor=autor)
    if validar and not resultado.valido:
        return resultado
    raiz = Path(projeto)
    ciclo_txt = _nome_ciclo(ciclo)
    destino = (
        caminho_diretorio_ciclo(raiz, ciclo) / f"signoff-ciclo-{ciclo_txt}.md"
    )
    linhas = [
        f"# Sign-Off do Ciclo {ciclo_txt}",
        "",
        f"- **Ciclo:** {ciclo_txt}",
        f"- **Status do fechamento:** {resultado.status_fechamento}",
        f"- **Resposta:** {resultado.resposta}",
        f"- **Autor:** {resultado.autor}",
        f"- **autor:** {resultado.autor}",
        f"- **Timestamp:** {resultado.timestamp_iso_local}",
        f"- **timestamp_iso_local:** {resultado.timestamp_iso_local}",
        f"- **Igualdade exata esperada:** {resultado.esperado}",
        "",
    ]
    conteudo = sanitizar_texto_airlock("\n".join(linhas))
    verificar_residual_airlock(conteudo, arquivo=destino.name)
    escrever_texto_atomico(destino, conteudo)
    return ResultadoSignoff(
        valido=resultado.valido,
        status_fechamento=resultado.status_fechamento,
        esperado=resultado.esperado,
        resposta=resultado.resposta,
        autor=resultado.autor,
        timestamp_iso_local=resultado.timestamp_iso_local,
        caminho=destino,
        motivo=resultado.motivo,
        fis=resultado.fis,
    )


def gerar_nota_fechamento(
    projeto: Union[str, Path],
    ciclo: Union[int, str],
    trava: Union[ResultadoTravaEpistemologica, Mapping[str, Any]],
    *,
    extras: Optional[Sequence[str]] = None,
) -> Path:
    """Registra a nota da trava epistemológica em disco (durável, sanitizada)."""
    raiz = Path(projeto)
    ciclo_txt = _nome_ciclo(ciclo)
    dados = trava.to_dict() if isinstance(trava, ResultadoTravaEpistemologica) else dict(trava)
    destino = (
        caminho_diretorio_ciclo(raiz, ciclo)
        / f"nota-fechamento-ciclo-{ciclo_txt}.md"
    )
    ressalvas = dados.get("ressalvas") or []
    linhas = [
        f"# Nota de Fechamento — Ciclo {ciclo_txt}",
        "",
        f"- **Status:** {dados.get('status', '')}",
        f"- **Status solicitado:** {dados.get('status_solicitado', '')}",
        f"- **Rebaixado:** {'sim' if dados.get('rebaixado') else 'nao'}",
        f"- **Motivo:** {dados.get('motivo', '')}",
        f"- **Timestamp:** {timestamp_iso_local()}",
        "",
        "## Ressalvas",
        "",
    ]
    if ressalvas:
        linhas.extend(f"- {item}" for item in ressalvas)
    else:
        linhas.append("- Nenhuma ressalva registrada.")
    if extras:
        linhas.extend(["", "## Complemento", "", *[f"- {item}" for item in extras]])
    linhas.append("")
    conteudo = sanear_referencias_duradouras(
        "\n".join(linhas), ciclo=ciclo_txt
    )
    conteudo = sanitizar_texto_airlock(conteudo)
    verificar_residual_airlock(conteudo, arquivo=destino.name)
    escrever_texto_atomico(destino, conteudo)
    return destino


def gerar_resumo_pr(
    projeto: Union[str, Path],
    ciclo: Union[int, str],
    *,
    trava: Optional[ResultadoTravaEpistemologica] = None,
    caderno: Optional[Union[str, Path]] = None,
) -> Path:
    """Gera resumo de PR opt-in, durável, sanitizado e sem referências efêmeras."""
    raiz = Path(projeto)
    ciclo_txt = _nome_ciclo(ciclo)
    dir_ciclo = caminho_diretorio_ciclo(raiz, ciclo)
    manifesto = dir_ciclo / NOME_MANIFESTO
    linhas = [
        f"# Resumo de PR — Ciclo {ciclo_txt}",
        "",
        f"- **Ciclo:** {ciclo_txt}",
        f"- **Status:** {trava.status if trava else 'NAO_AVALIADO'}",
        f"- **Referência durável:** docs/ciclos/ciclo-{ciclo_txt}/manifesto.md",
    ]
    if caderno is not None:
        try:
            rel = Path(caderno).resolve().relative_to(dir_ciclo.resolve()).as_posix()
        except (OSError, ValueError):
            rel = Path(caderno).name
        linhas.append(f"- **Caderno de revisão:** `{rel}`")
    linhas.extend(["", "## Alterações", ""])
    if manifesto.is_file():
        texto = manifesto.read_text(encoding="utf-8", errors="replace")
        for linha in texto.splitlines():
            if re.match(r"^-\s+`?[0-9a-f]{7,40}`?\s+\S", linha.strip()):
                linhas.append(linha)
            elif linha.startswith("| ") and "ETP-" not in linha and "concluida" in linha.lower():
                linhas.append(linha)
    if len(linhas) <= 8:
        linhas.append("- Consulte o manifesto durável do ciclo para a rastreabilidade completa.")
    linhas.append("")
    conteudo = sanear_referencias_duradouras(
        "\n".join(linhas), ciclo=ciclo_txt
    )
    conteudo = sanitizar_texto_airlock(conteudo)
    verificar_residual_airlock(conteudo, arquivo="resumo-pr.md")
    destino = dir_ciclo / f"resumo-pr-ciclo-{ciclo_txt}.md"
    escrever_texto_atomico(destino, conteudo)
    return destino


def _url_remoto(projeto: Path, remoto: str) -> str:
    resultado = executar_git(["remote", "get-url", remoto], cwd=projeto)
    return resultado.stdout.strip() if resultado.ok else ""


def remoto_permitido(
    projeto: Union[str, Path],
    config: ConfigProjeto,
    remoto: str = "origin",
) -> bool:
    """Confere remoto contra ``[git].remoto_permitido`` (allowlist fail-closed)."""
    permitidos = tuple(config.git.remoto_permitido or ())
    if not permitidos:
        return False
    url = _url_remoto(Path(projeto), remoto)
    if not url:
        return False
    for item in permitidos:
        if item == "*":
            return True
        if item == remoto or item == url:
            return True
        if item.endswith("/") and url.startswith(item):
            return True
        if fnmatch.fnmatch(url, item) or fnmatch.fnmatch(remoto, item):
            return True
    return False


def publicar_remoto(
    projeto: Union[str, Path],
    config: ConfigProjeto,
    *,
    push: bool = False,
    confirmar_publicacao: bool = False,
    remoto: str = "origin",
) -> dict[str, Any]:
    """Push opt-in: exige confirmação explícita e allowlist de remoto."""
    if not push:
        return {"ok": True, "status": "NAO_SOLICITADO", "push_executado": False}
    if not confirmar_publicacao:
        return {
            "ok": False,
            "status": "BLOQUEADO_CONFIRMACAO",
            "codigo": CODIGO_BLOQUEIO,
            "push_executado": False,
            "erro": MENSAGEM_PUSH_NAO_CONFIRMADO,
        }
    if not remoto_permitido(projeto, config, remoto):
        return {
            "ok": False,
            "status": "BLOQUEADO_REMOTO",
            "codigo": CODIGO_BLOQUEIO,
            "push_executado": False,
            "erro": "remoto não autorizado pela allowlist [git].remoto_permitido",
        }
    resultado = executar_git(["push", remoto, "HEAD"], cwd=Path(projeto))
    return {
        "ok": resultado.ok,
        "status": "PUBLICADO" if resultado.ok else "ERRO_PUSH",
        "codigo": 0 if resultado.ok else CODIGO_BLOQUEIO,
        "push_executado": resultado.ok,
        "erro": None if resultado.ok else (resultado.stderr.strip() or "falha no push"),
    }


def enviar_previa_telegram(
    projeto: Union[str, Path],
    ciclo: Union[int, str],
    *,
    token: str,
    chat_id: Union[str, int],
    texto: str = "",
    caminho_caderno: Optional[Union[str, Path]] = None,
    abrir: Optional[Any] = None,
) -> dict[str, Any]:
    """Envia prévia/resumo sanitizado e o Caderno HTML via Telegram (stdio puro)."""
    if not token or not str(chat_id).strip():
        return {
            "ok": False,
            "status": "TELEGRAM_NAO_CONFIGURADO",
            "codigo": CODIGO_BLOQUEIO,
            "erro": "token/chat_id do Telegram ausente",
            "envios": [],
        }
    envios: list[str] = []
    try:
        if texto.strip():
            _notificador.enviar_telegram(
                token, chat_id, texto, abrir=abrir
            )
            envios.append("sendMessage")
        if caminho_caderno is not None and Path(caminho_caderno).is_file():
            _notificador.enviar_documento_telegram(
                token,
                chat_id,
                caminho_caderno,
                legenda="Caderno de Revisão do ciclo (sanitizado)",
                abrir=abrir,
            )
            envios.append("sendDocument")
    except (ErroAirlockResidual, _notificador.ErroTelegram) as exc:
        return {
            "ok": False,
            "status": "BLOQUEADO_TELEGRAM",
            "codigo": CODIGO_BLOQUEIO,
            "erro": sanitizar_texto_airlock(str(exc)),
            "envios": envios,
        }
    return {
        "ok": True,
        "status": "ENVIADO",
        "codigo": 0,
        "envios": envios,
    }


def limpar_temporarios_runtime(projeto: Union[str, Path]) -> tuple[str, ...]:
    """Remove temporários de ``.bora/runtime/`` após fechamento bem-sucedido."""
    base = Path(projeto) / ".bora" / "runtime"
    if not base.exists() or base.is_symlink():
        return ()
    removidos: list[str] = []
    for pasta, subpastas, nomes in os.walk(base, topdown=False, followlinks=False):
        pasta_path = Path(pasta)
        for nome in nomes:
            caminho = pasta_path / nome
            try:
                if caminho.is_symlink() or caminho.is_file():
                    caminho.unlink()
                    removidos.append(caminho.relative_to(Path(projeto)).as_posix())
            except OSError:
                continue
        for nome in subpastas:
            caminho = pasta_path / nome
            try:
                if caminho.is_symlink():
                    caminho.unlink()
                    removidos.append(caminho.relative_to(Path(projeto)).as_posix())
                else:
                    shutil.rmtree(caminho)
                    removidos.append(caminho.relative_to(Path(projeto)).as_posix())
            except OSError:
                continue
    try:
        base.rmdir()
        removidos.append(".bora/runtime")
    except OSError:
        pass
    return tuple(removidos)


def _fotografar_diretorio(diretorio: Path) -> dict[Path, Optional[bytes]]:
    fotos: dict[Path, Optional[bytes]] = {}
    if not diretorio.exists():
        return fotos
    for pasta, subpastas, nomes in os.walk(diretorio, followlinks=False):
        pasta_path = Path(pasta)
        for nome in nomes:
            caminho = pasta_path / nome
            try:
                fotos[caminho] = caminho.read_bytes() if caminho.is_file() else None
            except OSError:
                fotos[caminho] = None
        for nome in subpastas:
            caminho = pasta_path / nome
            fotos.setdefault(caminho, None)
    return fotos


def _restaurar_diretorio(diretorio: Path, fotos: Mapping[Path, Optional[bytes]]) -> None:
    atual: set[Path] = set()
    if diretorio.exists():
        for pasta, subpastas, nomes in os.walk(diretorio, topdown=True, followlinks=False):
            pasta_path = Path(pasta)
            for nome in nomes:
                atual.add(pasta_path / nome)
            for nome in subpastas:
                atual.add(pasta_path / nome)
    for caminho in sorted(atual - set(fotos), key=lambda item: len(str(item)), reverse=True):
        try:
            if caminho.is_symlink() or caminho.is_file():
                caminho.unlink()
            elif caminho.is_dir():
                shutil.rmtree(caminho)
        except OSError:
            pass
    for caminho, conteudo in sorted(fotos.items(), key=lambda item: len(str(item[0]))):
        if conteudo is None:
            if caminho.suffix or caminho.is_file():
                caminho.parent.mkdir(parents=True, exist_ok=True)
                if caminho.exists() and caminho.is_file():
                    try:
                        caminho.unlink()
                    except OSError:
                        pass
            else:
                caminho.mkdir(parents=True, exist_ok=True)
            continue
        caminho.parent.mkdir(parents=True, exist_ok=True)
        tmp = caminho.with_name(caminho.name + ".rollback.tmp")
        tmp.write_bytes(conteudo)
        os.replace(tmp, caminho)


def arquivar_ciclo(
    projeto: Union[str, Path],
    ciclo: Union[int, str],
    *,
    preservar: bool = True,
    commitar: bool = True,
    mensagem: Optional[str] = None,
    config: Optional[ConfigProjeto] = None,
    origens: Optional[Mapping[str, Union[str, Path, None]]] = None,
) -> ResultadoArquivamento:
    """Preserva artefatos duráveis, checa ls-files, commita e faz rollback em falha."""
    raiz = Path(projeto)
    ciclo_txt = _nome_ciclo(ciclo)
    cfg = config if config is not None else carregar_config(raiz)
    diretorio = caminho_diretorio_ciclo(raiz, ciclo)
    fotos = _fotografar_diretorio(diretorio)
    mensagem_efetiva = (
        mensagem
        or f"docs(ciclos): fechar ciclo {ciclo_txt} com caderno e manifesto"
    ).strip()

    def _falhar(status: str, erros: Sequence[str], fis: Sequence[str] = ()) -> ResultadoArquivamento:
        atuais = set(fotos)
        if diretorio.exists():
            for caminho in diretorio.rglob("*"):
                if caminho.is_file() and not caminho.is_symlink():
                    atuais.add(caminho)
        rels = sorted(
            {
                caminho.relative_to(raiz).as_posix()
                for caminho in atuais
                if caminho.suffix or caminho.is_file()
            }
        )
        _restaurar_diretorio(diretorio, fotos)
        if commitar and rels:
            executar_git(["reset", "-q", "--", *rels], cwd=raiz)
        return ResultadoArquivamento(
            ok=False,
            status=status,
            caminho_diretorio=diretorio,
            arquivos=tuple(
                caminho.relative_to(raiz).as_posix()
                for caminho in fotos
                if caminho.is_file()
            ),
            rollback=True,
            mensagem=mensagem_efetiva,
            erros=tuple(erros),
            fis=tuple(fis),
        )

    if preservar:
        resultado_preserva = preservar_ciclo(
            raiz,
            ciclo,
            origens=origens,
            estampar_ancora=True,
        )
        if not resultado_preserva.ok:
            return _falhar(
                "BLOQUEADO_PRESERVACAO",
                resultado_preserva.erros or ("falha ao preservar ciclo",),
                resultado_preserva.fis,
            )
    if not diretorio.exists():
        diretorio.mkdir(parents=True, exist_ok=True)
    arquivos_abs = tuple(
        sorted(
            caminho
            for caminho in diretorio.rglob("*")
            if caminho.is_file() and not caminho.is_symlink()
        )
    )
    relpaths = tuple(caminho.relative_to(raiz).as_posix() for caminho in arquivos_abs)
    if not commitar:
        return ResultadoArquivamento(
            ok=True,
            status="ARQUIVADO",
            caminho_diretorio=diretorio,
            arquivos=relpaths,
            mensagem=mensagem_efetiva,
        )
    validacao_msg = validar_referencias_duradouras(mensagem_efetiva)
    if not validacao_msg.ok:
        return _falhar(
            "MENSAGEM_EFEMERA",
            ("mensagem de commit contém referência efêmera/interna",),
            (_fis_id(f"mensagem-efemera:{mensagem_efetiva}"),),
        )
    if len(mensagem_efetiva.splitlines()[0]) > 72:
        return _falhar(
            "MENSAGEM_LONGA",
            ("assunto do commit excede 72 caracteres",),
            (_fis_id("mensagem-longa"),),
        )
    dentro_git = executar_git(
        ["rev-parse", "--is-inside-work-tree"], cwd=raiz
    )
    if not dentro_git.ok or dentro_git.stdout.strip() != "true":
        return ResultadoArquivamento(
            ok=True,
            status="ARQUIVADO_SEM_GIT",
            caminho_diretorio=diretorio,
            arquivos=relpaths,
            mensagem=mensagem_efetiva,
        )
    branch_ok = validar_branch_commit(raiz, config=cfg)
    if not branch_ok.ok:
        return _falhar(
            "BRANCH_PROTEGIDA",
            (branch_ok.erro or "branch protegido",),
            (_fis_id(f"branch-protegido:{branch_ok.stdout}"),),
        )
    if not relpaths:
        return ResultadoArquivamento(
            ok=True,
            status="SEM_ARQUIVOS",
            caminho_diretorio=diretorio,
            mensagem=mensagem_efetiva,
        )
    ls = executar_git(["ls-files", "-z", "--", *relpaths], cwd=raiz)
    if not ls.ok:
        return _falhar(
            "ERRO_LS_FILES",
            (ls.stderr.strip() or "falha ao consultar ls-files",),
            (_fis_id("ls-files"),),
        )
    rastreados = {
        item for item in ls.stdout.split("\0") if item.strip()
    }
    rastreados_validos = tuple(
        rel for rel in relpaths if rel in rastreados
    )
    novos = tuple(rel for rel in relpaths if rel not in rastreados)
    if rastreados_validos:
        add_u = executar_git(
            ["add", "-u", "--", *rastreados_validos], cwd=raiz
        )
        if not add_u.ok:
            return _falhar(
                "ERRO_ADD",
                (add_u.stderr.strip() or "falha no git add -u",),
                (_fis_id("git-add-u"),),
            )
    if novos:
        add_novos = executar_git(["add", "--", *novos], cwd=raiz)
        if not add_novos.ok:
            return _falhar(
                "ERRO_ADD",
                (add_novos.stderr.strip() or "falha no git add",),
                (_fis_id("git-add"),),
            )
    commit = executar_git(
        ["commit", "-m", mensagem_efetiva, "--", *relpaths], cwd=raiz
    )
    if not commit.ok:
        return _falhar(
            "ERRO_COMMIT",
            (commit.stderr.strip() or commit.stdout.strip() or "falha no commit",),
            (_fis_id(f"erro-commit:{commit.stderr.strip()}"),),
        )
    hash_res = executar_git(["rev-parse", "HEAD"], cwd=raiz)
    return ResultadoArquivamento(
        ok=True,
        status="ARQUIVADO_E_COMMITADO",
        caminho_diretorio=diretorio,
        arquivos=relpaths,
        commit=hash_res.stdout.strip() if hash_res.ok else None,
        ls_files_verificados=tuple(sorted(rastreados)),
        mensagem=mensagem_efetiva,
    )


def fechar(
    projeto: Union[str, Path] = ".",
    ciclo: Union[int, str] = "01",
    *,
    config: Optional[ConfigProjeto] = None,
    pack: Optional[PackCarregado] = None,
    pack_nome: Optional[str] = None,
    verificacao_global: Any = None,
    executar_global: bool = True,
    comando_global: Optional[str] = None,
    caminho_plano: Optional[Union[str, Path]] = None,
    resposta_signoff: Optional[str] = None,
    resposta: Optional[str] = None,
    signoff: Optional[str] = None,
    autor: str = "operador",
    telegram: bool = False,
    telegram_token: str = "",
    telegram_chat_id: Union[str, int] = "",
    abrir_telegram: Optional[Any] = None,
    gerar_pr: bool = False,
    push: bool = False,
    confirmar_publicacao: bool = False,
    remoto: str = "origin",
    arquivar: bool = True,
    commitar: bool = True,
    mensagem_commit: Optional[str] = None,
    caminho_caderno: Optional[Union[str, Path]] = None,
    dados_caderno: Optional[Mapping[str, Any]] = None,
    origens_ciclo: Optional[Mapping[str, Union[str, Path, None]]] = None,
    **campos_caderno: Any,
) -> ResultadoFechamento:
    """Executa a Fase 5: trava, nota, caderno, Telegram/PR, Sign-Off e arquivo."""
    raiz = Path(projeto)
    ciclo_txt = _nome_ciclo(ciclo)
    timestamp = timestamp_iso_local()
    cfg = config if config is not None else carregar_config(raiz)
    if cfg.erro_critico:
        return ResultadoFechamento(
            ok=False,
            status="BLOQUEADO_CONFIG",
            codigo=CODIGO_BLOQUEIO,
            ciclo=ciclo_txt,
            erros=(f"configuração inválida: {cfg.erro_critico}",),
            fis=(_fis_id(f"fechar-config:{cfg.erro_critico}"),),
            timestamp_iso_local=timestamp,
        )
    pack_eff = pack
    if pack_eff is None and (pack_nome or cfg.dominio.pack):
        pack_eff = carregar_pack(str(pack_nome or cfg.dominio.pack), raiz, cfg)
        if not pack_eff.ok:
            return ResultadoFechamento(
                ok=False,
                status="BLOQUEADO_PACK",
                codigo=CODIGO_BLOQUEIO,
                ciclo=ciclo_txt,
                erros=tuple(pack_eff.erros) or ("pack inválido",),
                fis=(_fis_id("fechar-pack"),),
                timestamp_iso_local=timestamp,
            )
    if verificacao_global is None and executar_global:
        resultado_global = executar_verificacao_global(
            raiz, config=cfg, comando=comando_global
        )
    elif isinstance(verificacao_global, ResultadoVerificacaoGlobal):
        resultado_global = verificacao_global
    else:
        resultado_global = _normalizar_verificacao_global(
            verificacao_global, comando=str(comando_global or "")
        )
    ancora = verificar_ancora_evidencias(raiz, ciclo)
    trava = aplicar_trava_epistemologica(resultado_global)
    fis: list[str] = list(trava.fis)
    if not ancora.get("ok", False):
        trava = ResultadoTravaEpistemologica(
            ok=False,
            status=BLOQUEADO,
            status_solicitado=trava.status_solicitado,
            rebaixado=trava.rebaixado,
            bloqueado=True,
            motivo=str(ancora.get("erro") or "âncora de evidências divergente"),
            ressalvas=trava.ressalvas,
            fis=trava.fis + tuple(ancora.get("fis") or ()),
            verificacao_global=trava.verificacao_global,
        )
        fis.extend(ancora.get("fis") or ())
    dados = dict(dados_caderno or {})
    selos_usuario = list(dados.get("selos") or [])
    selos_fechamento = [
        {
            "gravacao": "trava_epistemologica",
            "status": trava.status,
            "rebaixado": trava.rebaixado,
        },
        {
            "gravacao": "verificacao_global",
            "status": resultado_global.status,
            "executado": resultado_global.executado,
        },
    ]
    try:
        selos_duraveis = consolidar_selos_sensores(
            raiz, ciclo, selos_extras=selos_fechamento
        )
    except (ErroAirlockResidual, OSError, ValueError) as exc:
        return ResultadoFechamento(
            ok=False,
            status="BLOQUEADO_SELOS",
            codigo=CODIGO_BLOQUEIO,
            ciclo=ciclo_txt,
            trava=trava,
            erros=(
                f"falha ao consolidar selos-sensores.json: {type(exc).__name__}",
            ),
            fis=tuple(dict.fromkeys(fis + (_fis_id("selos-sensores"),))),
            timestamp_iso_local=timestamp,
        )
    dados["selos"] = selos_usuario + selos_duraveis
    dados.setdefault(
        "placar",
        {
            "status_fechamento": trava.status,
            "verificacao_global": resultado_global.status,
            "bloqueado": trava.bloqueado,
        },
    )
    for chave, valor in campos_caderno.items():
        if valor is not None and chave in (
            "matriz_prova",
            "incertezas_confirmadas",
            "riscos_residuais",
            "evidencias",
            "saidas_renderizadas",
        ):
            dados[chave] = valor
    caderno = gerar_caderno_html(
        raiz,
        ciclo,
        dados=dados,
        caminho=caminho_caderno,
        config=cfg,
        pack=pack_eff,
    )
    caminho_caderno_eff = caderno.caminho
    if not caderno.ok:
        return ResultadoFechamento(
            ok=False,
            status=caderno.status if caderno.status.startswith("BLOQUEADO") else "BLOQUEADO_CADERNO",
            codigo=CODIGO_BLOQUEIO,
            ciclo=ciclo_txt,
            trava=trava,
            caderno=caminho_caderno_eff,
            erros=caderno.erros or ("falha ao gerar Caderno HTML",),
            fis=tuple(dict.fromkeys(fis + list(caderno.fis))),
            timestamp_iso_local=timestamp,
        )
    nota = gerar_nota_fechamento(
        raiz,
        ciclo,
        trava,
        extras=(
            f"verificação global: {resultado_global.status}",
            f"caderno: {Path(caminho_caderno_eff).name if caminho_caderno_eff else '-'}",
        ),
    )
    envios: list[str] = []
    if telegram:
        texto_prev = "\n".join(
            [
                f"Fechamento do ciclo {ciclo_txt}",
                f"Status: {trava.status}",
                f"Verificação global: {resultado_global.status}",
            ]
        )
        envio = enviar_previa_telegram(
            raiz,
            ciclo,
            token=telegram_token,
            chat_id=telegram_chat_id,
            texto=texto_prev,
            caminho_caderno=caminho_caderno_eff,
            abrir=abrir_telegram,
        )
        envios.extend(envio.get("envios", []))
        if not envio.get("ok"):
            return ResultadoFechamento(
                ok=False,
                status=str(envio.get("status", "BLOQUEADO_TELEGRAM")),
                codigo=CODIGO_BLOQUEIO,
                ciclo=ciclo_txt,
                trava=trava,
                caderno=caminho_caderno_eff,
                nota=nota,
                telegram_envios=tuple(envios),
                erros=(str(envio.get("erro") or "falha no Telegram"),),
                fis=tuple(dict.fromkeys(fis + (_fis_id("telegram-falha"),))),
                timestamp_iso_local=timestamp,
            )
    resumo_pr: Optional[Path] = None
    if gerar_pr or push:
        resumo_pr = gerar_resumo_pr(
            raiz, ciclo, trava=trava, caderno=caminho_caderno_eff
        )
    push_executado = False
    if push:
        if not confirmar_publicacao:
            return ResultadoFechamento(
                ok=False,
                status="BLOQUEADO_CONFIRMACAO",
                codigo=CODIGO_BLOQUEIO,
                ciclo=ciclo_txt,
                trava=trava,
                caderno=caminho_caderno_eff,
                nota=nota,
                resumo_pr=resumo_pr,
                telegram_envios=tuple(envios),
                erros=(MENSAGEM_PUSH_NAO_CONFIRMADO,),
                fis=tuple(dict.fromkeys(fis + (_fis_id("push-sem-confirmacao"),))),
                timestamp_iso_local=timestamp,
            )
        if not remoto_permitido(raiz, cfg, remoto):
            return ResultadoFechamento(
                ok=False,
                status="BLOQUEADO_REMOTO",
                codigo=CODIGO_BLOQUEIO,
                ciclo=ciclo_txt,
                trava=trava,
                caderno=caminho_caderno_eff,
                nota=nota,
                resumo_pr=resumo_pr,
                telegram_envios=tuple(envios),
                erros=(
                    "remoto não autorizado pela allowlist [git].remoto_permitido",
                ),
                fis=tuple(dict.fromkeys(fis + (_fis_id("push-remoto-negado"),))),
                timestamp_iso_local=timestamp,
            )
    resposta_eff = (
        resposta_signoff
        if resposta_signoff is not None
        else (resposta if resposta is not None else signoff)
    )
    if resposta_eff is None:
        return ResultadoFechamento(
            ok=True,
            status="AGUARDANDO_SIGNOFF",
            codigo=0,
            ciclo=ciclo_txt,
            trava=trava,
            caderno=caminho_caderno_eff,
            nota=nota,
            resumo_pr=resumo_pr,
            telegram_envios=tuple(envios),
            push_executado=push_executado,
            fis=tuple(dict.fromkeys(fis + list(trava.fis))),
            timestamp_iso_local=timestamp,
        )
    signoff_res = registrar_signoff(
        raiz,
        ciclo,
        resposta_eff,
        trava.status,
        autor=autor,
    )
    if not signoff_res.valido:
        return ResultadoFechamento(
            ok=False,
            status="SIGNOFF_RECUSADO",
            codigo=CODIGO_BLOQUEIO,
            ciclo=ciclo_txt,
            trava=trava,
            signoff=signoff_res,
            caderno=caminho_caderno_eff,
            nota=nota,
            resumo_pr=resumo_pr,
            telegram_envios=tuple(envios),
            push_executado=push_executado,
            erros=(signoff_res.motivo,),
            fis=tuple(dict.fromkeys(fis + list(signoff_res.fis))),
            timestamp_iso_local=timestamp,
        )
    arquivamento: Optional[ResultadoArquivamento] = None
    temporarios: tuple[str, ...] = ()
    if arquivar:
        arquivamento = arquivar_ciclo(
            raiz,
            ciclo,
            preservar=True,
            commitar=commitar,
            mensagem=mensagem_commit,
            config=cfg,
            origens=origens_ciclo,
        )
        if not arquivamento.ok:
            return ResultadoFechamento(
                ok=False,
                status=arquivamento.status,
                codigo=CODIGO_BLOQUEIO,
                ciclo=ciclo_txt,
                trava=trava,
                signoff=signoff_res,
                caderno=caminho_caderno_eff,
                nota=nota,
                resumo_pr=resumo_pr,
                arquivamento=arquivamento,
                telegram_envios=tuple(envios),
                push_executado=push_executado,
                erros=arquivamento.erros,
                fis=tuple(dict.fromkeys(fis + list(arquivamento.fis))),
                timestamp_iso_local=timestamp,
            )
    if push:
        publicacao = publicar_remoto(
            raiz,
            cfg,
            push=True,
            confirmar_publicacao=confirmar_publicacao,
            remoto=remoto,
        )
        push_executado = bool(publicacao.get("push_executado"))
        if not publicacao.get("ok"):
            return ResultadoFechamento(
                ok=False,
                status=str(publicacao.get("status", "BLOQUEADO_PUSH")),
                codigo=CODIGO_BLOQUEIO,
                ciclo=ciclo_txt,
                trava=trava,
                signoff=signoff_res,
                caderno=caminho_caderno_eff,
                nota=nota,
                resumo_pr=resumo_pr,
                arquivamento=arquivamento,
                telegram_envios=tuple(envios),
                erros=(str(publicacao.get("erro") or "falha no push"),),
                fis=tuple(dict.fromkeys(fis + (_fis_id("push-bloqueado"),))),
                timestamp_iso_local=timestamp,
            )
    temporarios = limpar_temporarios_runtime(raiz)
    return ResultadoFechamento(
        ok=True,
        status="FECHADO",
        codigo=0,
        ciclo=ciclo_txt,
        trava=trava,
        signoff=signoff_res,
        caderno=caminho_caderno_eff,
        nota=nota,
        resumo_pr=resumo_pr,
        arquivamento=arquivamento,
        telegram_envios=tuple(envios),
        push_executado=push_executado,
        temporarios_removidos=temporarios,
        fis=tuple(dict.fromkeys(fis + list(trava.fis))),
        timestamp_iso_local=timestamp,
    )


trava_epistemologica = aplicar_trava_epistemologica
signoff_valido = validar_signoff
arquivar = arquivar_ciclo


def criar_parser_fechar() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="bora fechar")
    parser.add_argument("--projeto", default=".")
    parser.add_argument("--ciclo", default="01")
    parser.add_argument("--pack", default=None)
    parser.add_argument("--comando-global", default=None)
    parser.add_argument("--plano", default=None)
    parser.add_argument("--resposta-signoff", default=None)
    parser.add_argument("--autor", default="operador")
    parser.add_argument("--telegram", action="store_true")
    parser.add_argument("--gerar-pr", action="store_true")
    parser.add_argument("--push", action="store_true")
    parser.add_argument("--confirmar-publicacao", action="store_true")
    parser.add_argument("--remoto", default="origin")
    parser.add_argument("--nao-arquivar", action="store_true")
    parser.add_argument("--nao-commitar", action="store_true")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = criar_parser_fechar()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else CODIGO_USO
    resultado = fechar(
        projeto=args.projeto,
        ciclo=args.ciclo,
        pack_nome=args.pack,
        comando_global=args.comando_global,
        caminho_plano=args.plano,
        resposta_signoff=args.resposta_signoff,
        autor=args.autor,
        telegram=bool(args.telegram),
        telegram_token=os.environ.get("BORA_TELEGRAM_TOKEN", ""),
        telegram_chat_id=os.environ.get("BORA_TELEGRAM_CHAT_ID", ""),
        gerar_pr=bool(args.gerar_pr),
        push=bool(args.push),
        confirmar_publicacao=bool(args.confirmar_publicacao),
        remoto=args.remoto,
        arquivar=not args.nao_arquivar,
        commitar=not args.nao_commitar,
    )
    sys.stdout.write(
        f"{resultado.status} (codigo {resultado.codigo})\n"
    )
    return resultado.codigo


if __name__ == "__main__":
    sys.exit(main())
