"""Diagnóstico determinístico (0 tokens) do ambiente, pack ativo e ferramentas."""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import shlex
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional, Sequence, Union

from . import packs as _mod_packs
from .airlock import sanitizar_texto_airlock
from .config import ConfigProjeto, carregar_config
from .git_workspace import executar_git
from .runner import STATUS_FERRAMENTA_AUSENTE, executar_ferramenta_opcional

PackCarregado = _mod_packs.PackCarregado
carregar_pack = _mod_packs.carregar_pack

SCHEMA_VERSION = 1
ORIGEM_DOCTOR = "bora.core.doctor:diagnosticar"
CODIGO_BLOQUEIO = 2
TIMEOUT_GIT_S = 10.0
TIMEOUT_AGENTE_S = 10.0

STATUS_OK = "OK"
STATUS_AVISO = "AVISO"
STATUS_FALHA = "FALHA"
STATUS_INFO = "INFO"


@dataclass(frozen=True)
class ItemDiagnostico:
    nome: str
    status: str
    detalhe: str

    @property
    def critico(self) -> bool:
        return self.status == STATUS_FALHA

    def to_dict(self) -> dict[str, str]:
        return {
            "nome": self.nome,
            "status": self.status,
            "detalhe": self.detalhe,
        }


@dataclass(frozen=True)
class ResultadoDoctor:
    ok: bool
    status: str
    codigo: int
    projeto: str
    itens: tuple[ItemDiagnostico, ...] = ()
    erros: tuple[str, ...] = ()
    avisos: tuple[str, ...] = ()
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
        from .caminhos import timestamp_iso_local as _ts

        corpo = {
            "ok": self.ok,
            "codigo": self.codigo,
            "projeto": self.projeto,
            "itens": [item.to_dict() for item in self.itens],
            "erros": list(self.erros),
            "avisos": list(self.avisos),
        }
        canonico = json.dumps(corpo, ensure_ascii=False, sort_keys=True)
        envelope = {
            "schema_version": SCHEMA_VERSION,
            "origem": ORIGEM_DOCTOR,
            "hash_referencia": hashlib.sha256(canonico.encode("utf-8")).hexdigest(),
            "timestamp_iso_local": self.timestamp_iso_local or _ts(),
            "status": self.status,
        }
        return {**envelope, **corpo}


def _timestamp() -> str:
    from .caminhos import timestamp_iso_local

    return timestamp_iso_local()


def _docs_ciclos_ignorado(texto_gitignore: str) -> bool:
    alvos = ("docs", "docs/ciclos", "docs/ciclos/manifesto.md")
    estados = {alvo: False for alvo in alvos}
    for bruta in texto_gitignore.splitlines():
        linha = bruta.strip()
        if not linha or linha.startswith("#"):
            continue
        negado = linha.startswith("!")
        padrao = linha[1:].strip() if negado else linha
        if not padrao:
            continue
        padrao = padrao.lstrip("/").rstrip("/")
        if not padrao:
            continue
        for alvo in alvos:
            if fnmatch.fnmatchcase(alvo, padrao):
                estados[alvo] = not negado
                continue
            partes = alvo.split("/")
            for indice in range(1, len(partes) + 1):
                prefixo = "/".join(partes[:indice])
                if fnmatch.fnmatchcase(prefixo, padrao):
                    estados[alvo] = not negado
                    break
    return estados["docs/ciclos/manifesto.md"]


def _ferramentas_opcionais_pack(pack: PackCarregado) -> tuple[str, ...]:
    nomes: list[str] = []
    manifesto = pack.manifesto if isinstance(pack.manifesto, dict) else {}
    for container in (manifesto, manifesto.get("pack"), manifesto.get("dominio")):
        if isinstance(container, dict):
            valor = container.get("ferramentas_opcionais")
            if isinstance(valor, list):
                for item in valor:
                    if isinstance(item, str) and item.strip():
                        nomes.append(item.strip())
    if pack.cmd_render:
        primeiro = str(pack.cmd_render).strip().split()
        if primeiro:
            candidato = primeiro[0]
            if "/" not in candidato and not candidato.startswith("."):
                nomes.append(candidato)
    for colecao in (pack.sensores, pack.guardas_custom):
        for item in colecao or ():
            if not isinstance(item, dict):
                continue
            for chave in ("ferramenta", "ferramentas"):
                valor = item.get(chave)
                if isinstance(valor, str) and valor.strip():
                    nomes.append(valor.strip())
                elif isinstance(valor, list):
                    for nome in valor:
                        if isinstance(nome, str) and nome.strip():
                            nomes.append(nome.strip())
    unicos: list[str] = []
    for nome in nomes:
        if nome not in unicos:
            unicos.append(nome)
    return tuple(unicos)


def diagnosticar(
    projeto: Union[str, Path] = ".",
    *,
    config: Optional[ConfigProjeto] = None,
    pack: Optional[PackCarregado] = None,
    pack_nome: Optional[str] = None,
    sem_agente: bool = False,
) -> ResultadoDoctor:
    raiz = Path(projeto).resolve()
    timestamp = _timestamp()
    itens: list[ItemDiagnostico] = []
    erros: list[str] = []
    avisos: list[str] = []

    def _adb(nome: str, status: str, detalhe: str) -> None:
        itens.append(
            ItemDiagnostico(
                nome=nome,
                status=status,
                detalhe=sanitizar_texto_airlock(detalhe),
            )
        )
        if status == STATUS_FALHA:
            erros.append(f"{nome}: {detalhe}")
        elif status == STATUS_AVISO:
            avisos.append(f"{nome}: {detalhe}")

    if sys.version_info >= (3, 11):
        _adb(
            "python",
            STATUS_OK,
            f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        )
    else:
        _adb(
            "python",
            STATUS_FALHA,
            f"Python {sys.version_info.major}.{sys.version_info.minor} < 3.11",
        )

    git_res = executar_git(["--version"], cwd=raiz, timeout=TIMEOUT_GIT_S)
    if git_res.ok:
        _adb(
            "git",
            STATUS_OK,
            (git_res.stdout.strip().splitlines() or ["git"])[0],
        )
    else:
        _adb(
            "git",
            STATUS_FALHA,
            git_res.erro or git_res.status or "git indisponível",
        )

    cfg = config if config is not None else carregar_config(raiz)
    config_existe = (raiz / ".bora.toml").is_file()
    if cfg.erro_critico:
        _adb("bora.toml", STATUS_FALHA, cfg.erro_critico)
    elif config_existe:
        _adb("bora.toml", STATUS_OK, "configuração válida")
    else:
        _adb(
            "bora.toml",
            STATUS_INFO,
            "ausente; defaults seguros aplicados",
        )

    agente = str(cfg.dominio.agente_cli or "").strip()
    if sem_agente:
        _adb("agente_cli", STATUS_INFO, "ignorado por --sem-agente")
    elif not agente:
        _adb("agente_cli", STATUS_INFO, "não configurado em [dominio].agente_cli")
    else:
        try:
            partes_agente = shlex.split(agente)
        except ValueError as exc:
            _adb(
                "agente_cli",
                STATUS_FALHA,
                f"template inválido em [dominio].agente_cli: {exc}",
            )
            partes_agente = []
        if partes_agente:
            executavel = partes_agente[0]
            if shutil.which(executavel) is None:
                _adb(
                    "agente_cli",
                    STATUS_FALHA,
                    f"binário não encontrado: {executavel}",
                )
            else:
                check = executar_ferramenta_opcional(
                    executavel,
                    ["--version"],
                    cwd=raiz,
                    timeout=TIMEOUT_AGENTE_S,
                )
                if check.status == STATUS_FERRAMENTA_AUSENTE:
                    _adb(
                        "agente_cli",
                        STATUS_FALHA,
                        f"binário não encontrado: {executavel}",
                    )
                else:
                    _adb("agente_cli", STATUS_OK, agente)

    nome_pack = str(pack_nome or cfg.dominio.pack or "").strip()
    pack_eff = pack
    if pack_eff is None and nome_pack:
        pack_eff = carregar_pack(nome_pack, raiz, cfg)
    if pack_eff is None:
        _adb("pack", STATUS_INFO, "nenhum pack ativo configurado")
    elif not pack_eff.ok:
        _adb(
            "pack",
            STATUS_FALHA,
            f"pack inválido ({nome_pack or pack_eff.nome}): "
            + ("; ".join(pack_eff.erros) or "erro"),
        )
    else:
        _adb(
            "pack",
            STATUS_OK,
            f"{pack_eff.nome} versão {pack_eff.versao} ({pack_eff.origem})",
        )
        for ferramenta in _ferramentas_opcionais_pack(pack_eff):
            if shutil.which(ferramenta) is not None:
                _adb(
                    f"ferramenta:{ferramenta}",
                    STATUS_OK,
                    "presente",
                )
            else:
                _adb(
                    f"ferramenta:{ferramenta}",
                    STATUS_INFO,
                    "opcional ausente (informativo)",
                )

    token = os.environ.get("BORA_TELEGRAM_TOKEN", "").strip()
    chat_id = os.environ.get("BORA_TELEGRAM_CHAT_ID", "").strip()
    if token and chat_id:
        _adb("telegram", STATUS_OK, "token e chat_id configurados")
    elif token or chat_id:
        _adb(
            "telegram",
            STATUS_AVISO,
            "configuração parcial: token e chat_id devem estar ambos presentes",
        )
    else:
        _adb("telegram", STATUS_INFO, "não configurado (opcional)")

    caminho_gitignore = raiz / ".gitignore"
    if not caminho_gitignore.is_file():
        _adb(
            "durabilidade",
            STATUS_INFO,
            "sem .gitignore; docs/ciclos não está ignorado",
        )
    else:
        try:
            texto_gi = caminho_gitignore.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            _adb(
                "durabilidade",
                STATUS_FALHA,
                f"falha ao ler .gitignore: {type(exc).__name__}",
            )
        else:
            if _docs_ciclos_ignorado(texto_gi):
                _adb(
                    "durabilidade",
                    STATUS_FALHA,
                    "docs/ciclos está ignorado pelo .gitignore",
                )
            else:
                _adb("durabilidade", STATUS_OK, "docs/ciclos não está ignorado")

    bloqueado = any(item.critico for item in itens)
    return ResultadoDoctor(
        ok=not bloqueado,
        status="OK" if not bloqueado else "BLOQUEADO",
        codigo=CODIGO_BLOQUEIO if bloqueado else 0,
        projeto=str(raiz),
        itens=tuple(itens),
        erros=tuple(erros),
        avisos=tuple(avisos),
        timestamp_iso_local=timestamp,
    )


def criar_parser_doctor() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="bora doctor")
    parser.add_argument("--projeto", default=".")
    parser.add_argument("--pack", default=None)
    parser.add_argument("--sem-agente", action="store_true")
    return parser


def formatar_diagnostico(resultado: ResultadoDoctor) -> str:
    linhas = [
        f"DOCTOR: {resultado.status} (codigo {resultado.codigo})",
        f"- **Projeto:** {resultado.projeto}",
    ]
    for item in resultado.itens:
        linhas.append(f"- [{item.status}] {item.nome}: {item.detalhe}")
    return "\n".join(linhas) + "\n"


def cmd_doctor(args: Any, *, saida=None) -> int:
    resultado = diagnosticar(
        getattr(args, "projeto", "."),
        pack_nome=getattr(args, "pack", None),
        sem_agente=bool(getattr(args, "sem_agente", False)),
    )
    destino = saida if saida is not None else sys.stdout
    destino.write(formatar_diagnostico(resultado))
    return resultado.codigo


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = criar_parser_doctor()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        codigo = exc.code
        if isinstance(codigo, int) and codigo != 0:
            return 1
        raise
    return cmd_doctor(args)


if __name__ == "__main__":
    sys.exit(main())
