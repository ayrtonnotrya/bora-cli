"""Operações Git seguras, branch do ciclo, commit restrito e fronteira durável."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional, Sequence, Union

from .caminhos import (
    caminho_estado_protegido,
    escrever_texto_atomico,
    timestamp_iso_local,
    travar_arquivo_exclusivo,
)
from .config import ConfigGit, ConfigProjeto, carregar_config
from .diff_semantico import capturar_diff_semantico

TIMEOUT_GIT_PADRAO_S = 60.0
CODIGO_TIMEOUT_GIT = 124
CODIGO_CONFLITO_ETAPA = 4

_EXTENSOES_SEMANTICAS = {".json", ".csv", ".xml", ".yaml", ".yml"}
_RE_RUNTIME_EFEMERO = re.compile(
    r"(?:\./)?\.bora/(?:runtime|arquivo)(?:/[^\s`'\"<>()\[\]]*)?"
)
_RE_ETP_INTERNO = re.compile(r"\bETP-[A-Za-z0-9_-]+\b")
_RE_TRAILER_INTERNO = re.compile(
    r"(?im)^[ \t]*(?:Codar-[A-Za-z0-9_-]+|DIRETRIZ_HASH|PLANO"
    r"|DELIBERACAO|MANIFESTO|DIFF DA ETAPA|TESTES EXECUTADOS"
    r"|SAIDA OBRIGATORIA|RESUMO DO IMPLEMENTADOR|Etapa|Volta|Ciclo)"
    r"[ \t]*:[ \t]*.*$"
)
_RE_TRAILER_INLINE = re.compile(r"(?i)\bCodar-[A-Za-z0-9_-]+[ \t]*:[ \t]*[^\n]*")


@dataclass(frozen=True)
class ResultadoGit:
    returncode: int
    stdout: str = ""
    stderr: str = ""
    status: str = ""
    ok: bool = False
    erro: Optional[str] = None

    def __bool__(self) -> bool:
        return self.ok

    def to_dict(self) -> dict[str, Any]:
        return {
            "returncode": self.returncode,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "status": self.status,
            "ok": self.ok,
            "erro": self.erro,
        }

    def __getitem__(self, chave: str) -> Any:
        return self.to_dict()[chave]

    def get(self, chave: str, padrao: Any = None) -> Any:
        return self.to_dict().get(chave, padrao)


@dataclass(frozen=True)
class AlteracaoGit:
    caminho: str
    status: str
    caminho_origem: Optional[str] = None

    @property
    def e_renomeacao(self) -> bool:
        return "R" in self.status or "C" in self.status

    def caminhos_afetados(self) -> tuple[str, ...]:
        if self.caminho_origem and self.caminho_origem != self.caminho:
            return (self.caminho, self.caminho_origem)
        return (self.caminho,)

    def to_dict(self) -> dict[str, Any]:
        return {
            "caminho": self.caminho,
            "status": self.status,
            "caminho_origem": self.caminho_origem,
        }


@dataclass(frozen=True)
class ResultadoReadOnly:
    ok: bool
    status: str
    violacoes: tuple[str, ...] = ()
    alteracoes: tuple[AlteracaoGit, ...] = ()
    erro: Optional[str] = None

    def __bool__(self) -> bool:
        return self.ok

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "violacoes": list(self.violacoes),
            "alteracoes": [item.to_dict() for item in self.alteracoes],
            "erro": self.erro,
        }

    def __getitem__(self, chave: str) -> Any:
        return self.to_dict()[chave]

    def get(self, chave: str, padrao: Any = None) -> Any:
        return self.to_dict().get(chave, padrao)


class ViolacaoReadOnlyError(RuntimeError):
    """Disparada quando o Read-Only Guard detecta alteração não permitida."""

    codigo = 2

    def __init__(self, resultado: ResultadoReadOnly) -> None:
        self.resultado = resultado
        self.violacoes = resultado.violacoes
        super().__init__(
            "Read-Only Guard violado: " + ", ".join(resultado.violacoes)
        )


@dataclass(frozen=True)
class ResultadoReversao:
    ok: bool
    status: str
    revertidos: tuple[str, ...] = ()
    erros: tuple[str, ...] = ()

    def __bool__(self) -> bool:
        return self.ok

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "revertidos": list(self.revertidos),
            "erros": list(self.erros),
        }

    def __getitem__(self, chave: str) -> Any:
        return self.to_dict()[chave]

    def get(self, chave: str, padrao: Any = None) -> Any:
        return self.to_dict().get(chave, padrao)


@dataclass(frozen=True)
class ResultadoBranch:
    ok: bool
    status: str
    branch: Optional[str] = None
    branch_anterior: Optional[str] = None
    branch_protegida: bool = False
    head_destacado: bool = False
    arvore_suja: bool = False
    alteracoes: tuple[AlteracaoGit, ...] = ()
    estado_path: Optional[Path] = None
    estado: Optional[Mapping[str, Any]] = None
    erro: Optional[str] = None
    avisos: tuple[str, ...] = ()

    def __bool__(self) -> bool:
        return self.ok

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "branch": self.branch,
            "branch_anterior": self.branch_anterior,
            "branch_protegida": self.branch_protegida,
            "head_destacado": self.head_destacado,
            "arvore_suja": self.arvore_suja,
            "alteracoes": [item.to_dict() for item in self.alteracoes],
            "estado_path": str(self.estado_path) if self.estado_path else None,
            "estado": dict(self.estado) if self.estado else None,
            "erro": self.erro,
            "avisos": list(self.avisos),
        }

    def __getitem__(self, chave: str) -> Any:
        return self.to_dict()[chave]

    def get(self, chave: str, padrao: Any = None) -> Any:
        return self.to_dict().get(chave, padrao)


@dataclass(frozen=True)
class ResultadoDiff:
    ok: bool
    status: str
    diff: str = ""
    resumo_semantico: str = ""
    texto: str = ""
    arquivos: tuple[str, ...] = ()
    hash: str = ""
    erro: Optional[str] = None

    def __bool__(self) -> bool:
        return self.ok

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "diff": self.diff,
            "resumo_semantico": self.resumo_semantico,
            "texto": self.texto,
            "arquivos": list(self.arquivos),
            "hash": self.hash,
            "erro": self.erro,
        }

    def __getitem__(self, chave: str) -> Any:
        return self.to_dict()[chave]

    def get(self, chave: str, padrao: Any = None) -> Any:
        return self.to_dict().get(chave, padrao)


@dataclass(frozen=True)
class OcorrenciaReferenciaEfemera:
    tipo: str
    valor: str
    linha: int

    def to_dict(self) -> dict[str, Any]:
        return {"tipo": self.tipo, "valor": self.valor, "linha": self.linha}


@dataclass(frozen=True)
class ResultadoValidacaoDuradouro:
    ok: bool
    status: str
    ocorrencias: tuple[OcorrenciaReferenciaEfemera, ...] = ()
    erros: tuple[str, ...] = ()

    def __bool__(self) -> bool:
        return self.ok

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "ocorrencias": [item.to_dict() for item in self.ocorrencias],
            "erros": list(self.erros),
        }

    def __getitem__(self, chave: str) -> Any:
        return self.to_dict()[chave]

    def get(self, chave: str, padrao: Any = None) -> Any:
        return self.to_dict().get(chave, padrao)


@dataclass(frozen=True)
class ResultadoCommit:
    ok: bool
    status: str
    commit: Optional[str] = None
    arquivos: tuple[str, ...] = ()
    arquivos_fora: tuple[str, ...] = ()
    erro: Optional[str] = None
    stdout: str = ""
    stderr: str = ""

    def __bool__(self) -> bool:
        return self.ok

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "commit": self.commit,
            "arquivos": list(self.arquivos),
            "arquivos_fora": list(self.arquivos_fora),
            "erro": self.erro,
            "stdout": self.stdout,
            "stderr": self.stderr,
        }

    def __getitem__(self, chave: str) -> Any:
        return self.to_dict()[chave]

    def get(self, chave: str, padrao: Any = None) -> Any:
        return self.to_dict().get(chave, padrao)


def _nome_ciclo(ciclo: Union[int, str]) -> str:
    if isinstance(ciclo, int):
        return f"{ciclo:02d}"
    return str(ciclo)


def _decodificar(valor: Any) -> str:
    if valor is None:
        return ""
    if isinstance(valor, bytes):
        return valor.decode("utf-8", errors="replace")
    return str(valor)


def executar_git(
    args: Union[str, Sequence[str]],
    cwd: Union[str, Path, None] = None,
    timeout: Optional[float] = TIMEOUT_GIT_PADRAO_S,
    *,
    entrada: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
) -> ResultadoGit:
    """Executa ``git`` com shell=False e timeout padrão de 60s (124 no timeout)."""
    if timeout is None:
        timeout = TIMEOUT_GIT_PADRAO_S
    if isinstance(args, str):
        argumentos = shlex.split(args)
    else:
        argumentos = [str(item) for item in args]
    comando = ["git", *argumentos]
    try:
        proc = subprocess.run(
            comando,
            cwd=str(cwd) if cwd is not None else None,
            env=dict(env) if env is not None else None,
            shell=False,
            timeout=float(timeout),
            input=entrada,
            stdin=subprocess.DEVNULL if entrada is None else None,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        return ResultadoGit(
            returncode=CODIGO_TIMEOUT_GIT,
            stdout=_decodificar(exc.stdout),
            stderr=_decodificar(exc.stderr) or "tempo limite excedido no git",
            status="TIMEOUT",
            ok=False,
            erro="tempo limite excedido no git",
        )
    except FileNotFoundError:
        return ResultadoGit(
            returncode=127,
            status="FERRAMENTA_AUSENTE",
            ok=False,
            erro="git ausente",
        )
    except OSError as exc:
        return ResultadoGit(
            returncode=1,
            status="ERRO",
            ok=False,
            erro=str(exc),
        )
    status = "OK" if proc.returncode == 0 else "ERRO"
    return ResultadoGit(
        returncode=proc.returncode,
        stdout=_decodificar(proc.stdout),
        stderr=_decodificar(proc.stderr),
        status=status,
        ok=status == "OK",
        erro=None if status == "OK" else (_decodificar(proc.stderr).strip() or None),
    )


def analisar_status_porcelain(saida: str) -> list[AlteracaoGit]:
    """Interpreta ``git status --porcelain -z -uall`` tratando renomeações/cópias."""
    tokens = saida.split("\0")
    alteracoes: list[AlteracaoGit] = []
    indice = 0
    while indice < len(tokens):
        item = tokens[indice]
        indice += 1
        if not item:
            continue
        if len(item) < 3:
            continue
        status = item[:2]
        caminho = item[3:] if len(item) > 3 and item[2] == " " else item[2:]
        origem: Optional[str] = None
        if ("R" in status or "C" in status) and indice < len(tokens):
            origem = tokens[indice]
            indice += 1
        alteracoes.append(
            AlteracaoGit(caminho=caminho, status=status, caminho_origem=origem)
        )
    return alteracoes


def status_porcelain(
    projeto: Union[str, Path] = ".",
    timeout: Optional[float] = TIMEOUT_GIT_PADRAO_S,
) -> tuple[AlteracaoGit, ...]:
    resultado = executar_git(
        ["status", "--porcelain", "-z", "-uall"], cwd=projeto, timeout=timeout
    )
    if not resultado.ok:
        return ()
    return tuple(analisar_status_porcelain(resultado.stdout))


listar_alteracoes_git = status_porcelain
detectar_alteracoes_read_only = status_porcelain


def _normalizar_rel_path(caminho: Union[str, Path]) -> Optional[str]:
    bruto = str(caminho).replace("\\", "/").strip()
    if not bruto or bruto.startswith("/") or re.match(r"^[A-Za-z]:/", bruto):
        return None
    partes = [parte for parte in bruto.split("/") if parte not in ("", ".")]
    if not partes or any(parte == ".." for parte in partes):
        return None
    return "/".join(partes)


def _e_caminho_efemero(caminho: str) -> bool:
    normalizado = str(caminho).replace("\\", "/")
    while normalizado.startswith("./"):
        normalizado = normalizado[2:]
    if normalizado.startswith(".bora/runtime/") or normalizado == ".bora/runtime":
        return True
    if normalizado.startswith(".bora/arquivo/") or normalizado == ".bora/arquivo":
        return True
    partes = normalizado.split("/")
    if any(
        parte
        in (
            "__pycache__",
            ".pytest_cache",
            ".mypy_cache",
            ".ruff_cache",
        )
        for parte in partes
    ):
        return True
    if normalizado.endswith((".pyc", ".pyo")) or normalizado == ".coverage":
        return True
    return False


def _filtrar_efemeras(
    alteracoes: Iterable[AlteracaoGit],
) -> tuple[AlteracaoGit, ...]:
    return tuple(
        item
        for item in alteracoes
        if not any(_e_caminho_efemero(path) for path in item.caminhos_afetados())
    )


def _caminho_em_diretorio(caminho: str, diretorio: str) -> bool:
    alvo = diretorio.replace("\\", "/").strip("/")
    normal = caminho.replace("\\", "/").strip("/")
    if not alvo:
        return False
    return normal == alvo or normal.startswith(alvo + "/")


def estado_read_only(projeto: Union[str, Path] = ".") -> dict[str, str]:
    estado: dict[str, str] = {}
    for alteracao in _filtrar_efemeras(status_porcelain(projeto)):
        for caminho in alteracao.caminhos_afetados():
            estado[caminho] = alteracao.status
    return estado


capturar_estado_read_only = estado_read_only


def verificar_read_only_guard(
    projeto: Union[str, Path] = ".",
    estado_inicial: Optional[Mapping[str, str]] = None,
    *,
    permitidos: Union[str, Sequence[str]] = (),
    protegidos: Optional[Sequence[str]] = None,
    diretorios_evidencias: Union[str, Sequence[str]] = ("evidencias",),
) -> ResultadoReadOnly:
    inicial = dict(estado_inicial or {})
    if isinstance(permitidos, str):
        permitidos = (permitidos,)
    if isinstance(diretorios_evidencias, str):
        diretorios_evidencias = (diretorios_evidencias,)
    atual = estado_read_only(projeto)
    alteracoes = _filtrar_efemeras(status_porcelain(projeto))
    if protegidos is None:
        base_protegidos = [
            *[str(item) for item in diretorios_evidencias],
            "docs/NORMATIVA.md",
            ".bora.toml",
        ]
    else:
        base_protegidos = [str(item) for item in protegidos]
    violacoes: list[str] = []
    for caminho in sorted(atual):
        if _e_caminho_efemero(caminho):
            continue
        if caminho in inicial and inicial[caminho] == atual[caminho]:
            continue
        protegido = any(
            _caminho_em_diretorio(caminho, item) for item in base_protegidos
        )
        if protegido:
            if caminho not in violacoes:
                violacoes.append(caminho)
            continue
        if permitidos and caminho_permitido_na_etapa(caminho, permitidos):
            continue
        if caminho not in violacoes:
            violacoes.append(caminho)
    return ResultadoReadOnly(
        ok=not violacoes,
        status="LIMPO" if not violacoes else "VIOLADO",
        violacoes=tuple(violacoes),
        alteracoes=alteracoes,
        erro=None if not violacoes else "alterações detectadas em modo read-only",
    )


verificar_read_only = verificar_read_only_guard
snapshot_read_only = estado_read_only


class ReadOnlyGuard:
    """Guarda de contexto que valida ausência de mutações entre snapshots."""

    def __init__(
        self,
        projeto: Union[str, Path] = ".",
        *,
        permitidos: Union[str, Sequence[str]] = (),
        protegidos: Optional[Sequence[str]] = None,
        diretorios_evidencias: Union[str, Sequence[str]] = ("evidencias",),
    ) -> None:
        self.projeto = Path(projeto)
        self.permitidos = (
            (permitidos,) if isinstance(permitidos, str) else tuple(permitidos)
        )
        self.protegidos = tuple(protegidos) if protegidos is not None else None
        self.diretorios_evidencias = (
            (diretorios_evidencias,)
            if isinstance(diretorios_evidencias, str)
            else tuple(diretorios_evidencias)
        )
        self.estado_inicial: dict[str, str] = {}
        self.resultado: Optional[ResultadoReadOnly] = None

    def __enter__(self) -> "ReadOnlyGuard":
        self.estado_inicial = estado_read_only(self.projeto)
        return self

    def verificar(self) -> ResultadoReadOnly:
        self.resultado = verificar_read_only_guard(
            self.projeto,
            self.estado_inicial,
            permitidos=self.permitidos,
            protegidos=self.protegidos,
            diretorios_evidencias=self.diretorios_evidencias,
        )
        return self.resultado

    def __exit__(self, exc_type, exc, tb) -> bool:
        if exc_type is not None:
            return False
        resultado = self.verificar()
        if not resultado.ok:
            raise ViolacaoReadOnlyError(resultado)
        return False


def _remover_diretorios_pais_vazios(caminho: Path, raiz: Path) -> None:
    atual = caminho.parent
    raiz_resolvida = raiz.resolve()
    while True:
        try:
            if atual.resolve() == raiz_resolvida:
                break
        except OSError:
            break
        if raiz_resolvida not in atual.resolve().parents:
            break
        if atual.is_symlink():
            break
        try:
            atual.rmdir()
        except OSError:
            break
        atual = atual.parent


def reverter_arquivos(
    projeto: Union[str, Path],
    caminhos: Union[str, Path, Iterable[Union[str, Path]]],
) -> ResultadoReversao:
    """Reverte arquivos rastreados/não rastreados e remove diretórios vazios criados."""
    raiz = Path(projeto)
    if isinstance(caminhos, (str, Path)):
        caminhos = [caminhos]
    revertidos: list[str] = []
    erros: list[str] = []
    head = executar_git(["rev-parse", "--verify", "HEAD"], cwd=raiz)
    tem_head = head.ok
    for item in caminhos:
        rel = _normalizar_rel_path(item)
        if rel is None:
            erros.append(f"caminho inválido: {item}")
            continue
        em_head = False
        if tem_head:
            em_head = (
                executar_git(["cat-file", "-e", f"HEAD:{rel}"], cwd=raiz).returncode
                == 0
            )
        no_indice = (
            executar_git(
                ["ls-files", "--error-unmatch", "--", rel], cwd=raiz
            ).returncode
            == 0
        )
        if em_head:
            res = executar_git(
                [
                    "restore",
                    "--source=HEAD",
                    "--staged",
                    "--worktree",
                    "--",
                    rel,
                ],
                cwd=raiz,
            )
            if res.returncode != 0:
                executar_git(["reset", "-q", "HEAD", "--", rel], cwd=raiz)
                res = executar_git(["checkout", "HEAD", "--", rel], cwd=raiz)
            if res.returncode != 0:
                erros.append(f"falha ao reverter {rel}: {res.stderr.strip()}")
                continue
            revertidos.append(rel)
            continue
        if no_indice:
            remocao_indice = executar_git(
                ["rm", "--cached", "-f", "-q", "--", rel], cwd=raiz
            )
            if remocao_indice.returncode != 0:
                executar_git(["reset", "-q", "--", rel], cwd=raiz)
        destino = raiz / rel
        try:
            if destino.is_symlink() or destino.is_file():
                destino.unlink()
            elif destino.is_dir():
                shutil.rmtree(destino)
        except OSError as exc:
            erros.append(f"falha ao remover {rel}: {exc}")
            continue
        _remover_diretorios_pais_vazios(destino, raiz)
        revertidos.append(rel)
    return ResultadoReversao(
        ok=not erros,
        status="OK" if not erros else "ERRO",
        revertidos=tuple(revertidos),
        erros=tuple(erros),
    )


def _resolver_config_git(
    projeto: Union[str, Path], config: Optional[Any]
) -> ConfigProjeto:
    if isinstance(config, ConfigProjeto):
        return config
    if isinstance(config, (str, Path)):
        return carregar_config(config)
    if isinstance(config, Mapping):
        git_raw = config.get("git", {})
        if isinstance(git_raw, Mapping):
            protegidas = git_raw.get("branch_protegida", ("main",))
            if isinstance(protegidas, str):
                protegidas = (protegidas,)
            return ConfigProjeto(
                git=ConfigGit(
                    branch_protegida=tuple(str(item) for item in protegidas),
                    isolar_branch=bool(git_raw.get("isolar_branch", True)),
                    push_auto=bool(git_raw.get("push_auto", False)),
                )
            )
        return ConfigProjeto()
    caminho = Path(projeto) / ".bora.toml"
    if caminho.exists():
        return carregar_config(caminho)
    return ConfigProjeto()


def caminho_estado_branch(
    projeto: Union[str, Path], ciclo: Union[int, str]
) -> Path:
    return caminho_estado_protegido(projeto, ciclo, "git_branch.json")


def _branch_atual(projeto: Union[str, Path]) -> tuple[Optional[str], bool, str]:
    res = executar_git(
        ["symbolic-ref", "--quiet", "--short", "HEAD"], cwd=projeto
    )
    if res.returncode == 0 and res.stdout.strip():
        return res.stdout.strip(), False, res.stdout.strip()
    head = executar_git(["rev-parse", "--short", "HEAD"], cwd=projeto)
    return None, True, head.stdout.strip() if head.ok else ""


def validar_branch_commit(
    projeto: Union[str, Path] = ".",
    configuracoes: Optional[Any] = None,
    *,
    config: Optional[Any] = None,
    branch: Optional[str] = None,
) -> ResultadoGit:
    """Recusa commit quando o branch atual está em ``git.branch_protegida``."""
    cfg = _resolver_config_git(projeto, config if config is not None else configuracoes)
    atual = branch
    if atual is None:
        atual_res, _, _ = _branch_atual(projeto)
        atual = atual_res
    protegidas = tuple(cfg.git.branch_protegida)
    if atual and atual in protegidas:
        return ResultadoGit(
            returncode=1,
            stdout=atual,
            status="BRANCH_PROTEGIDA",
            ok=False,
            erro=f"commit recusado em branch protegido: {atual}",
        )
    return ResultadoGit(
        returncode=0,
        stdout=atual or "",
        status="OK",
        ok=True,
    )


def preparar_branch_ciclo(
    projeto: Union[str, Path],
    ciclo: Union[int, str],
    *,
    branch: Optional[str] = None,
    nome_branch: Optional[str] = None,
    config: Optional[Any] = None,
    estado_path: Optional[Union[str, Path]] = None,
) -> ResultadoBranch:
    """Prepara branch do ciclo sem checkout forçado e persiste estado sob trava."""
    raiz = Path(projeto)
    cfg = _resolver_config_git(raiz, config)
    protegidas = tuple(cfg.git.branch_protegida)
    desejado = branch or nome_branch or f"bora/ciclo-{_nome_ciclo(ciclo)}"
    caminho_estado = (
        Path(estado_path)
        if estado_path is not None
        else caminho_estado_branch(raiz, ciclo)
    )
    lock_path = Path(str(caminho_estado) + ".lock")
    dentro_git = executar_git(["rev-parse", "--is-inside-work-tree"], cwd=raiz)
    if not dentro_git.ok or dentro_git.stdout.strip() != "true":
        return ResultadoBranch(
            ok=False,
            status="NAO_E_REPOSITORIO_GIT",
            erro="projeto não é repositório Git",
        )
    if desejado in protegidas:
        return ResultadoBranch(
            ok=False,
            status="BRANCH_PROTEGIDA",
            branch=desejado,
            branch_protegida=True,
            erro=f"branch de ciclo não pode ser protegido: {desejado}",
        )
    with travar_arquivo_exclusivo(lock_path, bloquear=False):
        alteracoes = _filtrar_efemeras(status_porcelain(raiz))
        arvore_suja = bool(alteracoes)
        branch_inicial, head_destacado, head_ref = _branch_atual(raiz)
        branch_final = branch_inicial
        status = "OK"
        ok = True
        erro: Optional[str] = None
        avisos: list[str] = []
        if branch_inicial == desejado:
            status = "OK"
        elif not cfg.git.isolar_branch:
            status = "OK_SEM_ISOLAMENTO"
            branch_final = branch_inicial
            avisos.append("isolamento de branch desativado por configuração")
        else:
            existe = executar_git(
                ["show-ref", "--verify", "--quiet", f"refs/heads/{desejado}"],
                cwd=raiz,
            )
            if existe.returncode == 0:
                checkout = executar_git(["checkout", desejado], cwd=raiz)
            else:
                checkout = executar_git(["checkout", "-b", desejado], cwd=raiz)
            if checkout.returncode != 0:
                ok = False
                status = "BLOQUEADO_CHECKOUT"
                erro = checkout.stderr.strip() or checkout.stdout.strip()
                branch_final = branch_inicial
            else:
                branch_final = desejado
                status = "OK"
        branch_final_protegida = bool(
            branch_final is not None and branch_final in protegidas
        )
        estado: dict[str, Any] = {
            "schema_version": 1,
            "ciclo": _nome_ciclo(ciclo),
            "branch": branch_final or "",
            "branch_anterior": branch_inicial or "",
            "branch_protegida": branch_final_protegida,
            "pode_commitar": not branch_final_protegida,
            "head_destacado": head_destacado,
            "head_referencia": head_ref,
            "arvore_suja": arvore_suja,
            "alteracoes": [item.to_dict() for item in alteracoes],
            "status": status,
            "timestamp_iso_local": timestamp_iso_local(),
        }
        conteudo = json.dumps(estado, ensure_ascii=False, sort_keys=True, indent=2)
        escrever_texto_atomico(caminho_estado, conteudo + "\n")
        return ResultadoBranch(
            ok=ok,
            status=status,
            branch=branch_final,
            branch_anterior=branch_inicial,
            branch_protegida=branch_final_protegida,
            head_destacado=head_destacado,
            arvore_suja=arvore_suja,
            alteracoes=alteracoes,
            estado_path=caminho_estado,
            estado=estado,
            erro=erro,
            avisos=tuple(avisos),
        )


def caminhos_alvos(
    alvos: Union[str, Path, Iterable[str], None],
) -> tuple[str, ...]:
    """Normaliza alvos de etapa a partir de lista, texto ou trecho de plano."""
    if alvos is None:
        return ()
    if isinstance(alvos, Path):
        alvos = str(alvos)
    brutos: list[str] = []
    if isinstance(alvos, str):
        if "`" in alvos:
            brutos.extend(re.findall(r"`([^`]+)`", alvos))
        else:
            for linha in alvos.splitlines():
                linha = re.sub(
                    r"^\s*(?:Alvos(?: e Wiring Real)?|Arquivos?)[^:]*:\s*",
                    "",
                    linha,
                    flags=re.IGNORECASE,
                )
                for parte in re.split(r"[,;]", linha):
                    limpo = parte.strip().lstrip("-* ").strip()
                    if limpo:
                        brutos.append(limpo)
    else:
        for item in alvos:
            texto = str(item)
            if "`" in texto:
                brutos.extend(re.findall(r"`([^`]+)`", texto))
            else:
                brutos.append(texto)
    resultado: list[str] = []
    for bruto in brutos:
        valor = bruto.strip().strip("`").strip().strip("\"'").strip()
        if " (" in valor:
            valor = valor.split(" (", 1)[0].strip()
        valor = valor.replace("\\", "/")
        while valor.startswith("./"):
            valor = valor[2:]
        if not valor:
            continue
        if valor.endswith("/") and len(valor) > 1:
            normalizado = valor.rstrip("/") + "/"
        else:
            normalizado = valor.strip("/")
        if normalizado and normalizado not in resultado:
            resultado.append(normalizado)
    return tuple(resultado)


def _alvo_corresponde(caminho: str, alvo: str) -> bool:
    alvo_norm = alvo.replace("\\", "/")
    if alvo_norm.startswith("./"):
        alvo_norm = alvo_norm[2:]
    eh_diretorio = alvo_norm.endswith("/")
    base = alvo_norm.rstrip("/")
    if not base:
        return False
    if caminho == base:
        return True
    if eh_diretorio and caminho.startswith(base + "/"):
        return True
    return False


def caminho_permitido_na_etapa(
    caminho: Union[str, Path],
    alvos: Union[str, Path, Iterable[str], None],
) -> bool:
    """Valida se o caminho pertence aos alvos da etapa (fail-closed)."""
    normalizado = _normalizar_rel_path(caminho)
    if normalizado is None:
        return False
    if _e_caminho_efemero(normalizado):
        return False
    lista = caminhos_alvos(alvos)
    if not lista:
        return False
    return any(_alvo_corresponde(normalizado, alvo) for alvo in lista)


def _separar_blocos_diff(texto: str) -> dict[str, tuple[str, str]]:
    blocos: dict[str, tuple[str, str]] = {}
    atual_novo: Optional[str] = None
    atual_velho: Optional[str] = None
    buffer: list[str] = []

    def _flush() -> None:
        nonlocal buffer, atual_novo, atual_velho
        if atual_novo is not None:
            blocos[atual_novo] = (
                atual_velho or atual_novo,
                "".join(buffer),
            )
        buffer = []
        atual_novo = None
        atual_velho = None

    for linha in texto.splitlines(keepends=True):
        if linha.startswith("diff --git "):
            _flush()
            resto = linha.strip().split(" ", 2)[-1]
            partes = resto.split(" a/", 1)
            if len(partes) == 2 and " b/" in partes[1]:
                velho, novo = partes[1].split(" b/", 1)
            elif " b/" in linha:
                velho, novo = linha.strip().split(" b/", 1)[0].split(" a/", 1)[-1], linha.strip().split(" b/", 1)[1]
            else:
                velho = novo = linha.strip()
            atual_velho = velho.strip()
            atual_novo = novo.strip()
            buffer = [linha]
        elif atual_novo is not None:
            buffer.append(linha)
    _flush()
    return blocos


def extrair_arquivos_diff(texto: Union[str, ResultadoDiff]) -> tuple[str, ...]:
    if isinstance(texto, ResultadoDiff):
        conteudo = texto.diff or texto.texto
    else:
        conteudo = str(texto or "")
    blocos = _separar_blocos_diff(conteudo)
    resultado: list[str] = []
    for novo, (velho, bloco) in blocos.items():
        for candidato in (novo, velho):
            if candidato and candidato != "/dev/null" and candidato not in resultado:
                resultado.append(candidato)
        for casou in re.finditer(r"(?m)^rename from (.+)$", bloco):
            valor = casou.group(1).strip()
            if valor and valor not in resultado:
                resultado.append(valor)
    return tuple(resultado)


def capturar_diff(
    projeto: Union[str, Path] = ".",
    base: Optional[str] = None,
    caminhos: Optional[Sequence[Union[str, Path]]] = None,
    *,
    staged: bool = False,
    incluir_semantico: bool = True,
) -> ResultadoDiff:
    """Captura diff textual e anexa resumo semântico determinístico."""
    raiz = Path(projeto)
    head = executar_git(["rev-parse", "--verify", "HEAD"], cwd=raiz)
    tem_head = head.ok
    argumentos = ["diff", "--no-color", "--no-ext-diff"]
    if base:
        argumentos.append(str(base))
    elif tem_head:
        argumentos.append("HEAD")
    if staged:
        argumentos.append("--cached")
    if caminhos:
        normalizados = [
            valor
            for valor in (_normalizar_rel_path(item) for item in caminhos)
            if valor
        ]
        if normalizados:
            argumentos.extend(["--", *normalizados])
    resultado = executar_git(argumentos, cwd=raiz)
    if resultado.returncode not in (0, 1):
        return ResultadoDiff(
            ok=False,
            status="ERRO",
            diff=resultado.stdout,
            texto=resultado.stdout,
            erro=resultado.stderr.strip() or "falha ao capturar diff",
        )
    texto_diff = resultado.stdout
    blocos = _separar_blocos_diff(texto_diff)
    arquivos: list[str] = []
    for novo, (velho, _) in blocos.items():
        if novo and novo not in arquivos:
            arquivos.append(novo)
        if velho and velho != novo and velho not in arquivos:
            arquivos.append(velho)
    secoes: list[str] = []
    if incluir_semantico:
        for novo, (velho, _) in blocos.items():
            extensao = Path(novo).suffix.lower()
            if extensao not in _EXTENSOES_SEMANTICAS:
                continue
            anterior = ""
            if tem_head:
                antigo = executar_git(
                    ["show", f"HEAD:{velho}"], cwd=raiz
                )
                if antigo.returncode == 0:
                    anterior = antigo.stdout
            caminho_novo = raiz / novo
            novo_conteudo = ""
            if caminho_novo.is_file():
                try:
                    novo_conteudo = caminho_novo.read_text(
                        encoding="utf-8", errors="replace"
                    )
                except OSError:
                    novo_conteudo = ""
            resumo = capturar_diff_semantico(
                anterior or None,
                novo_conteudo or None,
                extensao,
            )
            secoes.append(f"## diff semântico: {novo}\n{resumo}")
    resumo_semantico = "\n".join(secoes)
    texto = texto_diff
    if resumo_semantico:
        if texto and not texto.endswith("\n"):
            texto += "\n"
        texto += ("\n" if texto else "") + resumo_semantico
        if not texto.endswith("\n"):
            texto += "\n"
    return ResultadoDiff(
        ok=True,
        status="OK",
        diff=texto_diff,
        resumo_semantico=resumo_semantico,
        texto=texto,
        arquivos=tuple(arquivos),
        hash=hashlib.sha256(texto.encode("utf-8")).hexdigest(),
    )


def arquivos_alterados_entre_diffs(
    diff_anterior: Union[str, ResultadoDiff, None],
    diff_atual: Union[str, ResultadoDiff, None],
) -> set[str]:
    """Retorna arquivos cujo bloco de diff mudou entre dois snapshots."""
    if isinstance(diff_anterior, (list, tuple, set, frozenset)) or isinstance(
        diff_atual, (list, tuple, set, frozenset)
    ):
        anteriores = set(map(str, diff_anterior or ()))
        atuais = set(map(str, diff_atual or ()))
        return anteriores.symmetric_difference(atuais)
    texto_anterior = (
        diff_anterior.texto
        if isinstance(diff_anterior, ResultadoDiff)
        else str(diff_anterior or "")
    )
    texto_atual = (
        diff_atual.texto
        if isinstance(diff_atual, ResultadoDiff)
        else str(diff_atual or "")
    )
    blocos_anteriores = _separar_blocos_diff(texto_anterior)
    blocos_atuais = _separar_blocos_diff(texto_atual)
    alterados: set[str] = set()
    for caminho in set(blocos_anteriores) | set(blocos_atuais):
        bloco_a = blocos_anteriores.get(caminho)
        bloco_b = blocos_atuais.get(caminho)
        if bloco_a != bloco_b:
            alterados.add(caminho)
    return alterados


def detectar_referencias_efemeras(
    texto: str,
) -> tuple[OcorrenciaReferenciaEfemera, ...]:
    conteudo = str(texto or "")
    ocorrencias: list[OcorrenciaReferenciaEfemera] = []
    for padrao, tipo in (
        (_RE_RUNTIME_EFEMERO, "runtime"),
        (_RE_ETP_INTERNO, "etapa_interna"),
        (_RE_TRAILER_INTERNO, "trailer_interno"),
        (_RE_TRAILER_INLINE, "trailer_interno"),
    ):
        for casou in padrao.finditer(conteudo):
            inicio = casou.start()
            linha = conteudo.count("\n", 0, inicio) + 1
            ocorrencias.append(
                OcorrenciaReferenciaEfemera(
                    tipo=tipo,
                    valor=casou.group(0).strip(),
                    linha=linha,
                )
            )
    ocorrencias.sort(key=lambda item: (item.linha, item.tipo, item.valor))
    vistos: set[tuple[str, str, int]] = set()
    unicas: list[OcorrenciaReferenciaEfemera] = []
    for item in ocorrencias:
        chave = (item.tipo, item.valor, item.linha)
        if chave in vistos:
            continue
        vistos.add(chave)
        unicas.append(item)
    return tuple(unicas)


referencias_efemeras = detectar_referencias_efemeras


def validar_referencias_duradouras(texto: str) -> ResultadoValidacaoDuradouro:
    ocorrencias = detectar_referencias_efemeras(texto)
    erros = tuple(
        f"{item.tipo} na linha {item.linha}" for item in ocorrencias
    )
    return ResultadoValidacaoDuradouro(
        ok=not ocorrencias,
        status="LIMPO" if not ocorrencias else "REFERENCIA_EFEMERA",
        ocorrencias=ocorrencias,
        erros=erros,
    )


validar_referencias_efemeras = validar_referencias_duradouras


def sanear_referencias_duradouras(
    texto: str,
    *,
    ciclo: Union[int, str, None] = None,
    referencia_duravel: Optional[str] = None,
) -> str:
    """Remove trailers efêmeros e aponta referências internas ao manifesto durável."""
    original = str(texto or "")
    if not detectar_referencias_efemeras(original):
        return original
    destino = referencia_duravel
    if destino is None:
        ciclo_txt = _nome_ciclo(ciclo) if ciclo is not None else "XX"
        destino = f"docs/ciclos/ciclo-{ciclo_txt}/manifesto.md"
    limpo = _RE_TRAILER_INTERNO.sub("", original)
    limpo = _RE_TRAILER_INLINE.sub("", limpo)
    limpo = _RE_RUNTIME_EFEMERO.sub(destino, limpo)
    limpo = _RE_ETP_INTERNO.sub(destino, limpo)
    limpo = re.sub(r"\n{3,}", "\n\n", limpo)
    return limpo.strip()


sanear_referencias_efemeras = sanear_referencias_duradouras


def commit_atomico(
    projeto: Union[str, Path],
    caminhos: Union[str, Iterable[str]],
    mensagem: str,
    *,
    alvos: Union[str, Iterable[str], None] = None,
    config: Optional[Any] = None,
    permitir_extras: bool = False,
) -> ResultadoCommit:
    """Commita somente os caminhos permitidos, recusando branch protegido e efêmeros."""
    raiz = Path(projeto)
    validacao_mensagem = validar_referencias_duradouras(mensagem)
    if not validacao_mensagem.ok:
        return ResultadoCommit(
            ok=False,
            status="MENSAGEM_EFEMERA",
            erro="mensagem contém referências efêmeras/internas",
        )
    if not str(mensagem or "").strip():
        return ResultadoCommit(
            ok=False, status="MENSAGEM_VAZIA", erro="mensagem vazia"
        )
    branch_ok = validar_branch_commit(raiz, config=config)
    if not branch_ok.ok:
        return ResultadoCommit(
            ok=False,
            status=branch_ok.status,
            erro=branch_ok.erro,
            stdout=branch_ok.stdout,
            stderr=branch_ok.stderr,
        )
    lista = caminhos_alvos(caminhos)
    if not lista:
        return ResultadoCommit(
            ok=False, status="SEM_ALTERACOES", erro="nenhum caminho informado"
        )
    efemeros = [item for item in lista if _e_caminho_efemero(item)]
    if efemeros:
        return ResultadoCommit(
            ok=False,
            status="CAMINHO_EFEMERO",
            arquivos=tuple(lista),
            arquivos_fora=tuple(efemeros),
            erro="caminho efêmero não pode ser commitado",
        )
    if alvos is not None and not permitir_extras:
        fora = [
            item
            for item in lista
            if not caminho_permitido_na_etapa(item, alvos)
        ]
        if fora:
            return ResultadoCommit(
                ok=False,
                status="CAMINHO_FORA_DOS_ALVOS",
                arquivos=tuple(lista),
                arquivos_fora=tuple(fora),
                erro="caminho fora dos alvos da etapa",
            )
    add = executar_git(["add", "-A", "--", *lista], cwd=raiz)
    if not add.ok:
        return ResultadoCommit(
            ok=False,
            status="ERRO_ADD",
            arquivos=tuple(lista),
            erro=add.stderr.strip() or "falha no git add",
            stdout=add.stdout,
            stderr=add.stderr,
        )
    staged = executar_git(
        ["diff", "--cached", "--name-only", "-z", "--", *lista], cwd=raiz
    )
    if staged.ok and not staged.stdout.strip("\0\n"):
        return ResultadoCommit(
            ok=False,
            status="SEM_ALTERACOES",
            arquivos=tuple(lista),
            erro="nenhuma alteração preparada nos alvos",
        )
    commit = executar_git(["commit", "-m", mensagem, "--", *lista], cwd=raiz)
    if not commit.ok:
        return ResultadoCommit(
            ok=False,
            status="ERRO_COMMIT",
            arquivos=tuple(lista),
            erro=commit.stderr.strip() or commit.stdout.strip() or "falha no commit",
            stdout=commit.stdout,
            stderr=commit.stderr,
        )
    hash_res = executar_git(["rev-parse", "HEAD"], cwd=raiz)
    return ResultadoCommit(
        ok=True,
        status="OK",
        commit=hash_res.stdout.strip() if hash_res.ok else None,
        arquivos=tuple(lista),
        stdout=commit.stdout,
        stderr=commit.stderr,
    )
