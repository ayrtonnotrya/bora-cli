"""Caminhos canônicos, escrita atômica durável, travas e estado protegido."""

from __future__ import annotations

import errno
import fcntl
import hashlib
import os
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Optional, Union

CODIGO_TRAVA_CONCORRENTE = 4

CAMINHO_RUNTIME = ".bora/runtime/"
CAMINHO_ARQUIVO = ".bora/arquivo/"
CAMINHO_CICLOS = "docs/ciclos/"
CAMINHO_NORMATIVA = "docs/NORMATIVA.md"
CAMINHO_EVIDENCIAS = "evidencias/"
CAMINHO_MODELO = "modelo/"
CAMINHO_SAIDA = "saida/"

DIR_RUNTIME = CAMINHO_RUNTIME
DIR_ARQUIVO = CAMINHO_ARQUIVO
DIR_CICLOS = CAMINHO_CICLOS
ARQUIVO_NORMATIVA = CAMINHO_NORMATIVA
DIR_EVIDENCIAS = CAMINHO_EVIDENCIAS
DIR_MODELO = CAMINHO_MODELO
DIR_SAIDA = CAMINHO_SAIDA

RUNTIME_DIR = Path(".bora") / "runtime"
ARQUIVO_DIR = Path(".bora") / "arquivo"
CICLOS_DIR = Path("docs") / "ciclos"
NORMATIVA_PATH = Path("docs") / "NORMATIVA.md"
EVIDENCIAS_DIR = Path("evidencias")
MODELO_DIR = Path("modelo")
SAIDA_DIR = Path("saida")

CAMINHOS_CANONICOS = {
    "runtime": CAMINHO_RUNTIME,
    "arquivo": CAMINHO_ARQUIVO,
    "ciclos": CAMINHO_CICLOS,
    "normativa": CAMINHO_NORMATIVA,
    "evidencias": CAMINHO_EVIDENCIAS,
    "modelo": CAMINHO_MODELO,
    "saida": CAMINHO_SAIDA,
}


class ArquivoJaTravadoError(RuntimeError):
    """Indica concorrência detectada em trava exclusiva não bloqueante."""

    def __init__(self, mensagem: str, caminho: Optional[Union[str, Path]] = None) -> None:
        super().__init__(mensagem)
        self.caminho = str(caminho) if caminho is not None else None
        self.codigo = CODIGO_TRAVA_CONCORRENTE


class TravaArquivo:
    """Trava exclusiva baseada em flock; liberável por contexto ou close()."""

    def __init__(self, fd: int, caminho: Path) -> None:
        self._fd: Optional[int] = fd
        self.caminho = caminho

    @property
    def fd(self) -> Optional[int]:
        return self._fd

    def fileno(self) -> int:
        if self._fd is None:
            raise ValueError("trava já liberada")
        return self._fd

    def liberar(self) -> None:
        fd = self._fd
        if fd is None:
            return
        self._fd = None
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    close = liberar

    def __enter__(self) -> "TravaArquivo":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.liberar()

    def __del__(self) -> None:
        try:
            self.liberar()
        except Exception:
            pass


def travar_arquivo_exclusivo(
    caminho: Union[str, Path], bloquear: bool = True
) -> TravaArquivo:
    """Adquire trava exclusiva via fcntl.flock.

    Com ``bloquear=False``, levanta ``ArquivoJaTravadoError`` com
    ``CODIGO_TRAVA_CONCORRENTE`` (4) quando outra execução detém a trava.
    """
    destino = Path(caminho)
    destino.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(destino, os.O_CREAT | os.O_RDWR, 0o644)
    operacao = fcntl.LOCK_EX if bloquear else fcntl.LOCK_EX | fcntl.LOCK_NB
    try:
        fcntl.flock(fd, operacao)
    except OSError as exc:
        os.close(fd)
        if exc.errno in (errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK):
            raise ArquivoJaTravadoError(
                f"arquivo já travado por outra execução: {destino}", destino
            ) from exc
        raise
    return TravaArquivo(fd, destino)


def _fsync_diretorio(diretorio: Path) -> None:
    flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    fd_dir = os.open(diretorio, flags)
    try:
        os.fsync(fd_dir)
    finally:
        os.close(fd_dir)


def escrever_texto_atomico(
    caminho: Union[str, Path], texto: str, encoding: str = "utf-8"
) -> Path:
    """Grava texto de forma atômica e durável (fsync arquivo -> replace -> fsync dir)."""
    destino = Path(caminho)
    diretorio = destino.parent if str(destino.parent) else Path(".")
    diretorio.mkdir(parents=True, exist_ok=True)
    fd, tmp_nome = tempfile.mkstemp(
        prefix=f".{destino.name}.", suffix=".tmp", dir=str(diretorio)
    )
    tmp = Path(tmp_nome)
    try:
        with os.fdopen(fd, "w", encoding=encoding, newline="") as arquivo:
            arquivo.write(texto)
            arquivo.flush()
            os.fsync(arquivo.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, destino)
        _fsync_diretorio(diretorio)
    except BaseException:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass
        raise
    return destino


def _nome_ciclo(ciclo: Union[int, str]) -> str:
    if isinstance(ciclo, int):
        return f"{ciclo:02d}"
    return str(ciclo)


def _hash_projeto(projeto: Path) -> str:
    return hashlib.sha256(str(projeto).encode("utf-8")).hexdigest()[:16]


def caminho_estado_protegido(
    projeto: Union[str, Path], ciclo: Union[int, str], nome: str
) -> Path:
    """Retorna caminho de estado protegido fora da árvore de trabalho."""
    raiz = Path(projeto).resolve()
    ciclo_txt = _nome_ciclo(ciclo)
    if (raiz / ".git").exists():
        base = raiz / ".git" / "bora" / "ciclos" / ciclo_txt
    else:
        xdg = os.environ.get("XDG_STATE_HOME", "").strip()
        base_estado = Path(xdg) if xdg else Path.home() / ".local" / "state"
        base = base_estado / "bora" / _hash_projeto(raiz) / f"ciclo-{ciclo_txt}"
    return base / nome


def timestamp_iso_local() -> str:
    """Timestamp ISO 8601 com offset do fuso horário local."""
    return datetime.now().astimezone().isoformat(timespec="seconds")
