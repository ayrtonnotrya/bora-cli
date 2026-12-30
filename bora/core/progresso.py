"""Sinal de vida periódico (heartbeat) para execuções longas."""

from __future__ import annotations

import os
import re
import sys
import threading
from pathlib import Path
from typing import Callable, Optional, TextIO, Union

INTERVALO_PADRAO_S = 30.0
_REGEX_ANSI = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")


def remover_codigos_ansi(texto: str) -> str:
    """Remove sequências de escape ANSI de um texto."""
    return _REGEX_ANSI.sub("", texto)


def intervalo_heartbeat() -> float:
    """Lê ``BORA_HEARTBEAT`` em segundos; 0 desativa o sinal de vida."""
    bruto = os.environ.get("BORA_HEARTBEAT")
    if bruto is None or not bruto.strip():
        return INTERVALO_PADRAO_S
    try:
        valor = float(bruto.strip())
    except ValueError:
        return INTERVALO_PADRAO_S
    if valor < 0:
        return INTERVALO_PADRAO_S
    return valor


def ler_ultima_linha_log(caminho: Union[str, Path]) -> str:
    """Lê com segurança a última linha não vazia do log, sem códigos ANSI."""
    if caminho is None:
        return ""
    try:
        with open(caminho, "rb") as arquivo:
            arquivo.seek(0, os.SEEK_END)
            tamanho = arquivo.tell()
            if tamanho <= 0:
                return ""
            janela = min(tamanho, 65536)
            arquivo.seek(tamanho - janela)
            dados = arquivo.read(janela)
    except (OSError, ValueError):
        return ""
    texto = dados.decode("utf-8", errors="replace")
    for linha in reversed(texto.splitlines()):
        limpa = remover_codigos_ansi(linha).strip()
        if limpa:
            return limpa
    return ""


class SinalDeVida:
    """Emite heartbeat periódico em thread daemon durante execuções."""

    def __init__(
        self,
        caminho_log: Union[str, Path, None] = None,
        intervalo_s: Optional[float] = None,
        saida: Optional[TextIO] = None,
        callback: Optional[Callable[[str], None]] = None,
        *,
        log_path: Union[str, Path, None] = None,
    ) -> None:
        caminho = caminho_log if caminho_log is not None else log_path
        self.caminho_log: Optional[Path] = Path(caminho) if caminho else None
        self.saida: TextIO = saida if saida is not None else sys.stderr
        self.callback = callback
        if intervalo_s is None:
            self.intervalo = intervalo_heartbeat()
        else:
            self.intervalo = float(intervalo_s)
        self.ativo: bool = self.intervalo > 0
        self._evento = threading.Event()
        self.thread: Optional[threading.Thread] = None

    @property
    def rodando(self) -> bool:
        return bool(self.thread is not None and self.thread.is_alive())

    def _formatar(self) -> str:
        if self.caminho_log is not None:
            ultima = ler_ultima_linha_log(self.caminho_log)
            if ultima:
                return f"[progresso] {ultima}"
        return "[progresso] execução em andamento"

    def _emitir(self) -> None:
        mensagem = self._formatar()
        if self.callback is not None:
            try:
                self.callback(mensagem)
            except Exception:
                pass
            return
        try:
            self.saida.write(mensagem + "\n")
            self.saida.flush()
        except (OSError, ValueError):
            pass

    def _laco(self) -> None:
        while not self._evento.wait(self.intervalo):
            self._emitir()

    def iniciar(self) -> "SinalDeVida":
        if not self.ativo or self.rodando:
            return self
        self._evento.clear()
        self.thread = threading.Thread(
            target=self._laco,
            name="bora-sinal-de-vida",
            daemon=True,
        )
        self.thread.start()
        return self

    start = iniciar

    def parar(self, timeout: float = 1.0) -> None:
        self._evento.set()
        thread = self.thread
        if thread is not None and thread.is_alive():
            if thread is not threading.current_thread():
                thread.join(timeout=timeout)
        self.thread = None

    stop = parar

    def __enter__(self) -> "SinalDeVida":
        return self.iniciar()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.parar()
