"""Renderização de terminal com suporte a rich, ANSI e texto puro."""

from __future__ import annotations

import io
import os
import sys
from typing import Any, Iterable, Mapping, Optional, Sequence, TextIO, Union

MODOS_VALIDOS = ("rich", "ansi", "plain")

try:  # pragma: no cover - disponibilidade opcional em tempo de import
    import rich as _rich  # noqa: F401

    _RICH_DISPONIVEL = True
except Exception:  # pragma: no cover
    _RICH_DISPONIVEL = False


def _ambiente(ambiente: Optional[Mapping[str, str]]) -> Mapping[str, str]:
    return os.environ if ambiente is None else ambiente


def _isatty(stream: TextIO) -> bool:
    try:
        return bool(stream.isatty())
    except (AttributeError, ValueError):
        return False


def detectar_modo_terminal(
    stream: Optional[TextIO] = None,
    ambiente: Optional[Mapping[str, str]] = None,
) -> str:
    """Resolve o modo de renderização respeitando ambiente e TTY."""
    env = _ambiente(ambiente)
    alvo = stream if stream is not None else sys.stdout
    no_color = env.get("NO_COLOR") is not None
    term_dumb = str(env.get("TERM", "")).strip().lower() == "dumb"
    solicitado = str(env.get("BORA_TERMINAL", "")).strip().lower()

    if solicitado in ("plain", "texto", "text", "puro"):
        return "plain"
    if solicitado == "ansi":
        if no_color or term_dumb:
            return "plain"
        return "ansi"
    if solicitado == "rich":
        if term_dumb:
            return "plain"
        if _RICH_DISPONIVEL:
            return "rich"
        return "plain" if no_color else "ansi"
    if no_color or term_dumb or not _isatty(alvo):
        return "plain"
    if _RICH_DISPONIVEL:
        return "rich"
    return "ansi"


modo_terminal = detectar_modo_terminal


def _resolver_modo(
    modo: Optional[str],
    stream: Optional[TextIO],
    ambiente: Optional[Mapping[str, str]],
) -> str:
    if modo is None:
        return detectar_modo_terminal(stream=stream, ambiente=ambiente)
    normalizado = str(modo).strip().lower()
    if normalizado in ("texto", "text", "puro"):
        return "plain"
    if normalizado in MODOS_VALIDOS:
        env = _ambiente(ambiente)
        no_color = env.get("NO_COLOR") is not None
        term_dumb = str(env.get("TERM", "")).strip().lower() == "dumb"
        if normalizado == "ansi" and (no_color or term_dumb):
            return "plain"
        if normalizado == "rich" and term_dumb:
            return "plain"
        return normalizado
    return detectar_modo_terminal(stream=stream, ambiente=ambiente)


def suporta_cor(
    modo: Optional[str] = None,
    stream: Optional[TextIO] = None,
    ambiente: Optional[Mapping[str, str]] = None,
) -> bool:
    resolvido = _resolver_modo(modo, stream, ambiente)
    if resolvido == "plain":
        return False
    env = _ambiente(ambiente)
    if env.get("NO_COLOR") is not None:
        return False
    return True


def _console_rich(no_color: bool) -> Any:
    from rich.console import Console

    buffer = io.StringIO()
    return Console(
        file=buffer,
        width=80,
        force_terminal=True,
        color_system=None if no_color else "standard",
        no_color=no_color,
        highlight=False,
        record=False,
    )


def _ambiente_no_color(ambiente: Optional[Mapping[str, str]]) -> bool:
    return _ambiente(ambiente).get("NO_COLOR") is not None


def renderizar_painel(
    titulo: str,
    conteudo: str,
    *,
    modo: Optional[str] = None,
    stream: Optional[TextIO] = None,
    ambiente: Optional[Mapping[str, str]] = None,
    largura: int = 78,
) -> str:
    """Renderiza um painel com título e conteúdo."""
    resolvido = _resolver_modo(modo, stream, ambiente)
    if resolvido == "rich":
        try:
            from rich.panel import Panel

            console = _console_rich(_ambiente_no_color(ambiente))
            console.print(Panel(str(conteudo), title=str(titulo), expand=True))
            return console.file.getvalue().rstrip("\n")
        except Exception:
            resolvido = "ansi" if suporta_cor(None, stream, ambiente) else "plain"
    if resolvido == "ansi":
        titulo_limpo = str(titulo)
        largura_interna = max(largura - 2, 10)
        borda = "─" * largura_interna
        return (
            f"\x1b[1;36m╭{borda}╮\x1b[0m\n"
            f"\x1b[1;36m│\x1b[0m \x1b[1m{titulo_limpo}\x1b[0m\n"
            f"\x1b[1;36m├{borda}┤\x1b[0m\n"
            f"\x1b[1;36m│\x1b[0m {conteudo}\n"
            f"\x1b[1;36m╰{borda}╯\x1b[0m"
        )
    return f"== {titulo} ==\n{conteudo}"


def renderizar_sintaxe(
    codigo: str,
    linguagem: str = "text",
    *,
    modo: Optional[str] = None,
    stream: Optional[TextIO] = None,
    ambiente: Optional[Mapping[str, str]] = None,
) -> str:
    """Destaca sintaxe de um bloco de código."""
    resolvido = _resolver_modo(modo, stream, ambiente)
    if resolvido == "rich":
        try:
            from rich.syntax import Syntax

            console = _console_rich(_ambiente_no_color(ambiente))
            console.print(
                Syntax(codigo, linguagem, theme="monokai", line_numbers=False)
            )
            return console.file.getvalue().rstrip("\n")
        except Exception:
            resolvido = "ansi" if suporta_cor(None, stream, ambiente) else "plain"
    if resolvido == "ansi":
        return f"\x1b[1;33m[{linguagem}]\x1b[0m\n\x1b[36m{codigo}\x1b[0m"
    return str(codigo)


def _normalizar_atalhos(
    atalhos: Union[Mapping[str, str], Iterable[Sequence[str]]]
) -> list[tuple[str, str]]:
    if isinstance(atalhos, Mapping):
        return [(str(tecla), str(descricao)) for tecla, descricao in atalhos.items()]
    itens: list[tuple[str, str]] = []
    for item in atalhos:
        sequencia = list(item)
        if len(sequencia) >= 2:
            itens.append((str(sequencia[0]), str(sequencia[1])))
        elif len(sequencia) == 1:
            itens.append((str(sequencia[0]), ""))
    return itens


def renderizar_atalhos(
    atalhos: Union[Mapping[str, str], Iterable[Sequence[str]]],
    *,
    titulo: str = "Atalhos",
    modo: Optional[str] = None,
    stream: Optional[TextIO] = None,
    ambiente: Optional[Mapping[str, str]] = None,
) -> str:
    """Renderiza uma lista de atalhos de teclado."""
    resolvido = _resolver_modo(modo, stream, ambiente)
    itens = _normalizar_atalhos(atalhos)
    if resolvido == "rich":
        try:
            from rich.table import Table

            console = _console_rich(_ambiente_no_color(ambiente))
            tabela = Table(title=str(titulo), show_header=True, header_style="bold")
            tabela.add_column("Tecla")
            tabela.add_column("Ação")
            for tecla, descricao in itens:
                tabela.add_row(tecla, descricao)
            console.print(tabela)
            return console.file.getvalue().rstrip("\n")
        except Exception:
            resolvido = "ansi" if suporta_cor(None, stream, ambiente) else "plain"
    if resolvido == "ansi":
        linhas = [f"\x1b[1m{titulo}\x1b[0m"]
        for tecla, descricao in itens:
            linhas.append(f"  \x1b[1;32m{tecla}\x1b[0m - {descricao}")
        return "\n".join(linhas)
    linhas = [str(titulo)]
    for tecla, descricao in itens:
        linhas.append(f"  {tecla} - {descricao}" if descricao else f"  {tecla}")
    return "\n".join(linhas)


def _escrever(
    texto: str,
    stream: Optional[TextIO],
    ambiente: Optional[Mapping[str, str]],
) -> None:
    alvo = stream if stream is not None else sys.stdout
    alvo.write(texto + "\n")
    try:
        alvo.flush()
    except (AttributeError, ValueError):
        pass


def imprimir(
    texto: str = "",
    *,
    stream: Optional[TextIO] = None,
) -> None:
    _escrever(str(texto), stream, None)


def imprimir_painel(
    titulo: str,
    conteudo: str,
    *,
    modo: Optional[str] = None,
    stream: Optional[TextIO] = None,
    ambiente: Optional[Mapping[str, str]] = None,
    largura: int = 78,
) -> str:
    renderizado = renderizar_painel(
        titulo,
        conteudo,
        modo=modo,
        stream=stream,
        ambiente=ambiente,
        largura=largura,
    )
    _escrever(renderizado, stream, ambiente)
    return renderizado


def imprimir_sintaxe(
    codigo: str,
    linguagem: str = "text",
    *,
    modo: Optional[str] = None,
    stream: Optional[TextIO] = None,
    ambiente: Optional[Mapping[str, str]] = None,
) -> str:
    renderizado = renderizar_sintaxe(
        codigo, linguagem, modo=modo, stream=stream, ambiente=ambiente
    )
    _escrever(renderizado, stream, ambiente)
    return renderizado


def imprimir_atalhos(
    atalhos: Union[Mapping[str, str], Iterable[Sequence[str]]],
    *,
    titulo: str = "Atalhos",
    modo: Optional[str] = None,
    stream: Optional[TextIO] = None,
    ambiente: Optional[Mapping[str, str]] = None,
) -> str:
    renderizado = renderizar_atalhos(
        atalhos, titulo=titulo, modo=modo, stream=stream, ambiente=ambiente
    )
    _escrever(renderizado, stream, ambiente)
    return renderizado
