"""Interface de linha de comando do bora-cli."""

import argparse
import subprocess
import sys
from typing import Optional, Sequence

from . import __version__

TIMEOUT_GIT_VERSAO_S = 5


def _commit_hash_curto() -> str:
    """Obtém o hash curto do commit atual com timeout explícito."""
    try:
        resultado = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            capture_output=True,
            text=True,
            timeout=TIMEOUT_GIT_VERSAO_S,
            check=False,
            shell=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    if resultado.returncode != 0:
        return ""
    linhas = resultado.stdout.strip().splitlines()
    return linhas[0].strip() if linhas else ""


def versao_formatada() -> str:
    sufixo = _commit_hash_curto()
    return f"bora {__version__}" + (f" ({sufixo})" if sufixo else "")


def criar_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bora",
        description=(
            "BORA — Motor determinístico de concepção, governança normativa "
            "e execução controlada sobre ferramentas Linux"
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=versao_formatada(),
        help="Mostra a versão do BORA e o commit Git curto, e encerra",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = criar_parser()
    parser.parse_args(argv)
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
