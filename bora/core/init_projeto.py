"""Auto-configuração segura de projeto-alvo (`bora init --pack <nome>`)."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional, Sequence, Union

from . import packs as _mod_packs
from .airlock import sanitizar_texto_airlock
from .caminhos import escrever_texto_atomico, timestamp_iso_local
from .config import ConfigProjeto, carregar_config
from .git_workspace import executar_git

PackCarregado = _mod_packs.PackCarregado
carregar_pack = _mod_packs.carregar_pack

SCHEMA_VERSION = 1
ORIGEM_INIT = "bora.core.init_projeto:inicializar_projeto"
CODIGO_USO = 1
CODIGO_BLOQUEIO = 2
TIMEOUT_GIT_INIT_S = 10.0

MARCADOR_GITIGNORE = "# bora-cli — runtime efêmero e binários pesados de evidências"

DIRETORIOS_PADRAO = ("evidencias", "modelo", "saida")

EXTENSOES_BINARIAS_PESADAS = (
    "pdf",
    "png",
    "jpg",
    "jpeg",
    "tif",
    "tiff",
    "webp",
    "heic",
    "gif",
    "bmp",
    "zip",
    "tar",
    "gz",
    "tgz",
    "bz2",
    "xz",
    "7z",
    "rar",
    "mp4",
    "mov",
    "avi",
    "mkv",
    "webm",
    "mp3",
    "wav",
    "flac",
    "ogg",
    "docx",
    "xlsx",
    "pptx",
)


def bloco_gitignore() -> str:
    linhas = [
        MARCADOR_GITIGNORE,
        ".bora/runtime/",
        ".bora/arquivo/",
    ]
    linhas.extend(
        f"evidencias/**/*.{extensao}" for extensao in EXTENSOES_BINARIAS_PESADAS
    )
    return "\n".join(linhas) + "\n"


def conteudo_bora_toml(pack: PackCarregado) -> str:
    cerimonia = str(getattr(pack, "cerimonia_padrao", "") or "enxuto").strip()
    if cerimonia not in ("rapido", "enxuto", "completo"):
        cerimonia = "enxuto"
    nome = str(pack.nome)
    linhas = [
        "# Configuração segura gerada por bora init; sem comandos livres copiados.",
        "[dominio]",
        f"pack = {json.dumps(nome, ensure_ascii=False)}",
        f"cerimonia = {json.dumps(cerimonia, ensure_ascii=False)}",
        'vcs = "git"',
        "permitir_scripts_pack = false",
        "",
        "[evidencias]",
        'diretorios = ["evidencias"]',
        "imutavel = true",
        "sanitizar_exif = true",
        "",
        "[git]",
        'branch_protegida = ["main"]',
        "isolar_branch = true",
        "push_auto = false",
        "",
        "[airlock]",
        "sanitizar_padrao = true",
        "ignorar_padroes = []",
        "ignorar_termos = []",
        "",
    ]
    return "\n".join(linhas)


def _diretorio_seguro(relativo: Any) -> Optional[str]:
    if not isinstance(relativo, str):
        return None
    texto = relativo.strip().replace("\\", "/")
    if not texto or texto in (".", "..") or texto.startswith("/"):
        return None
    partes = Path(texto).parts
    if any(parte in ("", ".", "..") for parte in partes):
        return None
    if len(partes) > 6:
        return None
    return "/".join(partes)


def _diretorios_alvo(pack: PackCarregado) -> tuple[str, ...]:
    diretorios: list[str] = list(DIRETORIOS_PADRAO)
    for bruto in tuple(getattr(pack, "diretorios_producao", ()) or ()):
        seguro = _diretorio_seguro(bruto)
        if seguro and seguro not in diretorios:
            diretorios.append(seguro)
    return tuple(diretorios)


def _mesclar_gitignore(existente: str, bloco: str) -> str:
    if not existente.strip():
        return bloco
    if MARCADOR_GITIGNORE in existente:
        return existente
    base = existente.rstrip("\n")
    return base + "\n\n" + bloco


@dataclass(frozen=True)
class ResultadoInit:
    ok: bool
    status: str
    codigo: int
    projeto: str
    pack: str
    dry_run: bool = False
    diretorios: tuple[str, ...] = ()
    arquivos: tuple[str, ...] = ()
    acoes: tuple[str, ...] = ()
    git_inicializado: bool = False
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
        corpo = {
            "ok": self.ok,
            "codigo": self.codigo,
            "projeto": self.projeto,
            "pack": self.pack,
            "dry_run": self.dry_run,
            "diretorios": list(self.diretorios),
            "arquivos": list(self.arquivos),
            "acoes": list(self.acoes),
            "git_inicializado": self.git_inicializado,
            "erros": list(self.erros),
            "avisos": list(self.avisos),
        }
        canonico = json.dumps(corpo, ensure_ascii=False, sort_keys=True)
        envelope = {
            "schema_version": SCHEMA_VERSION,
            "origem": ORIGEM_INIT,
            "hash_referencia": hashlib.sha256(canonico.encode("utf-8")).hexdigest(),
            "timestamp_iso_local": self.timestamp_iso_local,
            "status": self.status,
        }
        return {**envelope, **corpo}


def inicializar_projeto(
    projeto: Union[str, Path] = ".",
    pack_nome: Optional[str] = None,
    *,
    auto_git: bool = False,
    forcar: bool = False,
    dry_run: bool = False,
    config: Optional[ConfigProjeto] = None,
) -> ResultadoInit:
    """Cria estrutura segura do projeto-alvo, .bora.toml e .gitignore."""
    raiz = Path(projeto).resolve()
    timestamp = timestamp_iso_local()
    nome = str(pack_nome or "").strip()
    if not nome:
        return ResultadoInit(
            ok=False,
            status="ERRO_USO",
            codigo=CODIGO_USO,
            projeto=str(raiz),
            pack="",
            dry_run=bool(dry_run),
            erros=("--pack é obrigatório",),
            timestamp_iso_local=timestamp,
        )
    cfg_eff = config if config is not None else carregar_config(raiz)
    if cfg_eff.erro_critico and not forcar:
        return ResultadoInit(
            ok=False,
            status="BLOQUEADO_CONFIG",
            codigo=CODIGO_BLOQUEIO,
            projeto=str(raiz),
            pack=nome,
            dry_run=bool(dry_run),
            erros=(f"configuração inválida: {cfg_eff.erro_critico}",),
            timestamp_iso_local=timestamp,
        )
    cfg_pack = cfg_eff if not cfg_eff.erro_critico else ConfigProjeto()
    pack = carregar_pack(nome, raiz, cfg_pack)
    if not pack.ok:
        return ResultadoInit(
            ok=False,
            status="PACK_INVALIDO",
            codigo=CODIGO_BLOQUEIO,
            projeto=str(raiz),
            pack=nome,
            dry_run=bool(dry_run),
            erros=tuple(pack.erros) or (f"pack inválido: {nome}",),
            timestamp_iso_local=timestamp,
        )

    diretorios = _diretorios_alvo(pack)
    toml_texto = conteudo_bora_toml(pack)
    gitignore_texto = bloco_gitignore()
    caminho_toml = raiz / ".bora.toml"
    caminho_gitignore = raiz / ".gitignore"
    erros: list[str] = []
    avisos: list[str] = []
    acoes: list[str] = []
    arquivos: list[str] = []
    criar_dirs: list[str] = []
    for relativo in diretorios:
        alvo = raiz / relativo
        if not alvo.is_dir():
            criar_dirs.append(relativo)
            acoes.append(f"criar diretório {relativo}/")
        else:
            acoes.append(f"diretório já existe {relativo}/")

    escrever_toml = False
    if caminho_toml.exists():
        try:
            existente_toml = caminho_toml.read_text(encoding="utf-8")
        except OSError as exc:
            erros.append(f"falha ao ler .bora.toml: {type(exc).__name__}")
            existente_toml = ""
        if not erros:
            if existente_toml == toml_texto:
                acoes.append(".bora.toml já atualizado")
            elif forcar:
                escrever_toml = True
                acoes.append("sobrescrever .bora.toml (--forcar)")
            else:
                erros.append(
                    ".bora.toml existente diverge; use --forcar para sobrescrever"
                )
    else:
        escrever_toml = True
        acoes.append("criar .bora.toml seguro")

    escrever_gitignore = False
    if caminho_gitignore.exists():
        try:
            existente_gi = caminho_gitignore.read_text(encoding="utf-8")
        except OSError as exc:
            erros.append(f"falha ao ler .gitignore: {type(exc).__name__}")
            existente_gi = ""
        if not erros:
            if forcar:
                escrever_gitignore = existente_gi != gitignore_texto
                acoes.append(
                    "sobrescrever .gitignore (--forcar)"
                    if escrever_gitignore
                    else ".gitignore já atualizado"
                )
            else:
                novo_gi = _mesclar_gitignore(existente_gi, gitignore_texto)
                if novo_gi != existente_gi:
                    escrever_gitignore = True
                    acoes.append("atualizar .gitignore com bloco bora-cli")
                else:
                    acoes.append(".gitignore já contém bloco bora-cli")
    else:
        escrever_gitignore = True
        acoes.append("criar .gitignore")

    git_necessario = bool(auto_git) and not (raiz / ".git").exists()
    if auto_git:
        acoes.append(
            "inicializar git na branch main"
            if git_necessario
            else "git já inicializado"
        )

    if erros:
        return ResultadoInit(
            ok=False,
            status="BLOQUEADO",
            codigo=CODIGO_USO,
            projeto=str(raiz),
            pack=nome,
            dry_run=bool(dry_run),
            diretorios=diretorios,
            acoes=tuple(acoes),
            erros=tuple(erros),
            avisos=tuple(avisos),
            timestamp_iso_local=timestamp,
        )

    if dry_run:
        return ResultadoInit(
            ok=True,
            status="DRY_RUN",
            codigo=0,
            projeto=str(raiz),
            pack=nome,
            dry_run=True,
            diretorios=diretorios,
            arquivos=tuple(
                caminho
                for caminho, escrever in (
                    (".bora.toml", escrever_toml),
                    (".gitignore", escrever_gitignore),
                )
                if escrever
            ),
            acoes=tuple(acoes),
            git_inicializado=False,
            erros=(),
            avisos=tuple(avisos),
            timestamp_iso_local=timestamp,
        )

    raiz.mkdir(parents=True, exist_ok=True)
    for relativo in criar_dirs:
        (raiz / relativo).mkdir(parents=True, exist_ok=True)
    if escrever_toml:
        escrever_texto_atomico(caminho_toml, sanitizar_texto_airlock(toml_texto))
        arquivos.append(".bora.toml")
    if escrever_gitignore:
        if caminho_gitignore.exists() and not forcar:
            existente_gi = caminho_gitignore.read_text(encoding="utf-8")
            novo_gi = _mesclar_gitignore(existente_gi, gitignore_texto)
        else:
            novo_gi = gitignore_texto
        escrever_texto_atomico(
            caminho_gitignore, sanitizar_texto_airlock(novo_gi)
        )
        arquivos.append(".gitignore")

    git_inicializado = False
    if git_necessario:
        resultado_git = executar_git(
            ["init", "-b", "main"], cwd=raiz, timeout=TIMEOUT_GIT_INIT_S
        )
        if not resultado_git.ok:
            erros.append(
                "falha ao executar git init -b main: "
                + sanitizar_texto_airlock(
                    resultado_git.erro or resultado_git.status
                )
            )
        else:
            git_inicializado = True
            arquivos.append(".git")

    bloqueado = bool(erros)
    return ResultadoInit(
        ok=not bloqueado,
        status="INICIALIZADO" if not bloqueado else "BLOQUEADO",
        codigo=CODIGO_BLOQUEIO if bloqueado else 0,
        projeto=str(raiz),
        pack=nome,
        dry_run=False,
        diretorios=diretorios,
        arquivos=tuple(arquivos),
        acoes=tuple(acoes),
        git_inicializado=git_inicializado,
        erros=tuple(erros),
        avisos=tuple(avisos),
        timestamp_iso_local=timestamp,
    )


def criar_parser_init() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="bora init")
    parser.add_argument("--pack", required=True)
    parser.add_argument("--projeto", default=".")
    parser.add_argument("--auto-git", action="store_true")
    parser.add_argument("--forcar", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    return parser


def cmd_init(args: Any, *, saida=None) -> int:
    resultado = inicializar_projeto(
        getattr(args, "projeto", "."),
        getattr(args, "pack", None),
        auto_git=bool(getattr(args, "auto_git", False)),
        forcar=bool(getattr(args, "forcar", False)),
        dry_run=bool(getattr(args, "dry_run", False)),
    )
    destino = saida if saida is not None else sys.stdout
    destino.write(f"INIT: {resultado.status} (codigo {resultado.codigo})\n")
    destino.write(f"- **Projeto:** {resultado.projeto}\n")
    destino.write(f"- **Pack:** {resultado.pack}\n")
    for acao in resultado.acoes:
        destino.write(f"- {acao}\n")
    for erro in resultado.erros:
        destino.write(f"- [FALHA] {erro}\n")
    for aviso in resultado.avisos:
        destino.write(f"- [AVISO] {aviso}\n")
    return resultado.codigo


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = criar_parser_init()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        codigo = exc.code
        if isinstance(codigo, int) and codigo != 0:
            return CODIGO_USO
        raise
    return cmd_init(args)


if __name__ == "__main__":
    sys.exit(main())
