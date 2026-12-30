"""Catálogo declarativo de presets de agentes CLI externos."""

from __future__ import annotations

import shutil
from dataclasses import dataclass
from typing import Callable, Optional, Sequence


@dataclass(frozen=True)
class PresetAgente:
    nome: str
    executavel: str
    template: str
    aceita_modelo: bool = False
    arquivos_credencial: tuple[str, ...] = ()
    descricao: str = ""


PRESETS_AGENTES: tuple[PresetAgente, ...] = (
    PresetAgente(
        nome="kilo",
        executavel="kilo",
        template=(
            "kilo run --dir {projeto} --model {model} "
            "{variant_flag} {files_flags} --prompt {prompt_file}"
        ),
        aceita_modelo=True,
        arquivos_credencial=("kilo/auth.json",),
        descricao="CLI Kilo (usa arquivo de prompt e credencial XDG)",
    ),
    PresetAgente(
        nome="claude",
        executavel="claude",
        template=(
            "claude -p {prompt} --model {model} {variant_flag} {files_flags}"
        ),
        aceita_modelo=True,
        arquivos_credencial=("claude/auth.json",),
        descricao="CLI Claude com prompt inline",
    ),
    PresetAgente(
        nome="codex",
        executavel="codex",
        template=(
            "codex exec --cd {projeto} --model {model} "
            "{variant_flag} {files_flags} {prompt}"
        ),
        aceita_modelo=True,
        arquivos_credencial=("codex/auth.json",),
        descricao="CLI Codex executando no diretório do projeto",
    ),
    PresetAgente(
        nome="opencode",
        executavel="opencode",
        template=(
            "opencode run --dir {projeto} --model {model} "
            "{variant_flag} {files_flags} {prompt_file}"
        ),
        aceita_modelo=True,
        arquivos_credencial=("opencode/auth.json",),
        descricao="CLI OpenCode com arquivo de prompt",
    ),
    PresetAgente(
        nome="gemini",
        executavel="gemini",
        template=(
            "gemini -p {prompt} --model {model} {variant_flag} {files_flags}"
        ),
        aceita_modelo=True,
        arquivos_credencial=("gemini/auth.json",),
        descricao="CLI Gemini com prompt inline",
    ),
)


def listar_presets_agentes() -> tuple[PresetAgente, ...]:
    return PRESETS_AGENTES


def obter_preset_agente(nome: str) -> Optional[PresetAgente]:
    alvo = str(nome or "").strip().lower()
    for preset in PRESETS_AGENTES:
        if preset.nome.lower() == alvo:
            return preset
    return None


def detectar_presets_instalados(
    which: Optional[Callable[[str], Optional[str]]] = None,
) -> tuple[PresetAgente, ...]:
    detector = which or shutil.which
    return tuple(
        preset for preset in PRESETS_AGENTES if detector(preset.executavel)
    )


def aplicar_modelo_ao_template(template: str, modelo: str) -> str:
    valor = str(modelo or "").strip()
    if not valor:
        return (
            template.replace(" --model {model}", "")
            .replace("--model {model} ", "")
            .replace("--model {model}", "")
        ).strip()
    return template.replace("{model}", valor)
