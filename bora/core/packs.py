"""Carregador e validador declarativo de Pacotes de Domínio (pack.toml + SKILL.md)."""

from __future__ import annotations

import hashlib
import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Optional, Union

from .caminhos import timestamp_iso_local
from .config import ConfigProjeto, carregar_config

SCHEMA_VERSION = 1
ORIGEM_CARREGAR_PACK = "bora.core.packs:carregar_pack"
ORIGEM_VALIDAR_PACK = "bora.core.packs:validar_pack"

NOME_PACK_TOML = "pack.toml"
NOME_SKILL_MD = "SKILL.md"
DIR_SKILLS = "skills"

RE_SIGLA = re.compile(r"^[A-Z]{3}-\d{3}$")
RE_PLACEHOLDER_SIGLA = re.compile(r"^\{SIGLA_[A-Z0-9_]+\}$")
RE_QUALQUER_CHAVE_SIGLA = re.compile(r"\{[^{}]*SIGLA[^{}]*\}")
RE_VERSAO = re.compile(r"^\d+\.\d+(?:\.\d+)?(?:[-+][A-Za-z0-9.-]+)?$")
RE_NOME_PACK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
RE_HASH_SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")

CERIMONIAS_VALIDAS = ("rapido", "enxuto", "completo")
MODOS_SENSOR_VALIDOS = ("consultivo", "bloqueante")
CAMPOS_SCRIPT_PROIBIDOS = frozenset(
    {
        "cmd",
        "command",
        "comando",
        "executavel",
        "executable",
        "interpretador",
        "interpreter",
        "caminho",
        "path",
        "abs_script",
    }
)

DIRETORIO_PACKS_EMBUTIDOS = Path(__file__).resolve().parent.parent / "packs"


@dataclass(frozen=True)
class SkillMetadata:
    """Metadados de ``skills/*/SKILL.md`` (progressive disclosure)."""

    nome: str
    name: str
    descricao: str
    description: str
    diretorio: Path
    caminho: Path
    corpo: Optional[str] = None
    inclui_corpo: bool = False

    def to_dict(self, incluir_corpo: bool = False) -> dict[str, Any]:
        dados = {
            "nome": self.nome,
            "name": self.name,
            "descricao": self.descricao,
            "description": self.description,
            "diretorio": str(self.diretorio),
            "caminho": str(self.caminho),
        }
        if incluir_corpo or self.inclui_corpo:
            dados["corpo"] = self.corpo or ""
        return dados

    def __getitem__(self, chave: str) -> Any:
        if chave in ("corpo", "body"):
            if not self.inclui_corpo:
                raise KeyError("corpo do SKILL.md não foi carregado (progressive disclosure)")
            return self.corpo or ""
        return self.to_dict()[chave]

    def get(self, chave: str, padrao: Any = None) -> Any:
        try:
            return self[chave]
        except KeyError:
            return padrao


@dataclass(frozen=True)
class PackCarregado:
    """Resultado do carregamento e validação de um pack de domínio."""

    ok: bool
    status: str
    nome: str
    diretorio: Optional[Path] = None
    origem: str = ""
    embutido: bool = False
    versao: str = ""
    manifesto: Mapping[str, Any] = field(default_factory=dict)
    lentes: tuple[Mapping[str, Any], ...] = ()
    siglas: tuple[str, ...] = ()
    placeholders: tuple[str, ...] = ()
    sujeitos_ears: tuple[str, ...] = ()
    padrao_evidencia: str = ""
    extensoes_producao: tuple[str, ...] = ()
    diretorios_producao: tuple[str, ...] = ()
    extensoes_verificacao: tuple[str, ...] = ()
    diretorios_verificacao: tuple[str, ...] = ()
    cerimonia_padrao: str = "enxuto"
    cmd_render: Optional[str] = None
    revisores: tuple[Mapping[str, Any], ...] = ()
    verificadores: tuple[Mapping[str, Any], ...] = ()
    sensores: tuple[Mapping[str, Any], ...] = ()
    guardas_custom: tuple[Mapping[str, Any], ...] = ()
    skills: tuple[SkillMetadata, ...] = ()
    erros: tuple[str, ...] = ()
    avisos: tuple[str, ...] = ()
    timestamp_iso_local: str = ""
    hash_referencia: str = ""

    @property
    def erro(self) -> Optional[str]:
        return "; ".join(self.erros) if self.erros else None

    def __bool__(self) -> bool:
        return self.ok

    def __getitem__(self, chave: str) -> Any:
        return self.to_dict()[chave]

    def get(self, chave: str, padrao: Any = None) -> Any:
        return self.to_dict().get(chave, padrao)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "origem": ORIGEM_CARREGAR_PACK,
            "hash_referencia": self.hash_referencia,
            "timestamp_iso_local": self.timestamp_iso_local,
            "status": self.status,
            "ok": self.ok,
            "nome": self.nome,
            "diretorio": str(self.diretorio) if self.diretorio is not None else None,
            "origem_pack": self.origem,
            "embutido": self.embutido,
            "versao": self.versao,
            "lentes": [dict(item) for item in self.lentes],
            "siglas": list(self.siglas),
            "placeholders": list(self.placeholders),
            "sujeitos_ears": list(self.sujeitos_ears),
            "padrao_evidencia": self.padrao_evidencia,
            "extensoes_producao": list(self.extensoes_producao),
            "diretorios_producao": list(self.diretorios_producao),
            "extensoes_verificacao": list(self.extensoes_verificacao),
            "diretorios_verificacao": list(self.diretorios_verificacao),
            "cerimonia_padrao": self.cerimonia_padrao,
            "cmd_render": self.cmd_render,
            "revisores": [dict(item) for item in self.revisores],
            "verificadores": [dict(item) for item in self.verificadores],
            "sensores": [dict(item) for item in self.sensores],
            "guardas_custom": [dict(item) for item in self.guardas_custom],
            "skills": [skill.to_dict() for skill in self.skills],
            "erros": list(self.erros),
            "avisos": list(self.avisos),
            "manifesto": dict(self.manifesto),
        }


def _sha256_arquivo(caminho: Union[str, Path]) -> str:
    digest = hashlib.sha256()
    with Path(caminho).open("rb") as arquivo:
        for bloco in iter(lambda: arquivo.read(1024 * 1024), b""):
            digest.update(bloco)
    return digest.hexdigest()


def _sha256_texto(texto: str) -> str:
    return hashlib.sha256(texto.encode("utf-8")).hexdigest()


def normalizar_nome_pack(nome: str) -> str:
    return str(nome or "").strip()


def _nome_seguro(nome: str) -> bool:
    return bool(RE_NOME_PACK.fullmatch(nome)) and ".." not in nome


def pais_packs_embutidos() -> Path:
    return DIRETORIO_PACKS_EMBUTIDOS


def _raizes_descoberta(
    projeto: Union[str, Path] = ".", home: Optional[Union[str, Path]] = None
) -> tuple[tuple[str, Path], ...]:
    raiz_projeto = Path(projeto).resolve()
    base_home = Path(home) if home is not None else Path.home()
    return (
        ("projeto", raiz_projeto / ".bora" / "packs"),
        ("usuario", base_home / ".config" / "bora" / "packs"),
        ("embutido", DIRETORIO_PACKS_EMBUTIDOS),
    )


def descobrir_pack(
    nome: str,
    projeto: Union[str, Path] = ".",
    *,
    home: Optional[Union[str, Path]] = None,
) -> Optional[Path]:
    """Descobre o diretório do pack na ordem projeto → usuário → embutido."""
    nome_limpo = normalizar_nome_pack(nome)
    if not nome_limpo or not _nome_seguro(nome_limpo):
        return None
    for _origem, base in _raizes_descoberta(projeto, home):
        candidato = base / nome_limpo
        if (candidato / NOME_PACK_TOML).is_file():
            return candidato
    return None


def _origem_pack(diretorio: Path, projeto: Union[str, Path], home: Optional[Union[str, Path]]) -> str:
    resolvido = diretorio.resolve()
    for origem, base in _raizes_descoberta(projeto, home):
        try:
            if resolvido == base.resolve() or base.resolve() in resolvido.parents:
                return origem
        except OSError:
            continue
    return "externo"


def _pack_embutido(diretorio: Path) -> bool:
    try:
        resolvido = diretorio.resolve()
        base = DIRETORIO_PACKS_EMBUTIDOS.resolve()
    except OSError:
        return False
    return resolvido == base or base in resolvido.parents


def _caminho_relativo_seguro(diretorio_base: Path, relativo: Any) -> Optional[Path]:
    if not isinstance(relativo, str) or not relativo.strip():
        return None
    texto = relativo.strip()
    if os.path.isabs(texto) or texto.startswith("~"):
        return None
    bruto = Path(texto)
    if any(parte == ".." for parte in bruto.parts):
        return None
    if any(parte in ("", ".") for parte in bruto.parts if texto not in (".",)):
        # permite "./x" e "x/y", mas não segmentos vazios vindos de separadores duplos
        if "//" in texto.replace("\\", "/"):
            return None
    if "\\" in texto:
        return None
    candidato = diretorio_base / bruto
    try:
        resolvido = candidato.resolve(strict=False)
        base_resolvida = diretorio_base.resolve()
    except OSError:
        return None
    if resolvido != base_resolvida and base_resolvida not in resolvido.parents:
        return None
    if candidato.is_symlink():
        return None
    return candidato


def _validar_lista_texto(
    valor: Any,
    campo: str,
    erros: list[str],
    *,
    exigir: bool = False,
    extensoes: bool = False,
    diretorios: bool = False,
) -> tuple[str, ...]:
    if valor is None:
        if exigir:
            erros.append(f"{campo}: campo obrigatório ausente")
        return ()
    if not isinstance(valor, list) or not all(isinstance(item, str) for item in valor):
        erros.append(f"{campo}: deve ser lista de strings")
        return ()
    if exigir and not valor:
        erros.append(f"{campo}: não pode ser vazio")
    limpos: list[str] = []
    for item in valor:
        texto = item.strip()
        if not texto:
            erros.append(f"{campo}: item vazio")
            continue
        if extensoes and not texto.startswith("."):
            texto = "." + texto
        if diretorios:
            if os.path.isabs(texto) or any(parte == ".." for parte in Path(texto).parts):
                erros.append(f"{campo}: diretório inválido {texto!r}")
                continue
        limpos.append(texto)
    return tuple(dict.fromkeys(limpos))


def _parse_frontmatter_skill(
    texto: str,
) -> tuple[Optional[dict[str, str]], str]:
    linhas = texto.splitlines()
    if not linhas or linhas[0].strip() != "---":
        return None, texto
    fim = None
    for indice in range(1, len(linhas)):
        if linhas[indice].strip() == "---":
            fim = indice
            break
    if fim is None:
        return None, texto
    metadados: dict[str, str] = {}
    for bruta in linhas[1:fim]:
        linha = bruta.strip()
        if not linha or linha.startswith("#"):
            continue
        if ":" not in linha:
            continue
        chave, valor = linha.split(":", 1)
        chave_limpa = chave.strip()
        valor_limpo = valor.strip()
        if len(valor_limpo) >= 2 and valor_limpo[0] == valor_limpo[-1] and valor_limpo[0] in "\"'":
            valor_limpo = valor_limpo[1:-1]
        metadados[chave_limpa] = valor_limpo
    corpo = "\n".join(linhas[fim + 1 :]).lstrip("\n")
    return metadados, corpo


def carregar_skill(
    caminho: Union[str, Path], *, incluir_corpo: bool = False
) -> SkillMetadata:
    """Carrega metadados de um SKILL.md; o corpo só é lido sob demanda."""
    destino = Path(caminho)
    texto = destino.read_text(encoding="utf-8", errors="replace")
    metadados, corpo = _parse_frontmatter_skill(texto)
    if metadados is None:
        raise ValueError(f"frontmatter ausente ou inválido em {destino.name}")
    nome = (metadados.get("name") or destino.parent.name or "").strip()
    descricao = (metadados.get("description") or "").strip()
    if not nome:
        raise ValueError(f"campo 'name' ausente em {destino.name}")
    if not descricao:
        raise ValueError(f"campo 'description' ausente em {destino.name}")
    if not incluir_corpo:
        corpo = None
    return SkillMetadata(
        nome=nome,
        name=nome,
        descricao=descricao,
        description=descricao,
        diretorio=destino.parent,
        caminho=destino,
        corpo=corpo,
        inclui_corpo=incluir_corpo,
    )


def ler_corpo_skill(skill: Union[SkillMetadata, str, Path]) -> str:
    """Lê sob demanda o corpo completo de um ``SKILL.md``."""
    if isinstance(skill, SkillMetadata):
        caminho = skill.caminho
    else:
        caminho = Path(skill)
    texto = caminho.read_text(encoding="utf-8", errors="replace")
    _, corpo = _parse_frontmatter_skill(texto)
    return corpo


def _carregar_skills(
    diretorio: Path, erros: list[str], avisos: list[str]
) -> tuple[SkillMetadata, ...]:
    base = diretorio / DIR_SKILLS
    if not base.is_dir():
        return ()
    encontradas: list[SkillMetadata] = []
    for subdir in sorted(base.iterdir(), key=lambda item: item.name):
        if not subdir.is_dir():
            continue
        arquivo = subdir / NOME_SKILL_MD
        if not arquivo.is_file():
            avisos.append(f"skill sem {NOME_SKILL_MD}: {subdir.name}")
            continue
        try:
            encontradas.append(carregar_skill(arquivo, incluir_corpo=False))
        except (OSError, ValueError) as exc:
            erros.append(f"SKILL.md inválido em {subdir.name}: {exc}")
    return tuple(encontradas)


def _obter_campo(dados: Mapping[str, Any], meta: Mapping[str, Any], *chaves: str) -> Any:
    for chave in chaves:
        if chave in dados:
            return dados[chave]
        if chave in meta:
            return meta[chave]
    return None


def _validar_lentes(
    valor: Any,
    diretorio: Path,
    erros: list[str],
    avisos: list[str],
) -> tuple[tuple[Mapping[str, Any], ...], tuple[str, ...], tuple[str, ...]]:
    if valor is None:
        erros.append("lentes: campo obrigatório ausente")
        return (), (), ()
    if not isinstance(valor, list) or not valor:
        erros.append("lentes: deve ser lista não vazia de tabelas")
        return (), (), ()
    lentes: list[Mapping[str, Any]] = []
    siglas: list[str] = []
    placeholders: list[str] = []
    for indice, item in enumerate(valor):
        if not isinstance(item, Mapping):
            erros.append(f"lentes[{indice}]: deve ser tabela")
            continue
        sigla = item.get("sigla") or item.get("codigo") or item.get("id")
        if not isinstance(sigla, str) or not RE_SIGLA.fullmatch(sigla.strip()):
            erros.append(
                f"lentes[{indice}]: sigla inválida (esperado AAA-000)"
            )
            sigla_limpa = ""
        else:
            sigla_limpa = sigla.strip()
            if sigla_limpa in siglas:
                erros.append(f"lentes[{indice}]: sigla duplicada {sigla_limpa}")
            siglas.append(sigla_limpa)
        prompt = item.get("prompt")
        if prompt is not None:
            caminho_prompt = _caminho_relativo_seguro(diretorio, prompt)
            if caminho_prompt is None:
                erros.append(f"lentes[{indice}]: prompt fora do pack ou inválido")
            elif not caminho_prompt.is_file():
                avisos.append(f"lentes[{indice}]: prompt ainda inexistente {prompt}")
        textos = [
            valor_item
            for chave, valor_item in item.items()
            if chave != "placeholders" and isinstance(valor_item, str)
        ]
        if not any(texto.strip() for texto in textos):
            erros.append(f"lentes[{indice}]: lente sem descrição/nome")
        decl_placeholders = item.get("placeholders", [])
        if decl_placeholders is not None:
            if not isinstance(decl_placeholders, list) or not all(
                isinstance(p, str) for p in decl_placeholders
            ):
                erros.append(f"lentes[{indice}]: placeholders deve ser lista de strings")
            else:
                for placeholder in decl_placeholders:
                    if not RE_PLACEHOLDER_SIGLA.fullmatch(placeholder):
                        erros.append(
                            f"lentes[{indice}]: placeholder inválido {placeholder!r}"
                        )
                    else:
                        placeholders.append(placeholder)
        for texto in textos:
            for token in RE_QUALQUER_CHAVE_SIGLA.findall(texto):
                if not RE_PLACEHOLDER_SIGLA.fullmatch(token):
                    erros.append(
                        f"lentes[{indice}]: placeholder inválido {token!r}"
                    )
                else:
                    placeholders.append(token)
        lentes.append(dict(item))
    # siglas explícitas no topo do manifesto, quando presentes
    return tuple(lentes), tuple(siglas), tuple(dict.fromkeys(placeholders))


def _validar_itens_papel(
    valor: Any,
    campo: str,
    diretorio: Path,
    erros: list[str],
    avisos: list[str],
) -> tuple[Mapping[str, Any], ...]:
    if valor is None:
        return ()
    if not isinstance(valor, list):
        erros.append(f"{campo}: deve ser lista de tabelas")
        return ()
    itens: list[Mapping[str, Any]] = []
    for indice, item in enumerate(valor):
        if not isinstance(item, Mapping):
            erros.append(f"{campo}[{indice}]: deve ser tabela")
            continue
        identificacao = (
            item.get("nome")
            or item.get("id")
            or item.get("papel")
            or item.get("prompt")
        )
        if not isinstance(identificacao, str) or not identificacao.strip():
            erros.append(f"{campo}[{indice}]: nome/id/prompt obrigatório")
        prompt = item.get("prompt")
        if prompt is not None:
            caminho_prompt = _caminho_relativo_seguro(diretorio, prompt)
            if caminho_prompt is None:
                erros.append(f"{campo}[{indice}]: prompt inválido ou fora do pack")
            elif not caminho_prompt.is_file():
                avisos.append(f"{campo}[{indice}]: prompt ainda inexistente {prompt}")
        itens.append(dict(item))
    return tuple(itens)


def _validar_sensores(
    valor: Any,
    diretorio: Path,
    embutido: bool,
    config: ConfigProjeto,
    erros: list[str],
) -> tuple[Mapping[str, Any], ...]:
    if valor is None:
        return ()
    if not isinstance(valor, list):
        erros.append("sensores: deve ser lista de tabelas")
        return ()
    sensores: list[Mapping[str, Any]] = []
    nomes_vistos: set[str] = set()
    permitir_externos = bool(config.dominio.permitir_scripts_pack)
    for indice, item in enumerate(valor):
        if not isinstance(item, Mapping):
            erros.append(f"sensores[{indice}]: deve ser tabela")
            continue
        proibidos = sorted(CAMPOS_SCRIPT_PROIBIDOS.intersection(item.keys()))
        if proibidos:
            erros.append(
                f"sensores[{indice}]: campo não aceito para caminho de script: "
                + ", ".join(proibidos)
            )
            continue
        script = item.get("script")
        if not isinstance(script, str) or not script.strip():
            erros.append(f"sensores[{indice}]: campo script obrigatório")
            continue
        caminho_script = _caminho_relativo_seguro(diretorio, script)
        if caminho_script is None:
            erros.append(
                f"sensores[{indice}]: script relativo inválido ou traversal: {script!r}"
            )
            continue
        if not caminho_script.is_file():
            erros.append(f"sensores[{indice}]: script inexistente: {script}")
            continue
        if not embutido and not permitir_externos:
            erros.append(
                f"sensores[{indice}]: pack externo exige "
                "[dominio].permitir_scripts_pack = true"
            )
        sha_declarado = item.get("sha256")
        hash_verificado = False
        if sha_declarado is not None:
            if not isinstance(sha_declarado, str) or not RE_HASH_SHA256.fullmatch(
                sha_declarado.strip()
            ):
                erros.append(f"sensores[{indice}]: sha256 inválido")
            else:
                real = _sha256_arquivo(caminho_script)
                if real != sha_declarado.strip().lower():
                    erros.append(
                        f"sensores[{indice}]: sha256 divergente para {script}"
                    )
                else:
                    hash_verificado = True
        elif not embutido:
            erros.append(
                f"sensores[{indice}]: pack externo exige sha256 do script"
            )
        nome = str(item.get("nome") or item.get("id") or Path(script).stem).strip()
        if not nome:
            erros.append(f"sensores[{indice}]: nome do sensor vazio")
            continue
        if nome in nomes_vistos:
            erros.append(f"sensores[{indice}]: sensor duplicado {nome}")
        nomes_vistos.add(nome)
        modo = str(item.get("modo") or "consultivo").strip().lower()
        if modo not in MODOS_SENSOR_VALIDOS:
            erros.append(f"sensores[{indice}]: modo inválido {modo!r}")
        timeout = item.get("timeout_s", item.get("timeout"))
        if timeout is not None:
            if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
                erros.append(f"sensores[{indice}]: timeout inválido")
                timeout = None
        normalizado = dict(item)
        normalizado.update(
            {
                "nome": nome,
                "script": script.strip(),
                "script_path": str(caminho_script.resolve()),
                "sha256_declarado": (
                    sha_declarado.strip().lower()
                    if isinstance(sha_declarado, str)
                    else None
                ),
                "hash_verificado": hash_verificado,
                "modo": modo,
                "timeout_s": float(timeout) if timeout is not None else 120.0,
                "embutido": embutido,
            }
        )
        sensores.append(normalizado)
    return tuple(sensores)


def _validar_guardas_custom(
    valor: Any,
    diretorio: Path,
    embutido: bool,
    config: ConfigProjeto,
    erros: list[str],
) -> tuple[Mapping[str, Any], ...]:
    if valor is None:
        return ()
    if not isinstance(valor, list):
        erros.append("guardas_custom: deve ser lista de tabelas")
        return ()
    guardas: list[Mapping[str, Any]] = []
    nomes_vistos: set[str] = set()
    permitir_externos = bool(config.dominio.permitir_scripts_pack)
    for indice, item in enumerate(valor):
        if not isinstance(item, Mapping):
            erros.append(f"guardas_custom[{indice}]: deve ser tabela")
            continue
        proibidos = sorted(CAMPOS_SCRIPT_PROIBIDOS.intersection(item.keys()))
        if proibidos:
            erros.append(
                f"guardas_custom[{indice}]: campo não aceito para caminho de script: "
                + ", ".join(proibidos)
            )
            continue
        script = item.get("script")
        if not isinstance(script, str) or not script.strip():
            erros.append(f"guardas_custom[{indice}]: campo script obrigatório")
            continue
        caminho_script = _caminho_relativo_seguro(diretorio, script)
        if caminho_script is None:
            erros.append(
                f"guardas_custom[{indice}]: script relativo inválido ou traversal: {script!r}"
            )
            continue
        if not caminho_script.is_file():
            erros.append(f"guardas_custom[{indice}]: script inexistente: {script}")
            continue
        if not embutido and not permitir_externos:
            erros.append(
                f"guardas_custom[{indice}]: pack externo exige "
                "[dominio].permitir_scripts_pack = true"
            )
        sha_declarado = item.get("sha256")
        hash_verificado = False
        if sha_declarado is not None:
            if not isinstance(sha_declarado, str) or not RE_HASH_SHA256.fullmatch(
                sha_declarado.strip()
            ):
                erros.append(f"guardas_custom[{indice}]: sha256 inválido")
            else:
                real = _sha256_arquivo(caminho_script)
                if real != sha_declarado.strip().lower():
                    erros.append(
                        f"guardas_custom[{indice}]: sha256 divergente para {script}"
                    )
                else:
                    hash_verificado = True
        elif not embutido:
            erros.append(
                f"guardas_custom[{indice}]: pack externo exige sha256 do script"
            )
        nome = str(
            item.get("nome") or item.get("id") or Path(script).stem
        ).strip()
        if not nome:
            erros.append(f"guardas_custom[{indice}]: nome da guarda vazio")
            continue
        if nome in nomes_vistos:
            erros.append(f"guardas_custom[{indice}]: guarda duplicada {nome}")
        nomes_vistos.add(nome)
        modo = str(item.get("modo") or "consultivo").strip().lower()
        if modo not in MODOS_SENSOR_VALIDOS:
            erros.append(f"guardas_custom[{indice}]: modo inválido {modo!r}")
        timeout = item.get("timeout_s", item.get("timeout"))
        if timeout is not None:
            if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
                erros.append(f"guardas_custom[{indice}]: timeout inválido")
                timeout = None
        normalizado = dict(item)
        normalizado.update(
            {
                "nome": nome,
                "script": script.strip(),
                "script_path": str(caminho_script.resolve()),
                "sha256_declarado": (
                    sha_declarado.strip().lower()
                    if isinstance(sha_declarado, str)
                    else None
                ),
                "hash_verificado": hash_verificado,
                "modo": modo,
                "timeout_s": float(timeout) if timeout is not None else 120.0,
                "embutido": embutido,
            }
        )
        guardas.append(normalizado)
    return tuple(guardas)


def _pack_com_erros(
    nome: str,
    diretorio: Optional[Path],
    erros: list[str],
    avisos: list[str],
    *,
    origem: str = "",
    embutido: bool = False,
    manifesto: Optional[Mapping[str, Any]] = None,
) -> PackCarregado:
    return PackCarregado(
        ok=False,
        status="BLOQUEADO",
        nome=nome,
        diretorio=diretorio,
        origem=origem,
        embutido=embutido,
        manifesto=dict(manifesto or {}),
        erros=tuple(erros),
        avisos=tuple(avisos),
        timestamp_iso_local=timestamp_iso_local(),
        hash_referencia=_sha256_texto("|".join(erros)) if erros else "",
    )


def carregar_pack(
    nome: str,
    projeto: Union[str, Path] = ".",
    config: Optional[Union[ConfigProjeto, str, Path]] = None,
    *,
    home: Optional[Union[str, Path]] = None,
    diretorio_pack: Optional[Union[str, Path]] = None,
) -> PackCarregado:
    """Descobre, lê e valida um pack declarativo (pack.toml + SKILL.md)."""
    nome_limpo = normalizar_nome_pack(nome)
    if not nome_limpo or not _nome_seguro(nome_limpo):
        return _pack_com_erros(nome_limpo, None, ["nome de pack inválido"], [])
    diretorio = (
        Path(diretorio_pack)
        if diretorio_pack is not None
        else descobrir_pack(nome_limpo, projeto, home=home)
    )
    if diretorio is None or not Path(diretorio).is_dir():
        return _pack_com_erros(
            nome_limpo,
            None,
            [f"pack não encontrado: {nome_limpo}"],
            [],
        )
    diretorio = Path(diretorio)
    manifest_path = diretorio / NOME_PACK_TOML
    if not manifest_path.is_file():
        return _pack_com_erros(
            nome_limpo,
            diretorio,
            [f"{NOME_PACK_TOML} ausente no pack {nome_limpo}"],
            [],
        )
    origem = _origem_pack(diretorio, projeto, home)
    embutido = _pack_embutido(diretorio)
    try:
        dados = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        return _pack_com_erros(
            nome_limpo,
            diretorio,
            [f"pack.toml inválido: {exc}"],
            [],
            origem=origem,
            embutido=embutido,
        )
    if not isinstance(dados, Mapping):
        return _pack_com_erros(
            nome_limpo,
            diretorio,
            ["pack.toml não contém tabela válida"],
            [],
            origem=origem,
            embutido=embutido,
        )
    if isinstance(config, ConfigProjeto):
        cfg = config
    else:
        cfg = carregar_config(projeto if config is None else config)
    if cfg.erro_critico:
        return _pack_com_erros(
            nome_limpo,
            diretorio,
            [f"configuração inválida: {cfg.erro_critico}"],
            [],
            origem=origem,
            embutido=embutido,
            manifesto=dados,
        )
    meta = dados.get("pack")
    if not isinstance(meta, Mapping):
        meta = dados.get("manifesto")
    if not isinstance(meta, Mapping):
        meta = {}
    erros: list[str] = []
    avisos: list[str] = []

    versao_bruta = _obter_campo(dados, meta, "versao", "version")
    versao = ""
    if not isinstance(versao_bruta, str) or not RE_VERSAO.fullmatch(versao_bruta.strip()):
        erros.append("versao: obrigatória e em formato numérico (ex.: 1.0.0)")
    else:
        versao = versao_bruta.strip()

    lentes, siglas, placeholders = _validar_lentes(
        _obter_campo(dados, meta, "lentes"), diretorio, erros, avisos
    )
    placeholders_extras = _obter_campo(dados, meta, "placeholders")
    if placeholders_extras is not None:
        if not isinstance(placeholders_extras, list) or not all(
            isinstance(item, str) for item in placeholders_extras
        ):
            erros.append("placeholders: deve ser lista de strings")
        else:
            for placeholder in placeholders_extras:
                if not RE_PLACEHOLDER_SIGLA.fullmatch(placeholder):
                    erros.append(f"placeholders: placeholder inválido {placeholder!r}")
                else:
                    placeholders = placeholders + (placeholder,)
            placeholders = tuple(dict.fromkeys(placeholders))

    siglas_extras = _obter_campo(dados, meta, "siglas")
    if siglas_extras is not None:
        if not isinstance(siglas_extras, list) or not all(
            isinstance(item, str) for item in siglas_extras
        ):
            erros.append("siglas: deve ser lista de strings")
        else:
            vistas = set(siglas)
            for sigla in siglas_extras:
                if not RE_SIGLA.fullmatch(sigla.strip()):
                    erros.append(f"siglas: sigla inválida {sigla!r}")
                elif sigla.strip() in vistas:
                    erros.append(f"siglas: colisão de sigla {sigla.strip()}")
                else:
                    vistas.add(sigla.strip())
                    siglas = siglas + (sigla.strip(),)

    sujeitos_brutos = _obter_campo(dados, meta, "sujeitos_ears")
    sujeitos = _validar_lista_texto(
        sujeitos_brutos, "sujeitos_ears", erros, exigir=True
    )
    if sujeitos_brutos is not None and isinstance(sujeitos_brutos, list):
        for sujeito in sujeitos_brutos:
            if isinstance(sujeito, str) and not sujeito.strip():
                erros.append("sujeitos_ears: sujeito vazio")

    padrao_evidencia = _obter_campo(dados, meta, "padrao_evidencia")
    if not isinstance(padrao_evidencia, str) or not padrao_evidencia.strip():
        erros.append("padrao_evidencia: obrigatório")
        padrao_evidencia = ""
    else:
        padrao_evidencia = padrao_evidencia.strip()

    extensoes_producao = _validar_lista_texto(
        _obter_campo(dados, meta, "extensoes_producao"),
        "extensoes_producao",
        erros,
        extensoes=True,
    )
    diretorios_producao = _validar_lista_texto(
        _obter_campo(dados, meta, "diretorios_producao"),
        "diretorios_producao",
        erros,
        diretorios=True,
    )
    extensoes_verificacao = _validar_lista_texto(
        _obter_campo(dados, meta, "extensoes_verificacao"),
        "extensoes_verificacao",
        erros,
        extensoes=True,
    )
    diretorios_verificacao = _validar_lista_texto(
        _obter_campo(dados, meta, "diretorios_verificacao"),
        "diretorios_verificacao",
        erros,
        diretorios=True,
    )

    cerimonia = str(
        _obter_campo(dados, meta, "cerimonia_padrao") or "enxuto"
    ).strip()
    if cerimonia not in CERIMONIAS_VALIDAS:
        erros.append(f"cerimonia_padrao: valor inválido {cerimonia!r}")
        cerimonia = "enxuto"

    cmd_render_bruto = _obter_campo(dados, meta, "cmd_render")
    if cmd_render_bruto is None:
        secao_verificacao = dados.get("verificacao")
        if isinstance(secao_verificacao, Mapping):
            cmd_render_bruto = secao_verificacao.get("cmd_render")
    cmd_render: Optional[str] = None
    if cmd_render_bruto is not None:
        if isinstance(cmd_render_bruto, str) and cmd_render_bruto.strip():
            cmd_render = cmd_render_bruto.strip()
        elif isinstance(cmd_render_bruto, list) and all(
            isinstance(item, str) and item.strip() for item in cmd_render_bruto
        ):
            cmd_render = " ".join(item.strip() for item in cmd_render_bruto)
        else:
            erros.append("cmd_render: deve ser string ou lista de strings não vazia")

    revisores = _validar_itens_papel(
        _obter_campo(dados, meta, "revisores"), "revisores", diretorio, erros, avisos
    )
    verificadores = _validar_itens_papel(
        _obter_campo(dados, meta, "verificadores"),
        "verificadores",
        diretorio,
        erros,
        avisos,
    )
    sensores = _validar_sensores(
        _obter_campo(dados, meta, "sensores"),
        diretorio,
        embutido,
        cfg,
        erros,
    )
    guardas_custom = _validar_guardas_custom(
        _obter_campo(dados, meta, "guardas_custom"),
        diretorio,
        embutido,
        cfg,
        erros,
    )
    skills = _carregar_skills(diretorio, erros, avisos)

    try:
        hash_referencia = _sha256_arquivo(manifest_path)
    except OSError:
        hash_referencia = ""

    ok = not erros
    return PackCarregado(
        ok=ok,
        status="VALIDO" if ok else "BLOQUEADO",
        nome=nome_limpo,
        diretorio=diretorio,
        origem=origem,
        embutido=embutido,
        versao=versao,
        manifesto=dict(dados),
        lentes=lentes,
        siglas=tuple(dict.fromkeys(siglas)),
        placeholders=placeholders,
        sujeitos_ears=sujeitos,
        padrao_evidencia=padrao_evidencia,
        extensoes_producao=extensoes_producao,
        diretorios_producao=diretorios_producao,
        extensoes_verificacao=extensoes_verificacao,
        diretorios_verificacao=diretorios_verificacao,
        cerimonia_padrao=cerimonia,
        cmd_render=cmd_render,
        revisores=revisores,
        verificadores=verificadores,
        sensores=sensores,
        guardas_custom=guardas_custom,
        skills=skills,
        erros=tuple(erros),
        avisos=tuple(avisos),
        timestamp_iso_local=timestamp_iso_local(),
        hash_referencia=hash_referencia,
    )


def validar_pack(
    pack: Union[str, Path, PackCarregado],
    projeto: Union[str, Path] = ".",
    config: Optional[Union[ConfigProjeto, str, Path]] = None,
    *,
    home: Optional[Union[str, Path]] = None,
) -> PackCarregado:
    """Valida um pack por nome, diretório ou revalida um pack já carregado."""
    if isinstance(pack, PackCarregado):
        return pack
    candidato = Path(pack) if isinstance(pack, Path) else None
    if candidato is None and isinstance(pack, str):
        possivel = Path(pack)
        try:
            if possivel.is_dir():
                candidato = possivel
        except OSError:
            candidato = None
    if candidato is not None:
        nome = candidato.name
        return carregar_pack(nome, projeto, config, home=home, diretorio_pack=candidato)
    return carregar_pack(str(pack), projeto, config, home=home)


def listar_packs(
    projeto: Union[str, Path] = ".",
    *,
    home: Optional[Union[str, Path]] = None,
) -> tuple[dict[str, Any], ...]:
    """Lista packs disponíveis por precedência de descoberta, sem duplicar nomes."""
    vistos: dict[str, tuple[str, Path]] = {}
    for origem, base in _raizes_descoberta(projeto, home):
        if not base.is_dir():
            continue
        try:
            entradas = sorted(base.iterdir(), key=lambda item: item.name)
        except OSError:
            continue
        for entrada in entradas:
            if not entrada.is_dir() or not _nome_seguro(entrada.name):
                continue
            if entrada.name in vistos:
                continue
            if not (entrada / NOME_PACK_TOML).is_file():
                continue
            vistos[entrada.name] = (origem, entrada)
    resultado: list[dict[str, Any]] = []
    for nome in sorted(vistos):
        origem, diretorio = vistos[nome]
        resultado.append(
            {
                "nome": nome,
                "origem": origem,
                "diretorio": str(diretorio),
                "embutido": origem == "embutido",
            }
        )
    return tuple(resultado)


def caminho_sensor(sensor: Mapping[str, Any]) -> Optional[Path]:
    """Retorna o caminho absoluto já resolvido pelo carregador de pack."""
    bruto = sensor.get("script_path") if isinstance(sensor, Mapping) else None
    if not bruto:
        return None
    caminho = Path(str(bruto))
    return caminho if caminho.is_file() else None
