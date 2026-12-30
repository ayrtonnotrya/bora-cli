"""Parser tipado e congelado de .bora.toml com postura fail-closed."""

from __future__ import annotations

import os
import re
import tomllib
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Mapping, Optional, Union

_SECOES_CRITICAS = ("dominio", "evidencias", "git", "verificacao", "airlock")

_SECOES_CONHECIDAS = {
    "dominio": {
        "pack",
        "cerimonia",
        "vcs",
        "permitir_scripts_pack",
        "agente_cli",
        "arquivos_credencial",
    },
    "evidencias": {"diretorios", "imutavel", "sanitizar_exif"},
    "verificacao": {"cmd_etapa", "cmd_global", "cmd_render", "repetir"},
    "git": {"branch_protegida", "isolar_branch", "push_auto", "remoto_permitido"},
    "conceber": {"max_semente_bytes", "max_historico_bytes"},
    "visual": {"rotas", "timeout_pagina"},
    "planejamento": {
        "modo_esqueleto",
        "max_arquivos_por_etapa",
        "orcamento_mapa_bytes",
        "lote_expansao",
    },
    "limites": {"max_chamadas_sessao", "timeout_padrao_s", "abortar_no_limite"},
    "airlock": {"sanitizar_padrao", "ignorar_padroes", "ignorar_termos"},
    "execucao": {"quorum_verificadores"},
    "rastreabilidade": {"mapa"},
}

_SECOES_TOPO_EXTRAS = {"guardas_custom"}

_PADROES_SENSIVEIS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"PRIVATE KEY"),
    re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}"),
    re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    re.compile(
        r"\b(?:ghp_[A-Za-z0-9]{10,}|sk-[A-Za-z0-9_-]{10,}"
        r"|AIza[0-9A-Za-z_-]{10,}|xox[baprs]-[A-Za-z0-9-]{10,})\b"
    ),
    re.compile(r"\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b"),
    re.compile(r"\b\d{2}\.?\d{3}\.?\d{3}/?\d{4}-?\d{2}\b"),
    re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    re.compile(
        r"(?<!\d)(?:\+?55[\s.-]?)?(?:\(?\d{2}\)?[\s.-]?)?9?\d{4}[\s.-]\d{4}(?!\d)"
    ),
    re.compile(r"(?<!\d)(?:\+?55)?\(?\d{2}\)?9?\d{8}(?!\d)"),
)

_AMOSTRAS_SENSIVEIS = (
    "-----BEGIN PRIVATE KEY-----",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop",
    "AKIAIOSFODNN7EXAMPLE",
    "ghp_abcdefghijklmnopqrstuvwxyz1234567890",
    "sk-abcdefghijklmnopqrstuvwx",
    "AIzaSyA1234567890abcdefghijklmnopqrstuv",
    "xoxb-1234567890-abcdefghijkl",
    "123.456.789-09",
    "12.345.678/0001-95",
    "usuario@exemplo.com",
    "(11) 98765-4321",
    "11987654321",
)

_AMOSTRAS_GENERICAS = ("a", "teste", "arquivo.txt", "texto comum", "12345678901")


@dataclass(frozen=True)
class ConfigDominio:
    pack: str = ""
    cerimonia: str = "enxuto"
    vcs: str = "git"
    permitir_scripts_pack: bool = False
    agente_cli: str = ""
    arquivos_credencial: tuple[str, ...] = ()


@dataclass(frozen=True)
class ConfigEvidencias:
    diretorios: tuple[str, ...] = ("evidencias",)
    imutavel: bool = True
    sanitizar_exif: bool = True


@dataclass(frozen=True)
class ConfigVerificacao:
    cmd_etapa: Optional[str] = None
    cmd_global: Optional[str] = None
    cmd_render: Optional[str] = None
    repetir: int = 1


@dataclass(frozen=True)
class ConfigGit:
    branch_protegida: tuple[str, ...] = ("main",)
    isolar_branch: bool = True
    push_auto: bool = False
    remoto_permitido: tuple[str, ...] = ()


@dataclass(frozen=True)
class ConfigConceber:
    max_semente_bytes: int = 25 * 1024
    max_historico_bytes: int = 60 * 1024


@dataclass(frozen=True)
class ConfigVisual:
    rotas: tuple[str, ...] = ()
    timeout_pagina: int = 30


@dataclass(frozen=True)
class ConfigPlanejamento:
    modo_esqueleto: bool = True
    max_arquivos_por_etapa: int = 6
    orcamento_mapa_bytes: int = 28000
    lote_expansao: int = 3


@dataclass(frozen=True)
class ConfigLimites:
    max_chamadas_sessao: int = 120
    timeout_padrao_s: int = 900
    abortar_no_limite: bool = False


@dataclass(frozen=True)
class ConfigAirlock:
    sanitizar_padrao: bool = True
    ignorar_padroes: tuple[str, ...] = ()
    ignorar_termos: tuple[str, ...] = ()


@dataclass(frozen=True)
class ConfigExecucao:
    quorum_verificadores: int = 2


@dataclass(frozen=True)
class ConfigRastreabilidade:
    mapa: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ConfigProjeto:
    dominio: ConfigDominio = field(default_factory=ConfigDominio)
    evidencias: ConfigEvidencias = field(default_factory=ConfigEvidencias)
    verificacao: ConfigVerificacao = field(default_factory=ConfigVerificacao)
    git: ConfigGit = field(default_factory=ConfigGit)
    conceber: ConfigConceber = field(default_factory=ConfigConceber)
    visual: ConfigVisual = field(default_factory=ConfigVisual)
    planejamento: ConfigPlanejamento = field(default_factory=ConfigPlanejamento)
    limites: ConfigLimites = field(default_factory=ConfigLimites)
    airlock: ConfigAirlock = field(default_factory=ConfigAirlock)
    execucao: ConfigExecucao = field(default_factory=ConfigExecucao)
    rastreabilidade: ConfigRastreabilidade = field(
        default_factory=ConfigRastreabilidade
    )
    guardas_custom: tuple[Mapping[str, Any], ...] = ()
    erro_critico: Optional[str] = None
    avisos: tuple[str, ...] = ()


def _e_texto(valor: Any) -> bool:
    return isinstance(valor, str)


def _e_bool(valor: Any) -> bool:
    return isinstance(valor, bool)


def _e_int(valor: Any) -> bool:
    return isinstance(valor, int) and not isinstance(valor, bool)


def _e_lista_texto(valor: Any) -> bool:
    return isinstance(valor, list) and all(isinstance(item, str) for item in valor)


def _contem_padrao_sensivel(valor: str) -> bool:
    return any(padrao.search(valor) for padrao in _PADROES_SENSIVEIS)


def _regex_e_ampla(padrao: str) -> bool:
    i = 0
    tamanho = len(padrao)
    while i < tamanho:
        caractere = padrao[i]
        if caractere == "\\":
            proximo = padrao[i + 1] if i + 1 < tamanho else ""
            if proximo in "dwDsSbBAZW0123456789":
                return True
            i += 2
            continue
        if caractere in "*+?[](){}|":
            return True
        if caractere == ".":
            return True
        i += 1
    return False


def _padrao_airlock_valido(entrada: str, eh_regex: bool) -> bool:
    if not entrada.strip():
        return False
    if _contem_padrao_sensivel(entrada):
        return False
    if not eh_regex:
        return True
    if _regex_e_ampla(entrada):
        return False
    try:
        compilado = re.compile(entrada)
    except re.error:
        return False
    for amostra in _AMOSTRAS_SENSIVEIS:
        if compilado.search(amostra):
            return False
    for amostra in _AMOSTRAS_GENERICAS:
        if compilado.search(amostra):
            return False
    return True


def _validar_allowlist_airlock(
    dados: Mapping[str, Any], erros: list[str]
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    termos: tuple[str, ...] = ()
    padroes: tuple[str, ...] = ()
    if "ignorar_termos" in dados:
        valor = dados["ignorar_termos"]
        if not _e_lista_texto(valor):
            erros.append("tipo inválido em airlock.ignorar_termos")
        else:
            validos = []
            for entrada in valor:
                if _padrao_airlock_valido(entrada, eh_regex=False):
                    validos.append(entrada)
                else:
                    erros.append(
                        "entrada rejeitada em airlock.ignorar_termos (fail-closed)"
                    )
            termos = tuple(validos)
    if "ignorar_padroes" in dados:
        valor = dados["ignorar_padroes"]
        if not _e_lista_texto(valor):
            erros.append("tipo inválido em airlock.ignorar_padroes")
        else:
            validos = []
            for entrada in valor:
                if _padrao_airlock_valido(entrada, eh_regex=True):
                    validos.append(entrada)
                else:
                    erros.append(
                        "entrada rejeitada em airlock.ignorar_padroes (fail-closed)"
                    )
            padroes = tuple(validos)
    return termos, padroes


def _avisar_desconhecidas(
    dados: Mapping[str, Any], secao: str, avisos: list[str]
) -> None:
    conhecidas = _SECOES_CONHECIDAS[secao]
    for chave in dados:
        if chave not in conhecidas:
            avisos.append(f"chave desconhecida: {secao}.{chave}")


def _secao_dict(
    dados: Mapping[str, Any], secao: str, erros: list[str], avisos: list[str]
) -> Optional[Mapping[str, Any]]:
    if secao not in dados:
        return None
    valor = dados[secao]
    if not isinstance(valor, dict):
        erros.append(f"tipo inválido na seção crítica: {secao}")
        return None
    _avisar_desconhecidas(valor, secao, avisos)
    return valor


def _parse_dominio(
    dados: Mapping[str, Any], erros: list[str], avisos: list[str]
) -> ConfigDominio:
    secao = _secao_dict(dados, "dominio", erros, avisos)
    if secao is None:
        return ConfigDominio()
    padrao = ConfigDominio()
    valores: dict[str, Any] = {
        "pack": padrao.pack,
        "cerimonia": padrao.cerimonia,
        "vcs": padrao.vcs,
        "permitir_scripts_pack": padrao.permitir_scripts_pack,
        "agente_cli": padrao.agente_cli,
        "arquivos_credencial": padrao.arquivos_credencial,
    }
    for chave, tipo in (
        ("pack", "str"),
        ("cerimonia", "str"),
        ("vcs", "str"),
        ("agente_cli", "str"),
    ):
        if chave in secao:
            valor = secao[chave]
            if _e_texto(valor):
                valores[chave] = valor
            else:
                erros.append(f"tipo inválido em dominio.{chave}")
    if "permitir_scripts_pack" in secao:
        valor = secao["permitir_scripts_pack"]
        if _e_bool(valor):
            valores["permitir_scripts_pack"] = valor
        else:
            erros.append("tipo inválido em dominio.permitir_scripts_pack")
    if "arquivos_credencial" in secao:
        valor = secao["arquivos_credencial"]
        if _e_lista_texto(valor):
            valores["arquivos_credencial"] = tuple(valor)
        else:
            erros.append("tipo inválido em dominio.arquivos_credencial")
    return ConfigDominio(**valores)


def _parse_evidencias(
    dados: Mapping[str, Any], erros: list[str], avisos: list[str]
) -> ConfigEvidencias:
    secao = _secao_dict(dados, "evidencias", erros, avisos)
    if secao is None:
        return ConfigEvidencias()
    padrao = ConfigEvidencias()
    valores: dict[str, Any] = {
        "diretorios": padrao.diretorios,
        "imutavel": padrao.imutavel,
        "sanitizar_exif": padrao.sanitizar_exif,
    }
    if "diretorios" in secao:
        valor = secao["diretorios"]
        if _e_lista_texto(valor):
            valores["diretorios"] = tuple(valor)
        else:
            erros.append("tipo inválido em evidencias.diretorios")
    if "imutavel" in secao:
        valor = secao["imutavel"]
        if not _e_bool(valor):
            erros.append("tipo inválido em evidencias.imutavel")
        elif valor is False:
            erros.append(
                "evidencias.imutavel=false tenta desativar guarda determinística"
            )
        else:
            valores["imutavel"] = True
    if "sanitizar_exif" in secao:
        valor = secao["sanitizar_exif"]
        if _e_bool(valor):
            valores["sanitizar_exif"] = valor
        else:
            erros.append("tipo inválido em evidencias.sanitizar_exif")
    return ConfigEvidencias(**valores)


def _parse_verificacao(
    dados: Mapping[str, Any], erros: list[str], avisos: list[str]
) -> ConfigVerificacao:
    secao = _secao_dict(dados, "verificacao", erros, avisos)
    if secao is None:
        return ConfigVerificacao()
    padrao = ConfigVerificacao()
    valores: dict[str, Any] = {
        "cmd_etapa": padrao.cmd_etapa,
        "cmd_global": padrao.cmd_global,
        "cmd_render": padrao.cmd_render,
        "repetir": padrao.repetir,
    }
    for chave in ("cmd_etapa", "cmd_global", "cmd_render"):
        if chave in secao:
            valor = secao[chave]
            if _e_texto(valor):
                valores[chave] = valor
            else:
                erros.append(f"tipo inválido em verificacao.{chave}")
    if "repetir" in secao:
        valor = secao["repetir"]
        if _e_int(valor) and valor >= 1:
            valores["repetir"] = valor
        else:
            erros.append("tipo inválido em verificacao.repetir")
    return ConfigVerificacao(**valores)


def _parse_git(
    dados: Mapping[str, Any], erros: list[str], avisos: list[str]
) -> ConfigGit:
    secao = _secao_dict(dados, "git", erros, avisos)
    if secao is None:
        return ConfigGit()
    padrao = ConfigGit()
    valores: dict[str, Any] = {
        "branch_protegida": padrao.branch_protegida,
        "isolar_branch": padrao.isolar_branch,
        "push_auto": padrao.push_auto,
        "remoto_permitido": padrao.remoto_permitido,
    }
    if "branch_protegida" in secao:
        valor = secao["branch_protegida"]
        if _e_lista_texto(valor):
            valores["branch_protegida"] = tuple(valor)
        else:
            erros.append("tipo inválido em git.branch_protegida")
    for chave in ("isolar_branch", "push_auto"):
        if chave in secao:
            valor = secao[chave]
            if _e_bool(valor):
                valores[chave] = valor
            else:
                erros.append(f"tipo inválido em git.{chave}")
    if "remoto_permitido" in secao:
        valor = secao["remoto_permitido"]
        if _e_texto(valor):
            valores["remoto_permitido"] = (valor,)
        elif _e_lista_texto(valor):
            valores["remoto_permitido"] = tuple(valor)
        elif _e_bool(valor):
            valores["remoto_permitido"] = ("*",) if valor else ()
        else:
            erros.append("tipo inválido em git.remoto_permitido")
    return ConfigGit(**valores)


def _secao_nao_critica(
    dados: Mapping[str, Any], secao: str, avisos: list[str]
) -> Optional[Mapping[str, Any]]:
    if secao not in dados:
        return None
    valor = dados[secao]
    if not isinstance(valor, dict):
        avisos.append(f"seção ignorada por tipo inválido: {secao}")
        return None
    _avisar_desconhecidas(valor, secao, avisos)
    return valor


def _parse_conceber(dados: Mapping[str, Any], avisos: list[str]) -> ConfigConceber:
    secao = _secao_nao_critica(dados, "conceber", avisos)
    if secao is None:
        return ConfigConceber()
    padrao = ConfigConceber()
    valores: dict[str, Any] = {
        "max_semente_bytes": padrao.max_semente_bytes,
        "max_historico_bytes": padrao.max_historico_bytes,
    }
    for chave in valores:
        if chave in secao:
            valor = secao[chave]
            if _e_int(valor) and valor > 0:
                valores[chave] = valor
            else:
                avisos.append(f"tipo inválido ignorado em conceber.{chave}")
    return ConfigConceber(**valores)


def _parse_visual(dados: Mapping[str, Any], avisos: list[str]) -> ConfigVisual:
    secao = _secao_nao_critica(dados, "visual", avisos)
    if secao is None:
        return ConfigVisual()
    padrao = ConfigVisual()
    valores: dict[str, Any] = {
        "rotas": padrao.rotas,
        "timeout_pagina": padrao.timeout_pagina,
    }
    if "rotas" in secao:
        valor = secao["rotas"]
        if _e_lista_texto(valor):
            valores["rotas"] = tuple(valor)
        else:
            avisos.append("tipo inválido ignorado em visual.rotas")
    if "timeout_pagina" in secao:
        valor = secao["timeout_pagina"]
        if _e_int(valor) and valor > 0:
            valores["timeout_pagina"] = valor
        else:
            avisos.append("tipo inválido ignorado em visual.timeout_pagina")
    return ConfigVisual(**valores)


def _parse_planejamento(
    dados: Mapping[str, Any], avisos: list[str]
) -> ConfigPlanejamento:
    secao = _secao_nao_critica(dados, "planejamento", avisos)
    if secao is None:
        return ConfigPlanejamento()
    padrao = ConfigPlanejamento()
    valores: dict[str, Any] = {
        "modo_esqueleto": padrao.modo_esqueleto,
        "max_arquivos_por_etapa": padrao.max_arquivos_por_etapa,
        "orcamento_mapa_bytes": padrao.orcamento_mapa_bytes,
        "lote_expansao": padrao.lote_expansao,
    }
    if "modo_esqueleto" in secao:
        valor = secao["modo_esqueleto"]
        if _e_bool(valor):
            valores["modo_esqueleto"] = valor
        else:
            avisos.append("tipo inválido ignorado em planejamento.modo_esqueleto")
    for chave in (
        "max_arquivos_por_etapa",
        "orcamento_mapa_bytes",
        "lote_expansao",
    ):
        if chave in secao:
            valor = secao[chave]
            if _e_int(valor) and valor > 0:
                valores[chave] = valor
            else:
                avisos.append(f"tipo inválido ignorado em planejamento.{chave}")
    return ConfigPlanejamento(**valores)


def _parse_limites(dados: Mapping[str, Any], avisos: list[str]) -> ConfigLimites:
    secao = _secao_nao_critica(dados, "limites", avisos)
    if secao is None:
        return ConfigLimites()
    padrao = ConfigLimites()
    valores: dict[str, Any] = {
        "max_chamadas_sessao": padrao.max_chamadas_sessao,
        "timeout_padrao_s": padrao.timeout_padrao_s,
        "abortar_no_limite": padrao.abortar_no_limite,
    }
    for chave in ("max_chamadas_sessao", "timeout_padrao_s"):
        if chave in secao:
            valor = secao[chave]
            if _e_int(valor) and valor > 0:
                valores[chave] = valor
            else:
                avisos.append(f"tipo inválido ignorado em limites.{chave}")
    if "abortar_no_limite" in secao:
        valor = secao["abortar_no_limite"]
        if _e_bool(valor):
            valores["abortar_no_limite"] = valor
        else:
            avisos.append("tipo inválido ignorado em limites.abortar_no_limite")
    return ConfigLimites(**valores)


def _parse_airlock(
    dados: Mapping[str, Any], erros: list[str], avisos: list[str]
) -> ConfigAirlock:
    secao = _secao_dict(dados, "airlock", erros, avisos)
    if secao is None:
        return ConfigAirlock()
    sanitizar = True
    if "sanitizar_padrao" in secao:
        valor = secao["sanitizar_padrao"]
        if not _e_bool(valor):
            erros.append("tipo inválido em airlock.sanitizar_padrao")
        elif valor is False:
            erros.append(
                "airlock.sanitizar_padrao=false tenta desativar guarda determinística"
            )
        else:
            sanitizar = True
    termos, padroes = _validar_allowlist_airlock(secao, erros)
    return ConfigAirlock(
        sanitizar_padrao=sanitizar,
        ignorar_padroes=padroes,
        ignorar_termos=termos,
    )


def _parse_execucao(dados: Mapping[str, Any], avisos: list[str]) -> ConfigExecucao:
    secao = _secao_nao_critica(dados, "execucao", avisos)
    if secao is None:
        return ConfigExecucao()
    padrao = ConfigExecucao()
    valores = {"quorum_verificadores": padrao.quorum_verificadores}
    if "quorum_verificadores" in secao:
        valor = secao["quorum_verificadores"]
        if _e_int(valor) and valor >= 1:
            valores["quorum_verificadores"] = valor
        else:
            avisos.append("tipo inválido ignorado em execucao.quorum_verificadores")
    return ConfigExecucao(**valores)


def _parse_rastreabilidade(
    dados: Mapping[str, Any], avisos: list[str]
) -> ConfigRastreabilidade:
    secao = _secao_nao_critica(dados, "rastreabilidade", avisos)
    if secao is None:
        return ConfigRastreabilidade()
    mapa: Mapping[str, Any] = {}
    if "mapa" in secao:
        valor = secao["mapa"]
        if isinstance(valor, dict):
            mapa = dict(valor)
        else:
            avisos.append("tipo inválido ignorado em rastreabilidade.mapa")
    return ConfigRastreabilidade(mapa=mapa)


def _parse_guardas_custom(
    dados: Mapping[str, Any], avisos: list[str]
) -> tuple[Mapping[str, Any], ...]:
    if "guardas_custom" not in dados:
        return ()
    valor = dados["guardas_custom"]
    if not isinstance(valor, list) or not all(isinstance(item, dict) for item in valor):
        avisos.append("tipo inválido ignorado em guardas_custom")
        return ()
    return tuple(dict(item) for item in valor)


def caminho_config_global() -> Path:
    """Caminho do config.toml global do usuário (XDG_CONFIG_HOME ou ~/.config)."""
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    base = (
        Path(os.path.expanduser(xdg))
        if xdg
        else Path.home() / ".config"
    )
    return base / "bora" / "config.toml"


def _carregar_preferencias_globais() -> tuple[dict[str, Any], Optional[str]]:
    caminho = caminho_config_global()
    if not caminho.exists():
        return {}, None
    try:
        with caminho.open("rb") as arquivo:
            dados = tomllib.load(arquivo)
    except tomllib.TOMLDecodeError as exc:
        return {}, f"sintaxe TOML inválida em config global: {exc}"
    except OSError as exc:
        return {}, f"falha ao ler configuração global: {exc}"
    if not isinstance(dados, Mapping):
        return {}, "conteúdo TOML inválido em config global"
    secao = dados.get("dominio")
    if secao is None:
        return {}, None
    if not isinstance(secao, Mapping):
        return {}, "tipo inválido na seção crítica global: dominio"
    from .airlock import sanitizar_texto_airlock

    prefs: dict[str, Any] = {}
    erros: list[str] = []
    if "agente_cli" in secao:
        valor = secao["agente_cli"]
        if isinstance(valor, str):
            prefs["agente_cli"] = sanitizar_texto_airlock(valor)
        else:
            erros.append("tipo inválido em dominio.agente_cli (global)")
    if "arquivos_credencial" in secao:
        valor = secao["arquivos_credencial"]
        if isinstance(valor, list) and all(isinstance(item, str) for item in valor):
            prefs["arquivos_credencial"] = tuple(
                sanitizar_texto_airlock(item) for item in valor
            )
        else:
            erros.append("tipo inválido em dominio.arquivos_credencial (global)")
    return prefs, ("; ".join(erros) if erros else None)


def carregar_config_global() -> ConfigProjeto:
    """Retorna apenas preferências globais de agente (read-only, fail-closed)."""
    prefs, erro = _carregar_preferencias_globais()
    dominio = ConfigDominio(
        agente_cli=str(prefs.get("agente_cli") or ""),
        arquivos_credencial=tuple(prefs.get("arquivos_credencial") or ()),
    )
    return ConfigProjeto(dominio=dominio, erro_critico=erro)


def _config_com_erro(mensagem: str, avisos: Optional[list[str]] = None) -> ConfigProjeto:
    return ConfigProjeto(erro_critico=mensagem, avisos=tuple(avisos or ()))


def carregar_config(
    caminho: Union[str, Path, None] = None,
) -> ConfigProjeto:
    """Lê ``.bora.toml`` e retorna :class:`ConfigProjeto` congelado.

    Erros de sintaxe TOML ou tipos inválidos em seções críticas preenchem
    ``erro_critico`` (fail-closed). Chaves desconhecidas viram apenas avisos.
    """
    if caminho is None:
        destino = Path.cwd() / ".bora.toml"
    else:
        destino = Path(caminho)
        if destino.is_dir():
            destino = destino / ".bora.toml"
    if destino.exists():
        try:
            with destino.open("rb") as arquivo:
                dados = tomllib.load(arquivo)
        except tomllib.TOMLDecodeError as exc:
            return _config_com_erro(f"sintaxe TOML inválida: {exc}")
        except OSError as exc:
            return _config_com_erro(f"falha ao ler configuração: {exc}")
        if not isinstance(dados, dict):
            return _config_com_erro("conteúdo TOML inválido")
    else:
        dados = {}

    erros: list[str] = []
    avisos: list[str] = []

    for chave in dados:
        if chave not in _SECOES_CONHECIDAS and chave not in _SECOES_TOPO_EXTRAS:
            avisos.append(f"chave desconhecida: {chave}")

    dominio = _parse_dominio(dados, erros, avisos)
    secao_projeto = dados.get("dominio")
    chaves_dominio_projeto = (
        set(secao_projeto.keys())
        if isinstance(secao_projeto, Mapping)
        else set()
    )
    preferencias_globais, erro_global = _carregar_preferencias_globais()
    if preferencias_globais:
        dominio = replace(
            dominio,
            agente_cli=(
                dominio.agente_cli
                if "agente_cli" in chaves_dominio_projeto
                else str(preferencias_globais.get("agente_cli", dominio.agente_cli))
            ),
            arquivos_credencial=(
                dominio.arquivos_credencial
                if "arquivos_credencial" in chaves_dominio_projeto
                else tuple(
                    preferencias_globais.get(
                        "arquivos_credencial", dominio.arquivos_credencial
                    )
                )
            ),
        )
    if erro_global:
        erros.append(erro_global)
    evidencias = _parse_evidencias(dados, erros, avisos)
    verificacao = _parse_verificacao(dados, erros, avisos)
    git = _parse_git(dados, erros, avisos)
    conceber = _parse_conceber(dados, avisos)
    visual = _parse_visual(dados, avisos)
    planejamento = _parse_planejamento(dados, avisos)
    limites = _parse_limites(dados, avisos)
    airlock = _parse_airlock(dados, erros, avisos)
    execucao = _parse_execucao(dados, avisos)
    rastreabilidade = _parse_rastreabilidade(dados, avisos)
    guardas_custom = _parse_guardas_custom(dados, avisos)

    erro_critico = "; ".join(erros) if erros else None
    return ConfigProjeto(
        dominio=dominio,
        evidencias=evidencias,
        verificacao=verificacao,
        git=git,
        conceber=conceber,
        visual=visual,
        planejamento=planejamento,
        limites=limites,
        airlock=airlock,
        execucao=execucao,
        rastreabilidade=rastreabilidade,
        guardas_custom=guardas_custom,
        erro_critico=erro_critico,
        avisos=tuple(avisos),
    )
