"""Fase 0 (`bora conceber`): semente congelada, sessão cache-first e síntese de diretriz."""

from __future__ import annotations

import argparse
import hashlib
import inspect
import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Mapping, Optional, Sequence, TextIO, Union

from .airlock import (
    CODIGO_AIRLOCK_RESIDUAL,
    ErroAirlockResidual,
    sanitizar_texto_airlock,
    verificar_residual_airlock,
)
from .caminhos import (
    NORMATIVA_PATH,
    escrever_texto_atomico,
    timestamp_iso_local,
)
from .config import ConfigProjeto, carregar_config
from .diretriz import (
    CODIGO_BLOQUEIO_DIRETRIZ,
    SECOES_OBRIGATORIAS,
    ResultadoFinalizacao,
    ResultadoLinter,
    extrair_meta_diretriz,
    finalizar_diretriz,
    formatar_relatorio_linter,
    normalizar_diretriz,
    validar_qualidade_diretriz,
)
from .git_workspace import (
    ReadOnlyGuard,
    ViolacaoReadOnlyError,
    executar_git,
    reverter_arquivos,
)
from . import packs as _mod_packs
from .petreas import ler_blocos_petreos
from .runner import (
    DELIMITADOR_DADOS_ABERTURA,
    STATUS_AGENTE_NAO_CONFIGURADO,
    STATUS_INTERROMPIDO,
    ResultadoExecucao,
    cercar_dados_nao_confiaveis,
    cercar_diretiva_operador,
    executar_agente_cli,
)

SCHEMA_VERSION = 1
ORIGEM_SEMENTE = "bora.core.conceber:gerar_semente_congelada"
ORIGEM_SESSAO = "bora.core.conceber:SessaoConcepcao"
CAMINHO_SESSAO_CONCEPCAO = (
    Path(".bora") / "runtime" / "consolidado" / "_concepcao_sessao.json"
)
CAMINHO_SESSAO_CONCEPCAO_LEGADO = (
    Path(".bora") / "runtime" / "consolidado" / "_concecao_sessao.json"
)
CAMINHO_SEMENTE_CONCEPCAO = (
    Path(".bora") / "runtime" / "consolidado" / "_semente_congelada.md"
)
PROMPT_ENTREVISTADOR = (
    Path(__file__).resolve().parent
    / "prompts"
    / "concepcao"
    / "01-entrevistador-diretriz.md"
)
PROFUNDIDADE_ARVORE_PADRAO = 3
LIMITE_ENTRADAS_ARVORE = 240
LIMITE_ENTRADAS_PACK = 160
LIMITE_EVIDENCIAS = 120
MAX_BYTES_SEMENTE_PADRAO = 25 * 1024
MAX_BYTES_HISTORICO_PADRAO = 60 * 1024
VARIANT_ENTREVISTA = "low"
VARIANT_SINTESE: Optional[str] = None
ROTULO_ENTRADA_ATUAL = "Resposta Atual"
ROTULO_SINTESE = "Instrução de Síntese Final"
DIRETORIOS_IGNORADOS_ARVORE = {
    ".git",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".venv",
    "venv",
    "node_modules",
    "dist",
    "build",
    "htmlcov",
}
_PREFIXOS_EFEMEROS_ARVORE = (
    ".bora/runtime",
    ".bora/arquivo",
)
_EXTENSOES_TEXTO = {
    ".md",
    ".txt",
    ".py",
    ".toml",
    ".json",
    ".csv",
    ".yaml",
    ".yml",
    ".xml",
    ".typ",
    ".html",
    ".css",
    ".js",
    ".sh",
    ".ini",
    ".cfg",
}
_RE_VER_LINHA = re.compile(
    r"^(?P<arquivo>.+?):(?P<linha>\d+)(?::(?P<fim>\d+))?$"
)
_RE_TITULO_MD = re.compile(r"^#\s+")
_RE_SECAO_MD = re.compile(r"^##\s+")


class ErroConcepcao(RuntimeError):
    """Erro base da Fase 0 com código de saída da CLI."""

    codigo = CODIGO_BLOQUEIO_DIRETRIZ


class ErroAgenteNaoConfigurado(ErroConcepcao):
    codigo = 1


class ErroSessaoConcepcao(ErroConcepcao):
    codigo = CODIGO_BLOQUEIO_DIRETRIZ


class ErroTurnoAgente(ErroConcepcao):
    def __init__(self, mensagem: str, codigo: int = CODIGO_BLOQUEIO_DIRETRIZ) -> None:
        super().__init__(mensagem)
        self.codigo = codigo


class _ErroUsoConceber(ValueError):
    pass


@dataclass(frozen=True)
class SementeCongelada:
    texto: str
    hash_sha256: str
    bytes_tamanho: int
    limite_bytes: int
    truncada: bool = False
    profundidade: int = PROFUNDIDADE_ARVORE_PADRAO

    def __str__(self) -> str:
        return self.texto

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "origem": ORIGEM_SEMENTE,
            "hash_referencia": self.hash_sha256,
            "timestamp_iso_local": timestamp_iso_local(),
            "status": "TRUNCADA" if self.truncada else "CONGELADA",
            "texto": self.texto,
            "hash_sha256": self.hash_sha256,
            "bytes_tamanho": self.bytes_tamanho,
            "limite_bytes": self.limite_bytes,
            "truncada": self.truncada,
            "profundidade": self.profundidade,
        }


@dataclass(frozen=True)
class TurnoConcepcao:
    numero: int
    entrada: str
    resposta: str
    variant: Optional[str] = VARIANT_ENTREVISTA
    tipo: str = "entrevista"
    timestamp_iso_local: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "numero": self.numero,
            "entrada": self.entrada,
            "resposta": self.resposta,
            "variant": self.variant,
            "tipo": self.tipo,
            "timestamp_iso_local": self.timestamp_iso_local,
        }

    @classmethod
    def from_dict(cls, dados: Mapping[str, Any]) -> "TurnoConcepcao":
        return cls(
            numero=int(dados.get("numero", 0)),
            entrada=str(dados.get("entrada", "")),
            resposta=str(dados.get("resposta", "")),
            variant=dados.get("variant"),
            tipo=str(dados.get("tipo", "entrevista")),
            timestamp_iso_local=str(dados.get("timestamp_iso_local", "")),
        )


@dataclass(frozen=True)
class HistoricoMontado:
    texto: str
    bytes_tamanho: int
    compactado: bool
    turnos_totais: int
    turnos_incluidos: tuple[int, ...] = ()
    turnos_compactados: tuple[int, ...] = ()
    hash_sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "compactado": self.compactado,
            "bytes_tamanho": self.bytes_tamanho,
            "turnos_totais": self.turnos_totais,
            "turnos_incluidos": list(self.turnos_incluidos),
            "turnos_compactados": list(self.turnos_compactados),
            "hash_sha256": self.hash_sha256,
        }


@dataclass(frozen=True)
class ResultadoComandoLocal:
    tipo: str
    saida: str
    encerrar: bool = False
    finalizar: bool = False
    solicitar_edicao: bool = False

    def __bool__(self) -> bool:
        return self.tipo != "erro"


def caminho_sessao_conceber(projeto: Union[str, Path] = ".") -> Path:
    return Path(projeto) / CAMINHO_SESSAO_CONCEPCAO


def caminho_sessao_conceber_legado(projeto: Union[str, Path] = ".") -> Path:
    return Path(projeto) / CAMINHO_SESSAO_CONCEPCAO_LEGADO


caminho_sessao = caminho_sessao_conceber


def caminho_semente_conceber(projeto: Union[str, Path] = ".") -> Path:
    return Path(projeto) / CAMINHO_SEMENTE_CONCEPCAO


def _resolver_config(projeto: Union[str, Path], config: Optional[Any]) -> ConfigProjeto:
    if isinstance(config, ConfigProjeto):
        cfg = config
    elif isinstance(config, (str, Path)):
        cfg = carregar_config(config)
    elif config is None:
        caminho = Path(projeto) / ".bora.toml"
        cfg = carregar_config(caminho) if caminho.exists() else ConfigProjeto()
    else:
        cfg = ConfigProjeto()
    if cfg.erro_critico:
        raise ErroSessaoConcepcao(f"configuração inválida: {cfg.erro_critico}")
    return cfg


def _cortar_bytes_utf8(texto: str, limite: int) -> str:
    limite = max(0, int(limite))
    dados = str(texto).encode("utf-8")
    if len(dados) <= limite:
        return str(texto)
    return dados[:limite].decode("utf-8", errors="ignore")


def _sha256_texto(texto: str) -> str:
    return hashlib.sha256(str(texto).encode("utf-8")).hexdigest()


def _sha256_arquivo(caminho: Path) -> str:
    digest = hashlib.sha256()
    with caminho.open("rb") as arquivo:
        for bloco in iter(lambda: arquivo.read(1024 * 1024), b""):
            digest.update(bloco)
    return digest.hexdigest()


def _relativo_limpo(caminho: Path, raiz: Path) -> str:
    try:
        return caminho.relative_to(raiz).as_posix()
    except ValueError:
        return caminho.as_posix()


def _e_prefixo_efemero(relativo: str) -> bool:
    return any(
        relativo == prefixo or relativo.startswith(prefixo + "/")
        for prefixo in _PREFIXOS_EFEMEROS_ARVORE
    )


def _resumir_arvore(
    raiz: Path,
    profundidade: int = PROFUNDIDADE_ARVORE_PADRAO,
    limite_entradas: int = LIMITE_ENTRADAS_ARVORE,
) -> list[str]:
    linhas: list[str] = []
    contador = 0
    truncada = False

    def _visitar(diretorio: Path, nivel: int) -> None:
        nonlocal contador, truncada
        if nivel > profundidade or truncada:
            return
        try:
            filhos = sorted(diretorio.iterdir(), key=lambda item: item.name)
        except OSError:
            return
        for filho in filhos:
            if contador >= limite_entradas:
                truncada = True
                return
            nome = filho.name
            if nome in DIRETORIOS_IGNORADOS_ARVORE:
                continue
            relativo = _relativo_limpo(filho, raiz)
            if _e_prefixo_efemero(relativo):
                continue
            try:
                eh_dir = filho.is_dir() and not filho.is_symlink()
                eh_link = filho.is_symlink()
            except OSError:
                continue
            sufixo = "/" if eh_dir else "@" if eh_link else ""
            linhas.append(f"{'  ' * (nivel - 1)}- {nome}{sufixo}")
            contador += 1
            if eh_dir:
                _visitar(filho, nivel + 1)
                if truncada:
                    return

    _visitar(raiz, 1)
    if truncada:
        linhas.append(f"- [árvore truncada em {limite_entradas} entradas]")
    if not linhas:
        linhas.append("- [projeto vazio ou sem entradas legíveis]")
    return linhas


def _mapa_pack(
    projeto: Path,
    cfg: ConfigProjeto,
) -> list[str]:
    linhas: list[str] = []
    nome_pack = cfg.dominio.pack.strip()
    if not nome_pack:
        linhas.append("- Nenhum pack declarado em [dominio].pack.")
        linhas.append("- Diretórios canônicos: evidencias/, modelo/, saida/, docs/ e docs/ciclos/.")
        return linhas
    pack = _mod_packs.carregar_pack(nome_pack, projeto, cfg)
    if not pack.ok:
        erros = "; ".join(pack.erros) or pack.status
        linhas.append(f"- Pack '{nome_pack}' inválido: {sanitizar_texto_airlock(erros)}")
        return linhas
    linhas.append(
        f"- Pack ativo: {pack.nome} (versão {pack.versao}; origem: {pack.origem or 'desconhecida'})"
    )
    linhas.append(f"- Cerimônia padrão: {pack.cerimonia_padrao}")
    linhas.append(f"- Sujeitos EARS: {', '.join(pack.sujeitos_ears)}")
    linhas.append(f"- Padrão de evidência: {pack.padrao_evidencia}")
    linhas.append(
        "- Diretórios de produção: "
        + (", ".join(pack.diretorios_producao) or "(nenhum)")
        + "; de verificação: "
        + (", ".join(pack.diretorios_verificacao) or "(nenhum)")
    )
    linhas.append(
        "- Extensões de produção: "
        + (", ".join(pack.extensoes_producao) or "(nenhuma)")
        + "; de verificação: "
        + (", ".join(pack.extensoes_verificacao) or "(nenhuma)")
    )
    for lente in pack.lentes:
        sigla = lente.get("sigla") or lente.get("id") or ""
        nome = lente.get("nome") or lente.get("titulo") or ""
        linhas.append(f"- Lente {sigla}: {nome}".strip())
    for skill in pack.skills:
        linhas.append(
            f"- Skill {skill.nome}: {sanitizar_texto_airlock(skill.descricao)}"
        )
    for sensor in pack.sensores:
        nome_sensor = str(
            sensor.get("nome") or sensor.get("id") or sensor.get("script") or "sensor"
        )
        linhas.append(f"- Sensor: {nome_sensor}")
    if pack.diretorio is not None and pack.diretorio.is_dir():
        arquivos: list[str] = []
        base = pack.diretorio
        for atual, diretorios, nomes in os.walk(base, followlinks=False):
            diretorios[:] = sorted(
                item for item in diretorios if item not in DIRETORIOS_IGNORADOS_ARVORE
            )
            caminho_atual = Path(atual)
            relativo_dir = caminho_atual.relative_to(base)
            if len(relativo_dir.parts) >= 2:
                diretorios[:] = []
            for nome in sorted(nomes):
                relativo = (relativo_dir / nome).as_posix()
                arquivos.append(relativo)
                if len(arquivos) >= LIMITE_ENTRADAS_PACK:
                    break
            if len(arquivos) >= LIMITE_ENTRADAS_PACK:
                break
        linhas.append("- Artefatos do pack (até 2 níveis):")
        for relativo in sorted(arquivos)[:LIMITE_ENTRADAS_PACK]:
            linhas.append(f"  - {relativo}")
        if not arquivos:
            linhas.append("  - (nenhum artefato encontrado)")
    return linhas


def _indice_petreas(projeto: Path) -> list[str]:
    caminho = projeto / NORMATIVA_PATH
    if not caminho.is_file():
        return [f"- {NORMATIVA_PATH.as_posix()} ausente."]
    try:
        texto = caminho.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return [f"- Falha ao ler {NORMATIVA_PATH.as_posix()}: {exc}"]
    blocos = ler_blocos_petreos(texto)
    if not blocos:
        return [f"- Nenhuma Cláusula Pétrea detectada em {NORMATIVA_PATH.as_posix()}."]
    return [f"- {bloco.id} — {bloco.titulo}" for bloco in blocos]


def _commits_e_manifestos(projeto: Path) -> list[str]:
    linhas: list[str] = []
    resultado = executar_git(
        ["log", "--format=%h %s", "-n", "15"], cwd=projeto, timeout=10
    )
    if resultado.ok and resultado.stdout.strip():
        linhas.append("- Últimos commits:")
        for linha in resultado.stdout.strip().splitlines()[:15]:
            linhas.append(f"  - {sanitizar_texto_airlock(linha.strip())}")
    else:
        linhas.append("- Histórico Git indisponível.")
    manifestos: list[Path] = []
    base_ciclos = projeto / "docs" / "ciclos"
    if base_ciclos.is_dir():
        try:
            manifestos = sorted(
                (caminho for caminho in base_ciclos.glob("ciclo-*/manifesto.md") if caminho.is_file()),
                key=lambda item: item.as_posix(),
            )
        except OSError:
            manifestos = []
    if manifestos:
        linhas.append("- Manifestos recentes:")
        for caminho in manifestos[-15:]:
            relativo = _relativo_limpo(caminho, projeto)
            try:
                digest = _sha256_arquivo(caminho)[:12]
                resumo = ""
                texto = caminho.read_text(encoding="utf-8", errors="replace")
                for linha in texto.splitlines():
                    limpa = linha.strip()
                    if limpa and not limpa.startswith("<!--"):
                        resumo = sanitizar_texto_airlock(limpa[:120])
                        break
                linhas.append(f"  - {relativo} (sha256:{digest}) {resumo}".rstrip())
            except OSError:
                linhas.append(f"  - {relativo} (ilegível)")
    else:
        linhas.append("- Manifestos: nenhum em docs/ciclos/ciclo-*/manifesto.md.")
    return linhas


def _inventario_evidencias(
    projeto: Path, cfg: ConfigProjeto, insumos: Sequence[Union[str, Path]]
) -> list[str]:
    linhas: list[str] = []
    linhas.append("- Insumos declarados via --insumo:")
    if not insumos:
        linhas.append("  - (nenhum)")
    for item in insumos:
        bruto = str(item)
        caminho = Path(bruto)
        if not caminho.is_absolute():
            caminho = projeto / caminho
        relativo = _relativo_limpo(caminho, projeto) if caminho.is_absolute() else bruto
        try:
            existe = caminho.exists()
        except OSError:
            existe = False
        if not existe:
            linhas.append(f"  - {sanitizar_texto_airlock(bruto)} (ausente)")
            continue
        if caminho.is_file():
            try:
                digest = _sha256_arquivo(caminho)[:16]
                tamanho = caminho.stat().st_size
                marcador = " [evidencias]" if any(
                    relativo == dir_ or relativo.startswith(dir_.rstrip("/") + "/")
                    for dir_ in cfg.evidencias.diretorios
                ) else ""
                linhas.append(
                    f"  - {sanitizar_texto_airlock(relativo)} "
                    f"(sha256:{digest}; {tamanho} B){marcador}"
                )
            except OSError:
                linhas.append(f"  - {sanitizar_texto_airlock(relativo)} (ilegível)")
        elif caminho.is_dir():
            try:
                quantidade = sum(1 for _ in caminho.iterdir())
            except OSError:
                quantidade = 0
            linhas.append(
                f"  - {sanitizar_texto_airlock(relativo)}/ (diretório; {quantidade} entradas)"
            )
    linhas.append("- Evidências registradas nos diretórios declarados:")
    encontrados = 0
    for diretorio in cfg.evidencias.diretorios:
        base = projeto / diretorio
        if not base.exists():
            linhas.append(f"  - {diretorio}/ (ausente)")
            continue
        if not base.is_dir():
            linhas.append(f"  - {diretorio} (não é diretório)")
            continue
        arquivos: list[Path] = []
        for atual, diretorios, nomes in os.walk(base, followlinks=False):
            diretorios[:] = sorted(
                item for item in diretorios if item not in DIRETORIOS_IGNORADOS_ARVORE
            )
            for nome in sorted(nomes):
                arquivos.append(Path(atual) / nome)
        for caminho in sorted(arquivos):
            if encontrados >= LIMITE_EVIDENCIAS:
                linhas.append(f"  - [...] limite de {LIMITE_EVIDENCIAS} evidências atingido]")
                return linhas
            relativo = _relativo_limpo(caminho, projeto)
            try:
                tamanho = caminho.stat().st_size
                digest = _sha256_arquivo(caminho)[:16]
                linhas.append(
                    f"  - {sanitizar_texto_airlock(relativo)} (sha256:{digest}; {tamanho} B)"
                )
            except OSError:
                linhas.append(f"  - {sanitizar_texto_airlock(relativo)} (ilegível)")
            encontrados += 1
        if not arquivos:
            linhas.append(f"  - {diretorio}/ (vazio)")
    return linhas


def _montar_semente(
    secoes: Sequence[tuple[str, Sequence[str]]],
    max_bytes: int,
    profundidade: int,
) -> tuple[str, bool]:
    cabecalho = [
        "# SEMENTE CONGELADA DO PROJETO",
        "",
        "> Gerada deterministicamente em 0 tokens; não mutar durante a entrevista.",
        "",
    ]
    corpos = [
        (titulo, list(linhas) if linhas else ["- (sem conteúdo)"])
        for titulo, linhas in secoes
    ]

    def _render(corpos_atuais: Sequence[tuple[str, Sequence[str]]]) -> str:
        linhas_saida: list[str] = list(cabecalho)
        for titulo, linhas in corpos_atuais:
            linhas_saida.append(titulo)
            linhas_saida.append("")
            linhas_saida.extend(linhas)
            linhas_saida.append("")
        while linhas_saida and not linhas_saida[-1].strip():
            linhas_saida.pop()
        return "\n".join(linhas_saida) + "\n"

    completo = _render(corpos)
    if len(completo.encode("utf-8")) <= max_bytes:
        return completo, False

    marcador_trunc = "- [SEMENTE TRUNCADA PELO LIMITE DE BYTES]"
    esqueleto = _render([(titulo, [marcador_trunc]) for titulo, _linhas in corpos])
    if len(esqueleto.encode("utf-8")) > max_bytes:
        sufixo = "\n[... SEMENTE TRUNCADA ...]\n"
        reserva = len(sufixo.encode("utf-8"))
        if max_bytes > reserva + 1:
            recorte = _cortar_bytes_utf8(completo, max_bytes - reserva)
            return recorte + sufixo, True
        return _cortar_bytes_utf8(completo, max_bytes), True

    orcamento_corpo = max_bytes - len(esqueleto.encode("utf-8"))
    tamanhos = [
        len("\n".join(linhas).encode("utf-8")) for _titulo, linhas in corpos
    ]
    total = sum(tamanhos)
    if orcamento_corpo <= 0:
        return _cortar_bytes_utf8(completo, max_bytes), True

    alocacoes = [0] * len(corpos)
    pendentes = {indice for indice, tamanho in enumerate(tamanhos) if tamanho > 0}
    restante = orcamento_corpo
    while pendentes:
        fatia = restante // len(pendentes)
        if fatia <= 0:
            break
        removidos: list[int] = []
        for indice in sorted(pendentes):
            if tamanhos[indice] <= fatia:
                alocacoes[indice] = tamanhos[indice]
                restante -= tamanhos[indice]
                removidos.append(indice)
        if removidos:
            for indice in removidos:
                pendentes.discard(indice)
            continue
        sobra = restante // len(pendentes)
        for indice in sorted(pendentes):
            alocacoes[indice] = sobra
            restante -= sobra
        break

    corpos_finais: list[tuple[str, Sequence[str]]] = []
    for indice, (titulo, linhas) in enumerate(corpos):
        texto_secao = "\n".join(linhas)
        limite_secao = alocacoes[indice]
        if len(texto_secao.encode("utf-8")) <= limite_secao:
            corpos_finais.append((titulo, linhas))
            continue
        selecionadas: list[str] = []
        usado = 0
        for linha in linhas:
            custo = len(linha.encode("utf-8")) + 1
            if usado + custo > limite_secao:
                break
            selecionadas.append(linha)
            usado += custo
        if not selecionadas and linhas:
            selecionadas.append(
                _cortar_bytes_utf8(linhas[0], max(1, limite_secao - 1))
            )
        selecionadas.append(marcador_trunc)
        corpos_finais.append((titulo, selecionadas))
    final = _render(corpos_finais)
    return _cortar_bytes_utf8(final, max_bytes), True


def gerar_semente_congelada(
    projeto: Union[str, Path] = ".",
    config: Optional[Any] = None,
    *,
    insumos: Sequence[Union[str, Path]] = (),
    max_bytes: Optional[int] = None,
    profundidade: int = PROFUNDIDADE_ARVORE_PADRAO,
) -> SementeCongelada:
    """Gera a semente congelada determinística, compacta e sanitizada (0 tokens)."""
    raiz = Path(projeto)
    cfg = _resolver_config(raiz, config)
    if max_bytes is None:
        max_bytes = cfg.conceber.max_semente_bytes
    limite = int(max_bytes or MAX_BYTES_SEMENTE_PADRAO)
    if limite <= 0:
        raise ValueError("max_bytes da semente deve ser positivo")
    nivel = max(2, min(3, int(profundidade)))
    secoes: list[tuple[str, Sequence[str]]] = [
        (
            "## 1. Árvore Resumida do Projeto (profundidade 2–3)",
            _resumir_arvore(raiz, nivel),
        ),
        ("## 2. Mapa Estático de Artefatos do Pack", _mapa_pack(raiz, cfg)),
        ("## 3. Índice de Cláusulas Pétreas", _indice_petreas(raiz)),
        ("## 4. Últimos 15 Commits e Manifestos", _commits_e_manifestos(raiz)),
        (
            "## 5. Insumos (--insumo) e Evidências Registradas",
            _inventario_evidencias(raiz, cfg, insumos),
        ),
    ]
    secoes_sanitizadas = [
        (
            titulo,
            [
                sanitizar_texto_airlock(linha, cfg.airlock)
                for linha in linhas
            ],
        )
        for titulo, linhas in secoes
    ]
    texto, truncada = _montar_semente(secoes_sanitizadas, limite, nivel)
    return SementeCongelada(
        texto=texto,
        hash_sha256=_sha256_texto(texto),
        bytes_tamanho=len(texto.encode("utf-8")),
        limite_bytes=limite,
        truncada=truncada,
        profundidade=nivel,
    )


gerar_semente = gerar_semente_congelada


def carregar_prompt_estatico() -> str:
    if not PROMPT_ENTREVISTADOR.is_file():
        raise ErroSessaoConcepcao(
            "prompt estático da Fase 0 ausente: "
            + PROMPT_ENTREVISTADOR.relative_to(Path(__file__).resolve().parent.parent.parent).as_posix()
        )
    return PROMPT_ENTREVISTADOR.read_text(encoding="utf-8")


def prefixo_estavel_prompt(prompt_estatico: str, semente: str) -> str:
    """Monta o prefixo byte-estável [Prompt Estático] + [Semente Congelada]."""
    return "\n".join(
        [
            "[Prompt Estático]",
            str(prompt_estatico).rstrip(),
            "",
            "[Semente Congelada]",
            cercar_dados_nao_confiaveis(semente),
        ]
    )


def montar_prompt_turno(
    prompt_estatico: str,
    semente: str,
    historico_texto: str,
    entrada_atual: str,
    *,
    rotulo_entrada: str = ROTULO_ENTRADA_ATUAL,
) -> str:
    """Monta o prompt cache-first: estático + semente + histórico + resposta atual."""
    historico = str(historico_texto).strip() or "(sem turnos anteriores)"
    return "\n".join(
        [
            prefixo_estavel_prompt(prompt_estatico, semente),
            "",
            "[Histórico Append-Only Turnos 1..N-1]",
            historico,
            "",
            f"[{rotulo_entrada}]",
            cercar_dados_nao_confiaveis(str(entrada_atual)),
            "",
        ]
    )


@dataclass(frozen=True)
class OpcaoEntrevista:
    letra: str
    texto: str
    pros: str = ""
    contras: str = ""
    risco: str = ""
    observacao: str = ""
    livre: bool = False


@dataclass(frozen=True)
class PerguntaEntrevista:
    enunciado: str
    opcoes: tuple[OpcaoEntrevista, ...]
    problema: str = ""
    fato_verificado: str = ""
    recomendacao: str = ""
    justificativa_recomendacao: str = ""


@dataclass(frozen=True)
class RespostaEntrevista:
    ok: bool
    texto_para_agente: str = ""
    erro: str = ""


_RE_PERGUNTA_LINHA = re.compile(
    r"^\s*(?:\[PERGUNTA\]|(?:\*\*)?Pergunta(?:\*\*)?\s*:)\s*(.*)$",
    re.IGNORECASE,
)
_RE_CAMPO_PERGUNTA = re.compile(
    r"^(Problema|Fato\s+verificado|Recomenda[cç][aã]o(?:\s+direta)?|Alternativas|"
    r"Pedido\s+de\s+resposta|Resposta)\s*:\s*(.*)$",
    re.IGNORECASE,
)
_RE_OPCAO_CODIFICADA = re.compile(
    r"^(?:Op[cç][aã]o\s+)?(?:\[([A-Za-z])\]|\(([A-Za-z])\)|([A-Za-z])\))\s*:?\s*(.*)$",
    re.IGNORECASE,
)
_RE_SUBCAMPO_OPCAO = re.compile(
    r"^(Pr[oó]s|Contras|Risco(?:\s+Adversarial)?|Trade[\s-]*off|"
    r"Justificativa(?:\s*/\s*Observa[cç][aã]o)?|Observa[cç][aã]o|Justificativa)"
    r"\s*:\s*(.*)$",
    re.IGNORECASE,
)
_RE_OBS_INLINE = re.compile(
    r"\s*(?:\||—|–|-{1,2})\s*(?:observa[cç][aã]o|obs|justificativa)"
    r"\s*:\s*|\s+(?:observa[cç][aã]o|obs)\s*:\s*",
    re.IGNORECASE,
)
_RE_OPCAO_LIVRE = re.compile(
    r"\b(?:outro|outra|outros|outras|texto\s+livre|livre|personalizad[oa])\b",
    re.IGNORECASE,
)
_RE_AMBIGUIDADE_ENTREVISTA = re.compile(
    r"(?<![A-Za-z])\[?([A-Za-z])\]?\s*(?:ou|e|/|,|;)\s*\[?([A-Za-z])\]?(?![A-Za-z])",
    re.IGNORECASE,
)


def _normalizar_linha_codar(linha: str) -> str:
    limpa = str(linha or "").strip()
    limpa = re.sub(r"^[-*]\s+", "", limpa).strip()
    limpa = re.sub(
        r"^\*\*(.+?)\*\*\s*:?\s*",
        lambda casou: casou.group(1).rstrip(":") + ": ",
        limpa,
    )
    return limpa.strip()


def _extrair_recomendacao_entrevista(valor: str) -> tuple[str, str]:
    texto = str(valor or "").strip()
    if not texto:
        return "", ""
    casou = re.search(r"\[([A-Za-z])\]", texto)
    if casou:
        letra = casou.group(1).upper()
        justificativa = (texto[: casou.start()] + texto[casou.end() :]).strip()
    else:
        casou = re.match(r"^([A-Za-z])\b\s*(.*)$", texto)
        if not casou:
            return "", ""
        letra = casou.group(1).upper()
        justificativa = casou.group(2)
    justificativa = justificativa.lstrip(":;—–-| ").strip()
    return letra, justificativa


def parsear_pergunta_estruturada(texto: str) -> Optional[PerguntaEntrevista]:
    """Extrai pergunta estruturada no estilo deliberar (campos e opções)."""
    linhas = str(texto or "").splitlines()
    enunciado = ""
    problema = ""
    fato_verificado = ""
    recomendacao = ""
    justificativa_recomendacao = ""
    opcoes: list[dict[str, Any]] = []
    vistos: set[str] = set()
    ultimo_campo = ""
    for linha in linhas:
        bruta = linha.strip()
        if not bruta:
            continue
        normal = _normalizar_linha_codar(linha)
        if not normal:
            continue
        casou_pergunta = _RE_PERGUNTA_LINHA.match(normal)
        if casou_pergunta:
            if not enunciado:
                enunciado = casou_pergunta.group(1).strip()
            ultimo_campo = "enunciado"
            continue
        casou_campo = _RE_CAMPO_PERGUNTA.match(normal)
        if casou_campo:
            rotulo = casou_campo.group(1).strip().lower()
            valor = casou_campo.group(2).strip()
            if rotulo == "problema":
                problema = valor
                ultimo_campo = "problema"
            elif rotulo.startswith("fato"):
                fato_verificado = valor
                ultimo_campo = "fato"
            elif rotulo.startswith("recomenda"):
                recomendacao, justificativa_recomendacao = (
                    _extrair_recomendacao_entrevista(valor)
                )
                ultimo_campo = "recomendacao"
            else:
                ultimo_campo = rotulo
            continue
        casou_opcao = _RE_OPCAO_CODIFICADA.match(normal)
        if casou_opcao:
            letra = (
                casou_opcao.group(1)
                or casou_opcao.group(2)
                or casou_opcao.group(3)
                or ""
            ).upper()
            if not letra or letra in vistos:
                continue
            resto = casou_opcao.group(4).strip()
            partes = _RE_OBS_INLINE.split(resto, maxsplit=1)
            texto_opcao = partes[0].strip()
            observacao = partes[1].strip() if len(partes) > 1 else ""
            livre = bool(_RE_OPCAO_LIVRE.search(texto_opcao))
            opcoes.append(
                {
                    "letra": letra,
                    "texto": texto_opcao,
                    "pros": "",
                    "contras": "",
                    "risco": "",
                    "observacao": observacao,
                    "livre": livre,
                }
            )
            vistos.add(letra)
            ultimo_campo = "opcao"
            continue
        casou_sub = _RE_SUBCAMPO_OPCAO.match(normal)
        if casou_sub and opcoes:
            campo = casou_sub.group(1).strip().lower()
            valor = casou_sub.group(2).strip()
            atual = opcoes[-1]
            if campo.startswith("pr"):
                atual["pros"] = valor
            elif campo.startswith("contras"):
                atual["contras"] = valor
            elif campo.startswith("risco"):
                atual["risco"] = valor
            elif campo.startswith("trade"):
                atual["observacao"] = valor
            else:
                atual["observacao"] = valor
            ultimo_campo = campo
            continue
        # continuação simples de campos textuais quebrados em várias linhas
        if ultimo_campo == "problema" and not normal.startswith("[") and not normal.startswith("-"):
            problema = (problema + " " + normal).strip()
        elif ultimo_campo == "fato" and not normal.startswith("[") and not normal.startswith("-"):
            fato_verificado = (fato_verificado + " " + normal).strip()
        elif ultimo_campo == "enunciado" and not normal.startswith("[") and not normal.startswith("-"):
            enunciado = (enunciado + " " + normal).strip()
    if len(opcoes) < 2:
        return None
    if not enunciado:
        for linha in linhas:
            limpa = linha.strip().strip("#*- ").strip()
            if limpa and not _RE_OPCAO_CODIFICADA.match(_normalizar_linha_codar(linha)):
                enunciado = limpa
                break
    return PerguntaEntrevista(
        enunciado=enunciado or "Escolha uma opção",
        opcoes=tuple(OpcaoEntrevista(**item) for item in opcoes),
        problema=problema,
        fato_verificado=fato_verificado,
        recomendacao=recomendacao,
        justificativa_recomendacao=justificativa_recomendacao,
    )


def renderizar_pergunta_entrevista(pergunta: PerguntaEntrevista) -> str:
    linhas = [f"[PERGUNTA] {pergunta.enunciado}"]
    if pergunta.problema:
        linhas.extend(["", "Problema:", f"  {pergunta.problema}"])
    if pergunta.fato_verificado:
        linhas.extend(["", "Fato verificado:", f"  {pergunta.fato_verificado}"])
    if pergunta.opcoes:
        linhas.extend(["", "Alternativas:"])
        for opcao in pergunta.opcoes:
            linhas.append(f"  [{opcao.letra}] {opcao.texto}")
            if opcao.pros:
                linhas.append(f"      + Prós: {opcao.pros}")
            if opcao.contras:
                linhas.append(f"      - Contras: {opcao.contras}")
            if opcao.risco:
                linhas.append(f"      ! Risco Adversarial: {opcao.risco}")
            if opcao.observacao:
                linhas.append(
                    f"      ± Justificativa/Observação: {opcao.observacao}"
                )
    if pergunta.recomendacao:
        sufixo = (
            f" — {pergunta.justificativa_recomendacao}"
            if pergunta.justificativa_recomendacao
            else ""
        )
        linhas.extend(
            [
                "",
                f"★ Recomendação: [{pergunta.recomendacao}]{sufixo}",
            ]
        )
    linhas.extend(
        [
            "",
            "Comandos: A/B/C escolher (ex.: B: sua observação) | "
            "R/Enter aceitar recomendação única | texto livre para [L] | "
            "? inspecionar | V <arquivo:linha> | P pausar | /finalizar concluir",
        ]
    )
    return "\n".join(linhas)


def interpretar_resposta_entrevista(
    bruto: str, pergunta: PerguntaEntrevista
) -> RespostaEntrevista:
    texto = str(bruto or "").strip()
    mapa = {opcao.letra: opcao for opcao in pergunta.opcoes}

    def _texto_recomendacao(observacao: str = "") -> Optional[RespostaEntrevista]:
        letra = pergunta.recomendacao
        if not letra or letra not in mapa:
            return None
        opcao = mapa[letra]
        extra = (
            f" — observação/justificativa: {observacao}" if observacao else ""
        )
        return RespostaEntrevista(
            True,
            texto_para_agente=(
                f"Opção {letra}: {opcao.texto}{extra} — "
                "recomendação única aceita"
            ),
        )

    if not texto:
        aceite = _texto_recomendacao() if pergunta.recomendacao else None
        if aceite is not None:
            return aceite
        return RespostaEntrevista(
            False, erro="resposta vazia sem recomendação única"
        )
    if re.search(r"\btalvez\b", texto, re.IGNORECASE):
        return RespostaEntrevista(
            False, erro="resposta indecisa ('talvez'): escolha explicitamente uma opção"
        )
    for casou in _RE_AMBIGUIDADE_ENTREVISTA.finditer(texto):
        esquerda = casou.group(1).upper()
        direita = casou.group(2).upper()
        if esquerda in mapa and direita in mapa and esquerda != direita:
            return RespostaEntrevista(
                False, erro="resposta ambígua: escolha uma única opção"
            )
    if texto.upper() == "R":
        aceite = _texto_recomendacao() if pergunta.recomendacao else None
        if aceite is not None:
            return aceite
        return RespostaEntrevista(
            False, erro="R exige recomendação única declarada na pergunta"
        )
    letra: Optional[str] = None
    resto = ""
    casou_bracket = re.match(r"^\s*\[([A-Za-z])\]\s*(.*)$", texto)
    casou_paren = re.match(r"^\s*([A-Za-z])\)\s*(.*)$", texto)
    if casou_bracket:
        letra = casou_bracket.group(1).upper()
        resto = casou_bracket.group(2).strip()
    elif casou_paren:
        letra = casou_paren.group(1).upper()
        resto = casou_paren.group(2).strip()
    else:
        casou_exata = re.match(r"^\s*([A-Za-z])\s*$", texto)
        if casou_exata:
            letra = casou_exata.group(1).upper()
        else:
            casou_obs = re.match(
                r"^\s*([A-Za-z])\s*[:;,—–|-]\s*(.+)$", texto
            )
            if casou_obs:
                letra = casou_obs.group(1).upper()
                resto = casou_obs.group(2).strip()
            else:
                casou_maiuscula = re.match(r"^\s*([A-Z])\s+(.+)$", texto)
                if casou_maiuscula and casou_maiuscula.group(1).upper() in mapa:
                    letra = casou_maiuscula.group(1).upper()
                    resto = casou_maiuscula.group(2).strip()
    if letra is not None:
        if letra not in mapa:
            return RespostaEntrevista(
                False,
                erro=(
                    f"opção não reconhecida: {letra}. Use uma das opções exibidas "
                    "ou escreva diretamente o texto livre."
                ),
            )
        resto = resto.lstrip(":;,—–|- ").strip()
        opcao = mapa[letra]
        if opcao.livre:
            if resto:
                return RespostaEntrevista(
                    True,
                    texto_para_agente=f"Resposta livre do operador: {resto}",
                )
            return RespostaEntrevista(
                False,
                erro=(
                    "opção de texto livre sem conteúdo: descreva o texto livre "
                    "ou responda diretamente."
                ),
            )
        observacao = (
            f" — observação/justificativa: {resto}" if resto else ""
        )
        return RespostaEntrevista(
            True,
            texto_para_agente=f"Opção {letra}: {opcao.texto}{observacao}",
        )
    return RespostaEntrevista(
        True, texto_para_agente=f"Resposta livre do operador: {texto}"
    )


def _formatar_turno_historico(turno: TurnoConcepcao) -> str:
    variant = turno.variant if turno.variant is not None else "padrão"
    return "\n".join(
        [
            f"### Turno {turno.numero} (variant={variant})",
            "[Operador]",
            cercar_dados_nao_confiaveis(turno.entrada),
            "[Agente]",
            cercar_dados_nao_confiaveis(turno.resposta),
        ]
    )


def montar_historico_prompt(
    turnos: Sequence[TurnoConcepcao],
    max_bytes: int = MAX_BYTES_HISTORICO_PADRAO,
) -> HistoricoMontado:
    """Monta histórico append-only com compactação explícita acima do limite."""
    limite = max(1, int(max_bytes or MAX_BYTES_HISTORICO_PADRAO))
    lista = list(turnos)
    if not lista:
        return HistoricoMontado(
            texto="", bytes_tamanho=0, compactado=False, turnos_totais=0
        )
    blocos = [_formatar_turno_historico(turno) for turno in lista]
    completo = "\n\n".join(blocos)
    if len(completo.encode("utf-8")) <= limite:
        return HistoricoMontado(
            texto=completo,
            bytes_tamanho=len(completo.encode("utf-8")),
            compactado=False,
            turnos_totais=len(lista),
            turnos_incluidos=tuple(turno.numero for turno in lista),
            turnos_compactados=(),
            hash_sha256=_sha256_texto(completo),
        )

    def _marcador(inicio: int) -> str:
        omitidos = blocos[:inicio]
        hash_omitidos = _sha256_texto("\n\n".join(omitidos))
        faixa = (
            f"1..{lista[inicio - 1].numero}"
            if inicio > 0
            else "nenhum"
        )
        return (
            "[HISTÓRICO COMPACTADO — compactação explícita]\n"
            f"- Turnos compactados: {inicio} de {len(lista)} ({faixa})\n"
            f"- Limite de histórico: {limite} bytes\n"
            f"- Hash determinístico dos turnos compactados: {hash_omitidos}"
        )

    melhor_texto = ""
    melhor_inicio = len(lista)
    for inicio in range(len(lista) - 1, -1, -1):
        partes = [_marcador(inicio)] + blocos[inicio:]
        texto = "\n\n".join(partes)
        if len(texto.encode("utf-8")) <= limite:
            melhor_texto = texto
            melhor_inicio = inicio
            continue
        break
    if not melhor_texto:
        marcador = _marcador(len(lista))
        melhor_texto = _cortar_bytes_utf8(marcador, limite)
        melhor_inicio = len(lista)
    incluidos = tuple(turno.numero for turno in lista[melhor_inicio:])
    compactados = tuple(turno.numero for turno in lista[:melhor_inicio])
    return HistoricoMontado(
        texto=melhor_texto,
        bytes_tamanho=len(melhor_texto.encode("utf-8")),
        compactado=True,
        turnos_totais=len(lista),
        turnos_incluidos=incluidos,
        turnos_compactados=compactados,
        hash_sha256=_sha256_texto(melhor_texto),
    )


def _contem_secoes_completas(texto: str) -> bool:
    _meta, corpo = extrair_meta_diretriz(str(texto or ""))
    return all(
        re.search(rf"(?m)^##\s+{re.escape(secao)}\s*$", corpo)
        for secao in SECOES_OBRIGATORIAS
    )


def _extrair_diretriz_resposta(resposta: str) -> str:
    texto = str(resposta or "").strip()
    if not texto:
        return ""
    blocos_cercados = re.findall(r"```(?:markdown|md)?\s*\n([\s\S]*?)```", texto)
    for bloco in blocos_cercados:
        if _contem_secoes_completas(bloco):
            return bloco.strip()
    if not _contem_secoes_completas(texto):
        return texto
    linhas = texto.splitlines()
    indice_primeira = next(
        (
            indice
            for indice, linha in enumerate(linhas)
            if re.match(r"^##\s+Objetivo\s*$", linha.strip())
        ),
        0,
    )
    inicio = indice_primeira
    for indice in range(indice_primeira - 1, max(-1, indice_primeira - 5), -1):
        if _RE_TITULO_MD.match(linhas[indice].strip()):
            inicio = indice
            break
    recorte = "\n".join(linhas[inicio:]).strip()
    if not _RE_TITULO_MD.match(recorte.splitlines()[0].strip()):
        recorte = "# Diretriz Vinculante\n\n" + recorte
    return recorte


def _sanitizar_objeto(objeto: Any, excecoes: Any = None) -> Any:
    if isinstance(objeto, str):
        return sanitizar_texto_airlock(objeto, excecoes)
    if isinstance(objeto, Mapping):
        return {
            str(chave): _sanitizar_objeto(valor, excecoes)
            for chave, valor in objeto.items()
        }
    if isinstance(objeto, (list, tuple)):
        return [_sanitizar_objeto(item, excecoes) for item in objeto]
    return objeto


def _payload_hash(payload: Mapping[str, Any]) -> str:
    texto = json.dumps(
        payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    )
    return _sha256_texto(texto)


def _verificar_residual_sessao(texto: str, arquivo: str) -> None:
    sem_caminhos = re.sub(
        r"(?<![A-Za-z0-9_])/(?:[A-Za-z0-9._-]+/)+[A-Za-z0-9._-]+",
        "[CAMINHO]",
        texto,
    )
    verificar_residual_airlock(sem_caminhos, arquivo=arquivo)


def _chamar_com_assinatura(
    funcao: Callable[..., Any], *args: Any, **kwargs: Any
) -> Any:
    try:
        assinatura = inspect.signature(funcao)
    except (TypeError, ValueError):
        return funcao(*args, **kwargs)
    parametros = assinatura.parameters
    tem_var_kw = any(
        parametro.kind == inspect.Parameter.VAR_KEYWORD
        for parametro in parametros.values()
    )
    if tem_var_kw:
        return funcao(*args, **kwargs)
    aceitos = {
        chave: valor for chave, valor in kwargs.items() if chave in parametros
    }
    return funcao(*args, **aceitos)


def _normalizar_resultado_executor(resultado: Any) -> str:
    if isinstance(resultado, str):
        return resultado
    if isinstance(resultado, ResultadoExecucao):
        if resultado.status == STATUS_AGENTE_NAO_CONFIGURADO:
            raise ErroAgenteNaoConfigurado(
                resultado.erro or "agente_cli não declarado em [dominio]"
            )
        if resultado.status == STATUS_INTERROMPIDO:
            raise ErroTurnoAgente("execução interrompida pelo operador", codigo=130)
        if not resultado.ok:
            detalhe = sanitizar_texto_airlock(
                resultado.erro or resultado.stderr or resultado.status
            )
            raise ErroTurnoAgente(
                f"falha no turno do agente ({resultado.status}): {detalhe}".strip()
            )
        texto = resultado.saida
        if not texto.strip() and resultado.stdout:
            texto = resultado.stdout
        if not texto.strip():
            raise ErroTurnoAgente("agente retornou saída vazia no turno")
        return texto
    if hasattr(resultado, "stdout"):
        return str(getattr(resultado, "stdout") or "")
    if resultado is None:
        raise ErroTurnoAgente("executor retornou resultado vazio")
    return str(resultado)


class SessaoConcepcao:
    """Sessão multi-turno cache-first da Fase 0, atômica e retomável."""

    def __init__(
        self,
        projeto: Union[str, Path],
        *,
        config: ConfigProjeto,
        prompt_estatico: str,
        semente_texto: str,
        semente_hash: str,
        semente_bytes: int,
        semente_limite_bytes: int,
        semente_truncada: bool,
        insumos: Sequence[str] = (),
        anexos: Sequence[str] = (),
        sessao_dir: Optional[str] = None,
        executor: Optional[Callable[..., Any]] = None,
        model: str = "",
        ciclo: str = "01",
        turnos: Optional[Sequence[TurnoConcepcao]] = None,
        sintese: str = "",
        rascunho: str = "",
        rascunho_editado: bool = False,
        status: str = "EM_ANDAMENTO",
        ultimo_linter: Optional[Mapping[str, Any]] = None,
        diretriz_gravada: Optional[Mapping[str, Any]] = None,
    ) -> None:
        self.projeto = Path(projeto)
        self.config = config
        self.prompt_estatico = prompt_estatico
        self.prompt_estatico_hash = _sha256_texto(prompt_estatico)
        self.semente_texto = semente_texto
        self.semente_hash = semente_hash
        self.semente_bytes = int(semente_bytes)
        self.semente_limite_bytes = int(semente_limite_bytes)
        self.semente_truncada = bool(semente_truncada)
        self.insumos = [str(item) for item in insumos]
        self.anexos = [str(item) for item in anexos]
        self.sessao_dir = str(sessao_dir) if sessao_dir is not None else None
        self.executor = executor
        self.model = str(model or "")
        self.ciclo = str(ciclo or "01")
        self.turnos: list[TurnoConcepcao] = list(turnos or [])
        self.sintese = str(sintese or "")
        self.rascunho = str(rascunho or "")
        self.rascunho_editado = bool(rascunho_editado)
        self.status = str(status or "EM_ANDAMENTO")
        self.ultimo_linter: Optional[dict[str, Any]] = (
            dict(ultimo_linter) if ultimo_linter is not None else None
        )
        self.diretriz_gravada: Optional[dict[str, Any]] = (
            dict(diretriz_gravada) if diretriz_gravada is not None else None
        )
        self.aguardando_edicao = False

    @classmethod
    def iniciar(
        cls,
        projeto: Union[str, Path] = ".",
        *,
        config: Optional[Any] = None,
        prompt_estatico: Optional[str] = None,
        semente: Optional[Union[SementeCongelada, str]] = None,
        insumos: Sequence[Union[str, Path]] = (),
        anexos: Sequence[Union[str, Path]] = (),
        sessao_dir: Optional[Union[str, Path]] = None,
        executor: Optional[Callable[..., Any]] = None,
        model: str = "",
        ciclo: str = "01",
        max_semente_bytes: Optional[int] = None,
        profundidade: int = PROFUNDIDADE_ARVORE_PADRAO,
    ) -> "SessaoConcepcao":
        raiz = Path(projeto)
        cfg = _resolver_config(raiz, config)
        prompt = prompt_estatico if prompt_estatico is not None else carregar_prompt_estatico()
        if semente is None:
            objeto_semente = gerar_semente_congelada(
                raiz,
                cfg,
                insumos=insumos,
                max_bytes=max_semente_bytes,
                profundidade=profundidade,
            )
        elif isinstance(semente, SementeCongelada):
            objeto_semente = semente
        else:
            texto = str(semente)
            objeto_semente = SementeCongelada(
                texto=texto,
                hash_sha256=_sha256_texto(texto),
                bytes_tamanho=len(texto.encode("utf-8")),
                limite_bytes=int(
                    max_semente_bytes or cfg.conceber.max_semente_bytes
                ),
                truncada=False,
                profundidade=max(2, min(3, int(profundidade))),
            )
        semente_texto = sanitizar_texto_airlock(objeto_semente.texto, cfg.airlock)
        sessao = cls(
            raiz,
            config=cfg,
            prompt_estatico=sanitizar_texto_airlock(prompt, cfg.airlock),
            semente_texto=semente_texto,
            semente_hash=_sha256_texto(semente_texto),
            semente_bytes=len(semente_texto.encode("utf-8")),
            semente_limite_bytes=objeto_semente.limite_bytes,
            semente_truncada=objeto_semente.truncada,
            insumos=[str(item) for item in insumos],
            anexos=[str(item) for item in anexos],
            sessao_dir=str(sessao_dir) if sessao_dir is not None else None,
            executor=executor,
            model=model,
            ciclo=ciclo,
        )
        sessao.salvar()
        sessao._materializar_semente()
        return sessao

    @classmethod
    def retomar(
        cls,
        projeto: Union[str, Path] = ".",
        *,
        config: Optional[Any] = None,
        executor: Optional[Callable[..., Any]] = None,
    ) -> "SessaoConcepcao":
        raiz = Path(projeto)
        cfg = _resolver_config(raiz, config)
        caminho = caminho_sessao_conceber(raiz)
        if not caminho.is_file():
            legado = caminho_sessao_conceber_legado(raiz)
            if legado.is_file():
                caminho = legado
            else:
                raise ErroSessaoConcepcao(
                    f"sessão de concepção não encontrada em {CAMINHO_SESSAO_CONCEPCAO.as_posix()}"
                )
        try:
            dados = json.loads(caminho.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            raise ErroSessaoConcepcao("estado da sessão de concepção inválido")
        if not isinstance(dados, Mapping) or dados.get("schema_version") != SCHEMA_VERSION:
            raise ErroSessaoConcepcao(
                f"schema inválido em {CAMINHO_SESSAO_CONCEPCAO.name}"
            )
        payload_esperado = {
            chave: dados.get(chave)
            for chave in (
                "ciclo",
                "status",
                "prompt_estatico",
                "prompt_estatico_hash",
                "semente",
                "semente_hash",
                "semente_bytes",
                "semente_limite_bytes",
                "semente_truncada",
                "insumos",
                "anexos",
                "sessao_dir",
                "model",
                "turnos",
                "sintese",
                "rascunho",
                "rascunho_editado",
                "ultimo_linter",
                "diretriz_gravada",
            )
        }
        hash_declarado = str(dados.get("hash_referencia", ""))
        if hash_declarado != _payload_hash(payload_esperado):
            raise ErroSessaoConcepcao("integridade da sessão de concepção divergente")
        prompt = str(dados.get("prompt_estatico", ""))
        semente_texto = str(dados.get("semente", ""))
        if _sha256_texto(prompt) != str(dados.get("prompt_estatico_hash", "")):
            raise ErroSessaoConcepcao("hash do prompt estático divergente na sessão")
        if _sha256_texto(semente_texto) != str(dados.get("semente_hash", "")):
            raise ErroSessaoConcepcao("hash da semente congelada divergente na sessão")
        try:
            turnos = [
                TurnoConcepcao.from_dict(item)
                for item in dados.get("turnos", [])
                if isinstance(item, Mapping)
            ]
        except (TypeError, ValueError):
            raise ErroSessaoConcepcao("turnos inválidos na sessão de concepção")
        return cls(
            raiz,
            config=cfg,
            prompt_estatico=prompt,
            semente_texto=semente_texto,
            semente_hash=str(dados.get("semente_hash", "")),
            semente_bytes=int(dados.get("semente_bytes", len(semente_texto.encode("utf-8")))),
            semente_limite_bytes=int(
                dados.get("semente_limite_bytes", cfg.conceber.max_semente_bytes)
            ),
            semente_truncada=bool(dados.get("semente_truncada", False)),
            insumos=[str(item) for item in dados.get("insumos", [])],
            anexos=[str(item) for item in dados.get("anexos", [])],
            sessao_dir=dados.get("sessao_dir"),
            executor=executor,
            model=str(dados.get("model", "")),
            ciclo=str(dados.get("ciclo", "01")),
            turnos=turnos,
            sintese=str(dados.get("sintese", "")),
            rascunho=str(dados.get("rascunho", "")),
            rascunho_editado=bool(dados.get("rascunho_editado", False)),
            status=str(dados.get("status", "EM_ANDAMENTO")),
            ultimo_linter=dados.get("ultimo_linter"),
            diretriz_gravada=dados.get("diretriz_gravada"),
        )

    def _payload(self) -> dict[str, Any]:
        return {
            "ciclo": self.ciclo,
            "status": self.status,
            "prompt_estatico": self.prompt_estatico,
            "prompt_estatico_hash": self.prompt_estatico_hash,
            "semente": self.semente_texto,
            "semente_hash": self.semente_hash,
            "semente_bytes": self.semente_bytes,
            "semente_limite_bytes": self.semente_limite_bytes,
            "semente_truncada": self.semente_truncada,
            "insumos": list(self.insumos),
            "anexos": list(self.anexos),
            "sessao_dir": self.sessao_dir,
            "model": self.model,
            "turnos": [turno.to_dict() for turno in self.turnos],
            "sintese": self.sintese,
            "rascunho": self.rascunho,
            "rascunho_editado": self.rascunho_editado,
            "ultimo_linter": self.ultimo_linter,
            "diretriz_gravada": self.diretriz_gravada,
        }

    def to_dict(self) -> dict[str, Any]:
        payload = _sanitizar_objeto(self._payload(), self.config.airlock)
        hash_referencia = _payload_hash(payload)
        return {
            "schema_version": SCHEMA_VERSION,
            "origem": ORIGEM_SESSAO,
            "hash_referencia": hash_referencia,
            "timestamp_iso_local": timestamp_iso_local(),
            "status": payload.get("status", self.status),
            **payload,
        }

    def salvar(self) -> Path:
        dados = self.to_dict()
        texto = (
            json.dumps(dados, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
        )
        destino = caminho_sessao_conceber(self.projeto)
        _verificar_residual_sessao(
            texto, arquivo=CAMINHO_SESSAO_CONCEPCAO.as_posix()
        )
        escrever_texto_atomico(destino, texto)
        return destino

    def _materializar_semente(self) -> Path:
        destino = caminho_semente_conceber(self.projeto)
        conteudo = self.semente_texto
        if not conteudo.endswith("\n"):
            conteudo += "\n"
        _verificar_residual_sessao(
            conteudo, arquivo=CAMINHO_SEMENTE_CONCEPCAO.as_posix()
        )
        escrever_texto_atomico(destino, conteudo)
        return destino

    def montar_historico(
        self, max_bytes: Optional[int] = None
    ) -> HistoricoMontado:
        limite = (
            int(max_bytes)
            if max_bytes is not None
            else int(self.config.conceber.max_historico_bytes)
        )
        return montar_historico_prompt(self.turnos, limite)

    def _executor_padrao_runner(
        self,
        prompt: str,
        *,
        variant: Optional[str],
        final: bool,
        anexos: Sequence[Union[str, Path]],
    ) -> Any:
        return executar_agente_cli(
            prompt=prompt,
            projeto=self.projeto,
            config=self.config,
            model=self.model,
            variant=variant,
            anexos=tuple(anexos),
            sessao_dir=self.sessao_dir,
            etapa="conceber",
            volta=1,
            ciclo=self.ciclo,
            gravar_telemetria=True,
        )

    def _executar_com_guard(
        self,
        prompt: str,
        *,
        variant: Optional[str],
        final: bool,
    ) -> str:
        guard = ReadOnlyGuard(self.projeto)
        executor = self.executor or self._executor_padrao_runner
        try:
            with guard:
                resultado = _chamar_com_assinatura(
                    executor,
                    prompt,
                    variant=variant,
                    final=final,
                    anexos=tuple(self.anexos),
                    sessao_dir=self.sessao_dir,
                )
        except ViolacaoReadOnlyError as exc:
            if exc.violacoes:
                reverter_arquivos(self.projeto, exc.violacoes)
            raise
        return sanitizar_texto_airlock(
            _normalizar_resultado_executor(resultado), self.config.airlock
        )

    def executar_turno(self, entrada: str) -> TurnoConcepcao:
        if self.status == "FINALIZADA":
            raise ErroSessaoConcepcao("sessão de concepção já finalizada")
        entrada_limpa = sanitizar_texto_airlock(
            str(entrada), self.config.airlock
        ).strip()
        if not entrada_limpa:
            raise ValueError("entrada do turno não pode ser vazia")
        historico = self.montar_historico()
        prompt = montar_prompt_turno(
            self.prompt_estatico,
            self.semente_texto,
            historico.texto,
            entrada_limpa,
            rotulo_entrada=ROTULO_ENTRADA_ATUAL,
        )
        resposta = self._executar_com_guard(
            prompt, variant=VARIANT_ENTREVISTA, final=False
        )
        turno = TurnoConcepcao(
            numero=len(self.turnos) + 1,
            entrada=entrada_limpa,
            resposta=resposta.strip(),
            variant=VARIANT_ENTREVISTA,
            tipo="entrevista",
            timestamp_iso_local=timestamp_iso_local(),
        )
        self.turnos.append(turno)
        self.status = "EM_ANDAMENTO"
        self.sintese = ""
        if _contem_secoes_completas(turno.resposta):
            self.rascunho = _extrair_diretriz_resposta(turno.resposta)
            self.rascunho_editado = False
        self.salvar()
        return turno

    def _montar_prompt_sintese(self, rascunho: str) -> str:
        historico = self.montar_historico()
        instrucao = (
            "SÍNTESE FINAL DA DIRETRIZ VINCULANTE\n\n"
            "Consolide o histórico append-only e o rascunho do operador em uma "
            "única diretriz em Markdown, em PT-BR, com exatamente as cinco seções "
            "obrigatórias (Objetivo, Entregáveis e Comportamentos Observáveis, "
            "Critérios de Aceite, Fora de Escopo, Restrições), IDs DIR-xxx estáveis, "
            "critérios observáveis e verificáveis, sem TBD, reticências ou adjetivos "
            "vagos sem métrica, comando ou artefato. Respeite as Cláusulas Pétreas "
            "indexadas. Retorne apenas a diretriz final."
        )
        rascunho_cercado = cercar_diretiva_operador(
            rascunho.strip() if rascunho.strip() else "(sem rascunho do operador)"
        )
        return "\n".join(
            [
                prefixo_estavel_prompt(self.prompt_estatico, self.semente_texto),
                "",
                "[Histórico Append-Only Turnos 1..N-1]",
                historico.texto.strip() or "(sem turnos anteriores)",
                "",
                f"[{ROTULO_SINTESE}]",
                instrucao,
                "",
                rascunho_cercado,
                "",
            ]
        )

    def finalizar(
        self,
        *,
        confirmar: Optional[Callable[..., bool]] = None,
        estrito: bool = False,
    ) -> ResultadoFinalizacao:
        if self.status == "FINALIZADA" and self.diretriz_gravada:
            linter_salvo = self.ultimo_linter or {}
            linter = ResultadoLinter(ok=True, bloqueado=False, estrito=estrito)
            gravacao = None
            if linter_salvo:
                linter = validar_qualidade_diretriz(
                    self.rascunho,
                    self.projeto,
                    estrito=estrito,
                    insumos=self.insumos,
                )
            return ResultadoFinalizacao(
                ok=True,
                codigo=0,
                status="JA_FINALIZADA",
                linter=linter,
                gravacao=gravacao,
                motivo="sessão já estava finalizada",
            )
        if self.rascunho_editado and self.rascunho.strip():
            candidato = self.rascunho.strip()
        else:
            prompt = self._montar_prompt_sintese(self.rascunho)
            resposta_sintese = self._executar_com_guard(
                prompt, variant=VARIANT_SINTESE, final=True
            )
            self.sintese = resposta_sintese.strip()
            extraido = _extrair_diretriz_resposta(self.sintese)
            if _contem_secoes_completas(extraido):
                candidato = extraido
            elif self.rascunho.strip():
                candidato = self.rascunho.strip()
            else:
                candidato = extraido
        candidato = sanitizar_texto_airlock(candidato, self.config.airlock).strip()
        linter = validar_qualidade_diretriz(
            candidato,
            self.projeto,
            estrito=estrito,
            insumos=self.insumos,
        )
        self.ultimo_linter = _sanitizar_objeto(linter.to_dict(), self.config.airlock)
        self.rascunho = candidato
        self.status = "EM_ANDAMENTO"
        self.salvar()
        if linter.bloqueado:
            return ResultadoFinalizacao(
                ok=False,
                codigo=CODIGO_BLOQUEIO_DIRETRIZ,
                status="BLOQUEADA_PELO_LINTER",
                linter=linter,
                motivo="linter determinístico bloqueou a gravação",
            )
        confirmado = False
        if confirmar is not None:
            try:
                confirmado = bool(
                    _chamar_com_assinatura(confirmar, linter, candidato)
                )
            except EOFError:
                confirmado = False
        if not confirmado:
            return ResultadoFinalizacao(
                ok=False,
                codigo=0,
                status="NAO_CONFIRMADA",
                linter=linter,
                motivo="gravação exige confirmação humana explícita",
            )
        resultado = finalizar_diretriz(
            candidato,
            self.projeto,
            confirmacao=True,
            estrito=estrito,
            linter=linter,
            origem="bora conceber",
            insumos=self.insumos,
            config=self.config,
        )
        if resultado.ok and resultado.gravacao is not None:
            self.status = "FINALIZADA"
            self.rascunho = resultado.gravacao.texto.strip()
            self.rascunho_editado = False
            self.diretriz_gravada = {
                "caminho": str(resultado.gravacao.caminho),
                "hash_diretriz": resultado.gravacao.hash_diretriz,
                "status": resultado.gravacao.status,
                "timestamp_iso_local": timestamp_iso_local(),
            }
            self.ultimo_linter = _sanitizar_objeto(
                resultado.linter.to_dict(), self.config.airlock
            )
            self.salvar()
        return resultado

    def _resolver_caminho_projeto(self, bruto: str) -> Optional[Path]:
        limpo = str(bruto).strip().strip("\"'").replace("\\", "/")
        if not limpo or limpo.startswith("/") or re.match(r"^[A-Za-z]:/", limpo):
            return None
        partes = [parte for parte in limpo.split("/") if parte not in ("", ".")]
        if not partes or any(parte == ".." for parte in partes):
            return None
        return self.projeto / Path(*partes)

    def _comando_ver(self, argumento: str) -> ResultadoComandoLocal:
        casou = _RE_VER_LINHA.match(argumento.strip())
        if not casou:
            return ResultadoComandoLocal(
                "erro", "Uso: V <arquivo:linha> (ex.: V bora/core/diretriz.py:42)"
            )
        caminho = self._resolver_caminho_projeto(casou.group("arquivo"))
        if caminho is None or not caminho.is_file():
            return ResultadoComandoLocal(
                "erro", "Arquivo não encontrado ou fora do projeto."
            )
        linha = int(casou.group("linha"))
        fim = int(casou.group("fim") or linha)
        try:
            linhas = caminho.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return ResultadoComandoLocal("erro", "Falha ao ler o arquivo solicitado.")
        if not linhas:
            return ResultadoComandoLocal("v", f"{casou.group('arquivo')}: arquivo vazio")
        inicio_janela = max(1, min(linha, len(linhas)) - 2)
        fim_janela = min(len(linhas), max(fim, linha) + 2)
        saida = []
        for numero in range(inicio_janela, fim_janela + 1):
            saida.append(f"{casou.group('arquivo')}:{numero}: {linhas[numero - 1]}")
        return ResultadoComandoLocal(
            "v", sanitizar_texto_airlock("\n".join(saida), self.config.airlock)
        )

    def _buscar_lexical(self, termo: str) -> list[str]:
        achados: list[str] = []
        alvo = termo.casefold()
        for atual, diretorios, nomes in os.walk(self.projeto, followlinks=False):
            diretorios[:] = sorted(
                item
                for item in diretorios
                if item not in DIRETORIOS_IGNORADOS_ARVORE
                and not _e_prefixo_efemero(
                    _relativo_limpo(Path(atual) / item, self.projeto)
                )
            )
            for nome in sorted(nomes):
                caminho = Path(atual) / nome
                if caminho.suffix.lower() not in _EXTENSOES_TEXTO:
                    continue
                try:
                    if caminho.is_symlink() or caminho.stat().st_size > 512 * 1024:
                        continue
                    texto = caminho.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                relativo = _relativo_limpo(caminho, self.projeto)
                for numero, linha in enumerate(texto.splitlines(), start=1):
                    if alvo in linha.casefold():
                        achados.append(
                            f"{relativo}:{numero}: {sanitizar_texto_airlock(linha.strip()[:160])}"
                        )
                        if len(achados) >= 40:
                            achados.append("[... limite de 40 ocorrências atingido]")
                            return achados
        return achados

    def _comando_inspecionar(self, argumento: str) -> ResultadoComandoLocal:
        termo = argumento.strip()
        if not termo:
            return ResultadoComandoLocal(
                "erro", "Uso: ? <termo|arquivo|caminho/> para inspecionar em modo read-only."
            )
        candidato = self._resolver_caminho_projeto(termo)
        if candidato is not None and candidato.exists():
            relativo = _relativo_limpo(candidato, self.projeto)
            if candidato.is_dir():
                try:
                    itens = sorted(item.name for item in candidato.iterdir())[:60]
                except OSError:
                    itens = []
                return ResultadoComandoLocal(
                    "inspecionar",
                    sanitizar_texto_airlock(
                        f"{relativo}/ ({len(itens)} itens listados):\n"
                        + "\n".join(f"- {item}" for item in itens),
                        self.config.airlock,
                    ),
                )
            try:
                linhas = candidato.read_text(
                    encoding="utf-8", errors="replace"
                ).splitlines()[:120]
            except OSError:
                return ResultadoComandoLocal("erro", "Falha ao ler o arquivo.")
            conteudo = "\n".join(
                f"{relativo}:{numero}: {linha}"
                for numero, linha in enumerate(linhas, start=1)
            )
            return ResultadoComandoLocal(
                "inspecionar",
                sanitizar_texto_airlock(conteudo, self.config.airlock),
            )
        achados = self._buscar_lexical(termo)
        if not achados:
            return ResultadoComandoLocal(
                "inspecionar", f"Nenhuma ocorrência de {termo!r} encontrada."
            )
        return ResultadoComandoLocal(
            "inspecionar",
            sanitizar_texto_airlock("\n".join(achados), self.config.airlock),
        )

    def definir_rascunho(self, texto: str) -> ResultadoComandoLocal:
        conteudo = sanitizar_texto_airlock(str(texto), self.config.airlock).strip()
        if not conteudo:
            return ResultadoComandoLocal("erro", "Rascunho vazio não foi aceito.")
        self.rascunho = conteudo
        self.rascunho_editado = True
        self.aguardando_edicao = False
        self.sintese = ""
        self.status = "EM_ANDAMENTO"
        self.salvar()
        return ResultadoComandoLocal("editar", "Rascunho atualizado.")

    def processar_comando_local(self, comando: str) -> ResultadoComandoLocal:
        texto = str(comando or "").strip()
        if texto.startswith("V "):
            return self._comando_ver(texto[2:])
        if texto.startswith("?"):
            return self._comando_inspecionar(texto[1:])
        if texto == "/rascunho":
            conteudo = (
                self.rascunho.strip()
                or self.sintese.strip()
                or (self.turnos[-1].resposta if self.turnos else "")
                or "(sem rascunho)"
            )
            return ResultadoComandoLocal(
                "rascunho",
                sanitizar_texto_airlock(conteudo, self.config.airlock),
            )
        if texto == "/editar" or texto.startswith("/editar "):
            payload = texto[len("/editar") :].strip()
            if payload:
                return self.definir_rascunho(payload)
            self.aguardando_edicao = True
            return ResultadoComandoLocal(
                "editar",
                "Envie o texto completo da diretriz na próxima linha.",
                solicitar_edicao=True,
            )
        if texto in ("/pausar", "P"):
            self.status = "PAUSADA"
            self.salvar()
            return ResultadoComandoLocal(
                "pausar",
                "Sessão pausada e salva em _concepcao_sessao.json; retome com --retomar.",
                encerrar=True,
            )
        if texto == "/finalizar":
            return ResultadoComandoLocal(
                "finalizar",
                "Iniciando síntese final e linter determinístico.",
                finalizar=True,
            )
        if texto in ("/ajuda", "/help"):
            return ResultadoComandoLocal(
                "ajuda",
                "Comandos locais: V <arquivo:linha>, ? <inspecionar>, "
                "/rascunho, /editar, /pausar, /finalizar.",
            )
        if texto.startswith("/"):
            return ResultadoComandoLocal(
                "erro",
                "Comando local desconhecido. Use V, ?, /rascunho, /editar, /pausar ou /finalizar.",
            )
        return ResultadoComandoLocal("texto", "")


def _emitir(saida: Optional[TextIO], texto: str) -> None:
    destino = saida if saida is not None else sys.stdout
    destino.write(str(texto).rstrip() + "\n")
    try:
        destino.flush()
    except (AttributeError, OSError):
        pass


class _ParserConceber(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise _ErroUsoConceber(message)


def criar_parser_conceber() -> argparse.ArgumentParser:
    parser = _ParserConceber(
        prog="bora conceber",
        description=(
            "Fase 0: entrevista socrática read-only ancorada em semente congelada, "
            "com sessão cache-first retomável e linter determinístico de diretriz."
        ),
    )
    parser.add_argument(
        "--retomar",
        action="store_true",
        help="Retoma a sessão salva em .bora/runtime/consolidado/_concepcao_sessao.json",
    )
    parser.add_argument(
        "--insumo",
        action="append",
        default=[],
        help="Arquivo ou diretório de insumo a registrar na semente (repetível)",
    )
    parser.add_argument(
        "--session",
        "--sessao-dir",
        dest="sessao_dir",
        default=None,
        help="Diretório opcional de sessão persistente do agente CLI",
    )
    parser.add_argument(
        "--file",
        dest="arquivos",
        action="append",
        default=[],
        help="Arquivo opcional para anexar nos turnos do agente CLI (repetível)",
    )
    parser.add_argument(
        "--estrito",
        action="store_true",
        help="Promove avisos do linter (critérios vagos, caminhos, pétreas) a erros",
    )
    parser.add_argument(
        "--model",
        default="",
        help="Modelo opcional repassado ao agente CLI",
    )
    parser.add_argument(
        "--pedido",
        nargs="?",
        default=None,
        help="Primeira mensagem do operador (opcional)",
    )
    parser.add_argument(
        "--projeto",
        default=None,
        help="Raiz do projeto-alvo (padrão: diretório de trabalho)",
    )
    return parser


def _confirmar_de_iterador(
    proximo: Callable[[], Optional[str]],
) -> Callable[[ResultadoLinter, str], bool]:
    def _confirmar(_linter: ResultadoLinter, _texto: str) -> bool:
        resposta = proximo()
        if resposta is None:
            return False
        return resposta.strip().lower() in ("s", "sim", "y", "yes", "confirmar")

    return _confirmar


def cmd_conceber(
    argv: Optional[Sequence[str]] = None,
    *,
    projeto: Union[str, Path] = ".",
    config: Optional[Any] = None,
    executor: Optional[Callable[..., Any]] = None,
    entrada: Optional[Iterable[str]] = None,
    saida: Optional[TextIO] = None,
    confirmar: Optional[Callable[..., bool]] = None,
) -> int:
    """Ponto de entrada do subcomando `bora conceber` (integrado pela CLI)."""
    parser = criar_parser_conceber()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except _ErroUsoConceber as exc:
        _emitir(saida, f"Uso inválido: {exc}")
        return 1
    raiz = Path(args.projeto) if args.projeto else Path(projeto)
    try:
        cfg = _resolver_config(raiz, config)
    except ErroConcepcao as exc:
        _emitir(saida, sanitizar_texto_airlock(str(exc)))
        return exc.codigo
    caminho_sessao_atual = caminho_sessao_conceber(raiz)
    try:
        if args.retomar:
            sessao = SessaoConcepcao.retomar(
                raiz, config=cfg, executor=executor
            )
            if sessao.status == "FINALIZADA":
                _emitir(saida, "Sessão de concepção já finalizada.")
                return 0
            _emitir(
                saida,
                f"Sessão retomada com {len(sessao.turnos)} turno(s) no histórico.",
            )
        else:
            if caminho_sessao_atual.is_file():
                try:
                    existente = json.loads(caminho_sessao_atual.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    existente = {}
                if isinstance(existente, Mapping) and existente.get("status") != "FINALIZADA":
                    _emitir(
                        saida,
                        "Sessão de concepção ativa encontrada; use --retomar para continuar.",
                    )
                    return 1
            sessao = SessaoConcepcao.iniciar(
                raiz,
                config=cfg,
                insumos=args.insumo,
                anexos=args.arquivos,
                sessao_dir=args.sessao_dir,
                executor=executor,
                model=args.model,
            )
            _emitir(
                saida,
                f"Semente congelada gerada ({sessao.semente_bytes} B); "
                "entrevista iniciada em modo read-only.",
            )
    except (ErroConcepcao, ErroAirlockResidual) as exc:
        _emitir(saida, sanitizar_texto_airlock(str(exc)))
        return getattr(exc, "codigo", CODIGO_AIRLOCK_RESIDUAL)

    if entrada is not None:
        iterador: Optional[Iterator[str]] = iter(entrada)
    else:
        iterador = None
    estado_iter = {"esgotado": False}

    def _proximo() -> Optional[str]:
        if iterador is not None:
            try:
                return next(iterador)
            except StopIteration:
                estado_iter["esgotado"] = True
                return None
        try:
            return input("Você> ")
        except EOFError:
            estado_iter["esgotado"] = True
            return None
        except KeyboardInterrupt:
            raise

    if confirmar is None:
        def _confirmar_interativo(_linter: ResultadoLinter, _texto: str) -> bool:
            _emitir(saida, "Confirma a gravação da diretriz após o linter? [s/N]")
            return _confirmar_de_iterador(_proximo)(_linter, _texto)

        confirmar_efetivo: Callable[..., bool] = _confirmar_interativo
    else:
        confirmar_efetivo = confirmar

    ultimo_codigo = 0
    finalizada = False
    pendente = args.pedido
    pergunta_pendente: Optional[PerguntaEntrevista] = None
    try:
        while True:
            bruto = pendente if pendente is not None else _proximo()
            pendente = None
            if bruto is None:
                break
            linha = str(bruto)
            if sessao.aguardando_edicao:
                resultado_edicao = sessao.definir_rascunho(linha)
                _emitir(saida, resultado_edicao.saida)
                continue
            if not linha.strip() and pergunta_pendente is None:
                continue
            comando = sessao.processar_comando_local(linha)
            if comando.tipo != "texto":
                if comando.saida:
                    _emitir(saida, comando.saida)
                if comando.encerrar:
                    break
                if comando.finalizar:
                    try:
                        resultado = sessao.finalizar(
                            confirmar=confirmar_efetivo,
                            estrito=bool(args.estrito),
                        )
                    except ViolacaoReadOnlyError as exc:
                        if exc.violacoes:
                            reverter_arquivos(raiz, exc.violacoes)
                        _emitir(
                            saida,
                            "Read-Only Guard violado: " + ", ".join(exc.violacoes),
                        )
                        ultimo_codigo = exc.codigo
                        break
                    except ErroAgenteNaoConfigurado as exc:
                        _emitir(saida, sanitizar_texto_airlock(str(exc)))
                        return exc.codigo
                    except ErroTurnoAgente as exc:
                        _emitir(saida, sanitizar_texto_airlock(str(exc)))
                        if exc.codigo == 130:
                            sessao.status = "PAUSADA"
                            sessao.salvar()
                        return exc.codigo
                    except ErroAirlockResidual as exc:
                        _emitir(saida, str(exc))
                        return exc.codigo
                    _emitir(saida, formatar_relatorio_linter(resultado.linter))
                    if resultado.ok:
                        _emitir(
                            saida,
                            "Diretriz vinculante gravada com DIR-xxx, DIRETRIZ_HASH e ESCOPO: estrito.",
                        )
                        finalizada = True
                        break
                    _emitir(
                        saida,
                        f"Diretriz não gravada ({resultado.status}): {sanitizar_texto_airlock(resultado.motivo)}",
                    )
                    ultimo_codigo = resultado.codigo
                    if resultado.status == "BLOQUEADA_PELO_AIRLOCK":
                        return resultado.codigo
                    continue
                continue
            linha_para_agente = linha
            if pergunta_pendente is not None:
                resposta_opcao = interpretar_resposta_entrevista(
                    linha, pergunta_pendente
                )
                if not resposta_opcao.ok:
                    _emitir(saida, f"[RECUSADA] {resposta_opcao.erro}")
                    continue
                linha_para_agente = resposta_opcao.texto_para_agente
                pergunta_pendente = None
            try:
                turno = sessao.executar_turno(linha_para_agente)
            except ViolacaoReadOnlyError as exc:
                if exc.violacoes:
                    reverter_arquivos(raiz, exc.violacoes)
                _emitir(
                    saida,
                    "Read-Only Guard violado: " + ", ".join(exc.violacoes),
                )
                return exc.codigo
            except ErroAgenteNaoConfigurado as exc:
                _emitir(saida, sanitizar_texto_airlock(str(exc)))
                return exc.codigo
            except ErroTurnoAgente as exc:
                _emitir(saida, sanitizar_texto_airlock(str(exc)))
                if exc.codigo == 130:
                    sessao.status = "PAUSADA"
                    sessao.salvar()
                return exc.codigo
            except ErroAirlockResidual as exc:
                _emitir(saida, str(exc))
                return exc.codigo
            except KeyboardInterrupt:
                sessao.status = "PAUSADA"
                sessao.salvar()
                _emitir(saida, "Sessão interrompida e pausada; retome com --retomar.")
                return 130
            resposta_sanitizada = sanitizar_texto_airlock(
                turno.resposta, cfg.airlock
            )
            pergunta_pendente = parsear_pergunta_estruturada(
                resposta_sanitizada
            )
            if pergunta_pendente is not None:
                _emitir(
                    saida,
                    renderizar_pergunta_entrevista(pergunta_pendente),
                )
            else:
                _emitir(saida, resposta_sanitizada)
            if (
                pergunta_pendente is None
                and _contem_secoes_completas(resposta_sanitizada)
            ):
                _emitir(
                    saida,
                    "[RASCUNHO COMPLETO] A resposta contém uma diretriz completa. "
                    "Digite /finalizar para rodar o linter e gravar a diretriz "
                    "ativa (ou /rascunho, /editar, /pausar).",
                )
    except KeyboardInterrupt:
        if sessao.status != "FINALIZADA":
            sessao.status = "PAUSADA"
            sessao.salvar()
        _emitir(saida, "Sessão interrompida e pausada; retome com --retomar.")
        return 130
    if not finalizada and sessao.status != "FINALIZADA":
        sessao.status = "PAUSADA"
        sessao.salvar()
        _emitir(
            saida,
            "Sessão pausada e salva; retome com --retomar.",
        )
    return ultimo_codigo if not finalizada else 0


if __name__ == "__main__":
    sys.exit(cmd_conceber())
