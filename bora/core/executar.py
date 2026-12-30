"""Fase 4: execução controlada de etapas, guardas, Circuit Breaker e commit atômico."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Callable, Mapping, Optional, Sequence, Union

from . import packs as _mod_packs
from .airlock import (
    ErroAirlockResidual,
    sanitizar_texto_airlock,
    verificar_residual_airlock,
)
from .caminhos import (
    CODIGO_TRAVA_CONCORRENTE,
    ArquivoJaTravadoError,
    caminho_estado_protegido,
    escrever_texto_atomico,
    timestamp_iso_local,
    travar_arquivo_exclusivo,
)
from .caderno_html import registrar_selos_sensores_etapa
from .ciclos_manifesto import (
    parse_manifesto,
    registrar_commit_etapa,
)
from .config import ConfigProjeto, carregar_config
from .diretriz import extrair_meta_diretriz
from .evidencias import (
    caminho_manifesto_evidencias,
    estampar_ancora_manifesto_evidencias,
    gerar_manifesto_evidencias,
    verificar_integridade_evidencias,
)
from .git_workspace import (
    caminho_permitido_na_etapa,
    capturar_diff,
    commit_atomico,
    estado_read_only,
    executar_git,
    status_porcelain,
    verificar_read_only_guard,
)
from .notificador import (
    enviar_telegram,
    enviar_terminal,
    interpretar_resposta_decisor,
)
from .petreas import (
    aplicar_guarda_petreas,
    caminho_cadeia_petreas,
    caminho_snapshot_petreas,
)
from .runner import (
    cercar_dados_nao_confiaveis,
    cercar_diretiva_operador,
    executar_agente_cli,
    executar_comando_monitorado,
)
from .sensores import (
    baseline_metricas_protegida,
    executar_sensores_volta,
    guarda_config_bora_toml,
    guarda_imutabilidade_evidencias,
)
from .visual import inspecionar_visual

PackCarregado = _mod_packs.PackCarregado
carregar_pack = _mod_packs.carregar_pack

SCHEMA_VERSION = 1
ORIGEM_EXECUTAR = "bora.core.executar:executar_etapa"
CODIGO_USO = 1
CODIGO_BLOQUEIO = 2
CODIGO_TRAVA = CODIGO_TRAVA_CONCORRENTE

VERIFICADORES_POR_CERIMONIA = {"rapido": 1, "enxuto": 2, "completo": 3}
QUORUM_PADRAO_POR_CERIMONIA = {"rapido": 1, "enxuto": 2, "completo": 2}
CERIMONIAS_VALIDAS = ("rapido", "enxuto", "completo")
MAX_TENTATIVAS_INFRA = 2  # 1 tentativa + 1 retry automático

PROMPTS_DIR = Path(__file__).resolve().parent / "prompts"
PROMPT_IMPLEMENTADOR = PROMPTS_DIR / "execucao" / "01-implementador.md"
PROMPT_VERIFICADOR = PROMPTS_DIR / "execucao" / "02-verificador.md"

_RE_HEADING_ETAPA = re.compile(
    r"^###\s+([A-Z]{2,4}-\d{3})\s+[—\-–]\s*(.+)$", re.MULTILINE
)
_RE_QUALQUER_HEADING = re.compile(r"^#{1,3}\s+", re.MULTILINE)
_RE_STATUS_LINHA = re.compile(
    r"^(\s*-\s*\*\*Status de Execução[^*\n]*\*\*\s*:?\s*)(?:`)?\[(?P<mark>[ xX])\](?:`)?\s*(?P<label>.*)$",
    re.MULTILINE,
)
_RE_DIRETRIZ_HASH = re.compile(
    r"DIRETRIZ_HASH[^\n]*?([0-9a-fA-F]{64})", re.IGNORECASE
)
_RE_ID_DIR = re.compile(r"\bDIR-\d{3}\b")
_RE_BACKTICK = re.compile(r"`([^`\n]+)`")


@dataclass(frozen=True)
class EtapaPlano:
    id: str
    titulo: str
    dependencias: tuple[str, ...] = ()
    alvos: tuple[str, ...] = ()
    concluida: bool = False
    status_texto: str = "Pendente"
    bloco: str = ""
    inicio: int = 0
    fim: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "titulo": self.titulo,
            "dependencias": list(self.dependencias),
            "alvos": list(self.alvos),
            "concluida": self.concluida,
            "status_texto": self.status_texto,
        }


@dataclass(frozen=True)
class ResultadoValidacaoPre:
    ok: bool
    status: str
    codigo: int
    etapa_alvo: Optional[str] = None
    etapas: tuple[EtapaPlano, ...] = ()
    erros: tuple[str, ...] = ()
    fis: tuple[str, ...] = ()
    avisos: tuple[str, ...] = ()
    diretriz_hash: str = ""
    plano_path: Optional[Path] = None

    def __bool__(self) -> bool:
        return self.ok

    def __int__(self) -> int:
        return self.codigo

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "codigo": self.codigo,
            "etapa_alvo": self.etapa_alvo,
            "etapas": [item.to_dict() for item in self.etapas],
            "erros": list(self.erros),
            "fis": list(self.fis),
            "avisos": list(self.avisos),
            "diretriz_hash": self.diretriz_hash,
            "plano_path": str(self.plano_path) if self.plano_path else None,
        }


@dataclass(frozen=True)
class ResultadoReconciliacao:
    ok: bool
    status: str
    alteracoes: tuple[Mapping[str, str], ...] = ()
    fis: tuple[str, ...] = ()
    caminho_plano: Optional[Path] = None
    erros: tuple[str, ...] = ()

    def __bool__(self) -> bool:
        return self.ok

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "alteracoes": [dict(item) for item in self.alteracoes],
            "fis": list(self.fis),
            "caminho_plano": (
                str(self.caminho_plano) if self.caminho_plano else None
            ),
            "erros": list(self.erros),
        }


@dataclass(frozen=True)
class ResultadoVerificadores:
    ok: bool
    status: str
    total: int
    quorum: int
    aprovados: int
    verificacoes: tuple[Mapping[str, Any], ...] = ()
    fis: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "total": self.total,
            "quorum": self.quorum,
            "aprovados": self.aprovados,
            "verificacoes": [dict(item) for item in self.verificacoes],
            "fis": list(self.fis),
        }


@dataclass(frozen=True)
class ResultadoCircuitBreaker:
    ok: bool
    acao: str
    status: str
    codigo: int
    decisao: str = ""
    justificativa: str = ""
    ajuste: str = ""
    checkpoint: Optional[Mapping[str, Any]] = None
    caminho_checkpoint: Optional[Path] = None
    caminho_plano: Optional[Path] = None
    fis: tuple[str, ...] = ()
    erro: Optional[str] = None

    def __bool__(self) -> bool:
        return self.ok

    def __int__(self) -> int:
        return self.codigo

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "acao": self.acao,
            "status": self.status,
            "codigo": self.codigo,
            "decisao": self.decisao,
            "justificativa": self.justificativa,
            "ajuste": self.ajuste,
            "checkpoint": dict(self.checkpoint) if self.checkpoint else None,
            "caminho_checkpoint": (
                str(self.caminho_checkpoint) if self.caminho_checkpoint else None
            ),
            "caminho_plano": (
                str(self.caminho_plano) if self.caminho_plano else None
            ),
            "fis": list(self.fis),
            "erro": self.erro,
        }


@dataclass(frozen=True)
class ResultadoExecucaoEtapa:
    ok: bool
    status: str
    codigo: int
    ciclo: str
    etapa: Optional[str] = None
    commit: Optional[str] = None
    titulo: str = ""
    etapa_concluida: bool = False
    reconciliacao: Optional[Mapping[str, Any]] = None
    comandos: Mapping[str, Any] = field(default_factory=dict)
    sensores: Optional[Mapping[str, Any]] = None
    visual: Optional[Mapping[str, Any]] = None
    verificadores: Optional[Mapping[str, Any]] = None
    estagnacao: Optional[Mapping[str, Any]] = None
    reverter: Optional[Mapping[str, Any]] = None
    guarda_petreas: Optional[Mapping[str, Any]] = None
    plano_path: Optional[Path] = None
    erros: tuple[str, ...] = ()
    fis: tuple[str, ...] = ()
    voltas: int = 1
    circuit_breaker: Optional[Mapping[str, Any]] = None
    etapas_executadas: tuple[str, ...] = ()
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
        return {
            "schema_version": SCHEMA_VERSION,
            "origem": ORIGEM_EXECUTAR,
            "ok": self.ok,
            "status": self.status,
            "codigo": self.codigo,
            "ciclo": self.ciclo,
            "etapa": self.etapa,
            "commit": self.commit,
            "titulo": self.titulo,
            "etapa_concluida": self.etapa_concluida,
            "reconciliacao": (
                dict(self.reconciliacao) if self.reconciliacao else None
            ),
            "comandos": dict(self.comandos),
            "sensores": dict(self.sensores) if self.sensores else None,
            "visual": dict(self.visual) if self.visual else None,
            "verificadores": (
                dict(self.verificadores) if self.verificadores else None
            ),
            "estagnacao": dict(self.estagnacao) if self.estagnacao else None,
            "reverter": dict(self.reverter) if self.reverter else None,
            "guarda_petreas": (
                dict(self.guarda_petreas) if self.guarda_petreas else None
            ),
            "plano_path": str(self.plano_path) if self.plano_path else None,
            "erros": list(self.erros),
            "fis": list(self.fis),
            "voltas": self.voltas,
            "circuit_breaker": (
                dict(self.circuit_breaker) if self.circuit_breaker else None
            ),
            "etapas_executadas": list(self.etapas_executadas),
            "timestamp_iso_local": self.timestamp_iso_local,
        }


def _nome_ciclo(ciclo: Union[int, str]) -> str:
    if isinstance(ciclo, int):
        return f"{ciclo:02d}"
    return str(ciclo)


def _sha256_texto(texto: str) -> str:
    return hashlib.sha256(texto.encode("utf-8")).hexdigest()


def _fis_id(rotulo: str) -> str:
    return f"FIS-{int(_sha256_texto(rotulo)[:8], 16) % 1000:03d}"


def _ler_texto(caminho: Path) -> str:
    try:
        return caminho.read_text(encoding="utf-8", errors="replace") if caminho.is_file() else ""
    except OSError:
        return ""


def caminho_plano_padrao(
    projeto: Union[str, Path], ciclo: Union[int, str]
) -> Path:
    raiz = Path(projeto)
    nome = _nome_ciclo(ciclo)
    auditoria = (
        raiz
        / "docs"
        / "auditoria"
        / "consolidado"
        / f"plano-implementacao-ciclo-{nome}.md"
    )
    if auditoria.is_file():
        return auditoria
    duravel = raiz / "docs" / "ciclos" / f"ciclo-{nome}" / "plano.md"
    if duravel.is_file():
        return duravel
    return auditoria


def parse_etapas_plano(texto: str) -> tuple[EtapaPlano, ...]:
    """Extrai etapas, dependências, alvos e status de um plano Markdown."""
    conteudo = "" if texto is None else str(texto)
    cabecalhos = list(_RE_HEADING_ETAPA.finditer(conteudo))
    etapas: list[EtapaPlano] = []
    for indice, casou in enumerate(cabecalhos):
        inicio = casou.start()
        if indice + 1 < len(cabecalhos):
            fim = cabecalhos[indice + 1].start()
        else:
            proximo = _RE_QUALQUER_HEADING.search(conteudo, casou.end())
            fim = proximo.start() if proximo else len(conteudo)
        bloco = conteudo[inicio:fim]
        identificador = casou.group(1).strip()
        titulo = casou.group(2).strip()
        dependencias: list[str] = []
        casou_dep = re.search(
            r"\*\*Dependências:\*\*\s*([^\n]+)", bloco, re.IGNORECASE
        )
        if casou_dep:
            for item in re.findall(
                r"(?<![A-Za-z0-9-])([A-Z]{2,4}-\d{3})(?![A-Za-z0-9-])",
                casou_dep.group(1),
            ):
                if item != identificador and item not in dependencias:
                    dependencias.append(item)
        alvos: list[str] = []
        casou_alvos = re.search(
            r"\*\*Alvos e Wiring Real:\*\*\s*([^\n]+)", bloco, re.IGNORECASE
        )
        if casou_alvos:
            for bruto in _RE_BACKTICK.findall(casou_alvos.group(1)):
                valor = bruto.strip()
                if " (" in valor:
                    valor = valor.split(" (", 1)[0].strip()
                valor = valor.strip("`").strip()
                if not valor:
                    continue
                if not (
                    "/" in valor
                    or re.search(r"\.[A-Za-z0-9]{1,8}$", valor)
                ):
                    continue
                if valor not in alvos:
                    alvos.append(valor)
        casou_status = _RE_STATUS_LINHA.search(bloco)
        concluida = bool(casou_status and casou_status.group("mark").lower() == "x")
        status_texto = (
            casou_status.group("label").strip() if casou_status else "Pendente"
        )
        etapas.append(
            EtapaPlano(
                id=identificador,
                titulo=titulo,
                dependencias=tuple(dependencias),
                alvos=tuple(alvos),
                concluida=concluida,
                status_texto=status_texto,
                bloco=bloco,
                inicio=inicio,
                fim=fim,
            )
        )
    return tuple(etapas)


def _substituir_status_bloco(bloco: str, concluida: bool) -> tuple[str, bool]:
    rotulo = "Concluída" if concluida else "Pendente"
    novo, numero = _RE_STATUS_LINHA.subn(
        lambda casou: f"{casou.group(1)}[{'x' if concluida else ' '}] {rotulo}",
        bloco,
        count=1,
    )
    return novo, numero > 0


def atualizar_status_etapa_plano(
    caminho_plano: Union[str, Path],
    etapa_id: str,
    concluida: bool,
) -> bool:
    """Atualiza ``Status de Execução`` apenas da etapa, atomicamente."""
    caminho = Path(caminho_plano)
    texto = _ler_texto(caminho)
    if not texto:
        return False
    etapas = parse_etapas_plano(texto)
    alvo = next((item for item in etapas if item.id == etapa_id), None)
    if alvo is None or alvo.concluida == concluida:
        return False
    novo_bloco, alterou = _substituir_status_bloco(alvo.bloco, concluida)
    if not alterou:
        return False
    novo_texto = texto[: alvo.inicio] + novo_bloco + texto[alvo.fim :]
    escrever_texto_atomico(caminho, novo_texto)
    return True


def atualizar_bloco_etapa_plano(
    caminho_plano: Union[str, Path],
    etapa_id: str,
    *,
    ajuste: Optional[str] = None,
    novo_bloco: Optional[str] = None,
) -> bool:
    """Atualiza bloco da etapa in-place (usado pelo Circuit Breaker ``C``)."""
    caminho = Path(caminho_plano)
    texto = _ler_texto(caminho)
    if not texto:
        return False
    etapas = parse_etapas_plano(texto)
    alvo = next((item for item in etapas if item.id == etapa_id), None)
    if alvo is None:
        return False
    if novo_bloco is not None:
        bloco = str(novo_bloco)
        if not bloco.endswith("\n"):
            bloco += "\n"
    else:
        bloco = alvo.bloco
        linha = f"- **Ajuste Circuit Breaker:** {sanitizar_texto_airlock(str(ajuste or '')).strip()}\n"
        if linha.strip():
            bloco = bloco.rstrip() + "\n" + linha + "\n"
    novo_texto = texto[: alvo.inicio] + bloco + texto[alvo.fim :]
    escrever_texto_atomico(caminho, novo_texto)
    return True


def _commit_real(raiz: Path, commit: str) -> bool:
    if not commit:
        return False
    resultado = executar_git(
        ["cat-file", "-e", f"{commit}^{{commit}}"], cwd=raiz
    )
    return resultado.returncode == 0


def reconcilia_plano_e_commits(
    projeto: Union[str, Path] = ".",
    ciclo: Union[int, str] = "01",
    caminho_plano: Optional[Union[str, Path]] = None,
    *,
    aplicar: bool = True,
) -> ResultadoReconciliacao:
    """Reconciliação bidirecional entre status do plano e commits reais."""
    raiz = Path(projeto)
    plano = (
        Path(caminho_plano)
        if caminho_plano is not None
        else caminho_plano_padrao(raiz, ciclo)
    )
    texto = _ler_texto(plano)
    if not texto:
        return ResultadoReconciliacao(
            ok=False,
            status="PLANO_AUSENTE",
            caminho_plano=plano,
            erros=("plano ausente para reconciliação",),
        )
    manifesto_path = (
        raiz / "docs" / "ciclos" / f"ciclo-{_nome_ciclo(ciclo)}" / "manifesto.md"
    )
    manifesto = parse_manifesto(_ler_texto(manifesto_path))
    log = executar_git(
        ["log", "--format=%H%x09%s", "-n", "300"], cwd=raiz
    )
    commits_por_titulo: dict[str, str] = {}
    if log.ok:
        for linha in log.stdout.splitlines():
            if "\t" not in linha:
                continue
            hash_commit, assunto = linha.split("\t", 1)
            commits_por_titulo.setdefault(assunto.strip(), hash_commit.strip())
    etapas = parse_etapas_plano(texto)
    alteracoes: list[dict[str, str]] = []
    fis: list[str] = []
    novo_texto = texto
    deslocamento = 0
    for etapa in etapas:
        registro = manifesto.get(etapa.id, {})
        commit = str(registro.get("commit", "") or "").strip()
        if not commit:
            commit = commits_por_titulo.get(etapa.titulo.strip(), "")
        commit_valido = _commit_real(raiz, commit)
        desejado: Optional[bool] = None
        if etapa.concluida and not commit_valido:
            desejado = False
            alteracoes.append(
                {
                    "etapa": etapa.id,
                    "acao": "rebaixada_pendente",
                    "motivo": "plano concluída sem commit real correspondente",
                }
            )
            fis.append(_fis_id(f"reconciliacao-rebaixada:{etapa.id}"))
        elif not etapa.concluida and commit_valido:
            desejado = True
            alteracoes.append(
                {
                    "etapa": etapa.id,
                    "acao": "promovida_concluida",
                    "commit": commit[:12],
                    "motivo": "commit real encontrado para etapa pendente",
                }
            )
        if desejado is None:
            continue
        bloco_novo, alterou = _substituir_status_bloco(etapa.bloco, desejado)
        if not alterou:
            continue
        inicio = etapa.inicio + deslocamento
        fim = etapa.fim + deslocamento
        novo_texto = novo_texto[:inicio] + bloco_novo + novo_texto[fim:]
        deslocamento += len(bloco_novo) - len(etapa.bloco)
    if aplicar and alteracoes:
        escrever_texto_atomico(plano, novo_texto)
    return ResultadoReconciliacao(
        ok=True,
        status="RECONCILIADO" if alteracoes else "CONSISTENTE",
        alteracoes=tuple(alteracoes),
        fis=tuple(dict.fromkeys(fis)),
        caminho_plano=plano,
    )


reconciliar_plano_e_commits = reconcilia_plano_e_commits


def resolver_verificadores(cerimonia: str) -> int:
    normalizada = str(cerimonia or "enxuto").strip().lower()
    if normalizada not in VERIFICADORES_POR_CERIMONIA:
        raise ValueError(f"cerimônia inválida: {cerimonia}")
    return VERIFICADORES_POR_CERIMONIA[normalizada]


def resolver_quorum(
    cerimonia: str,
    quorum_config: Optional[int] = None,
    total: Optional[int] = None,
) -> int:
    normalizada = str(cerimonia or "enxuto").strip().lower()
    if normalizada not in QUORUM_PADRAO_POR_CERIMONIA:
        raise ValueError(f"cerimônia inválida: {cerimonia}")
    quantidade = (
        int(total)
        if total is not None
        else VERIFICADORES_POR_CERIMONIA[normalizada]
    )
    quorum = (
        int(quorum_config)
        if quorum_config is not None and int(quorum_config) >= 1
        else QUORUM_PADRAO_POR_CERIMONIA[normalizada]
    )
    return max(1, min(quantidade, quorum))


def _validar_integridade_inicial_evidencias(
    raiz: Path, ciclo: Union[int, str], cfg: ConfigProjeto
) -> tuple[bool, list[str], list[str]]:
    erros: list[str] = []
    fis: list[str] = []
    dirs = tuple(cfg.evidencias.diretorios or ("evidencias",))
    existentes = [
        diretorio
        for diretorio in dirs
        if (raiz / diretorio).exists() and (raiz / diretorio).is_dir()
    ]
    if not existentes:
        return True, erros, fis
    caminho_manifesto = caminho_manifesto_evidencias(raiz, ciclo)
    if caminho_manifesto.exists():
        verificacao = verificar_integridade_evidencias(
            raiz, ciclo, diretorios=dirs, verificar_ancora=True
        )
        if not verificacao.ok:
            erros.append(
                "integridade inicial de evidencias violada: "
                + (verificacao.erro or "manifesto divergente")
            )
            fis.extend(verificacao.fis or (_fis_id("evidencias-integridade"),))
        return not erros, erros, fis
    resultado = gerar_manifesto_evidencias(
        raiz, ciclo, diretorios=dirs, detectar_metadados=False
    )
    if not resultado.ok:
        erros.append(resultado.erro or "falha ao selar manifesto de evidencias")
        fis.extend(resultado.fis or (_fis_id("evidencias-selagem"),))
        return False, erros, fis
    if resultado.hash_conteudo:
        try:
            estampar_ancora_manifesto_evidencias(
                raiz, ciclo, resultado.hash_conteudo
            )
        except ValueError as exc:
            erros.append(str(exc))
            fis.append(_fis_id(f"ancora-evidencias:{exc}"))
            return False, erros, fis
    return True, erros, fis


def _dependencias_validas(
    etapas: Sequence[EtapaPlano],
) -> tuple[list[str], list[str]]:
    erros: list[str] = []
    avisos: list[str] = []
    por_id = {etapa.id: etapa for etapa in etapas}
    for etapa in etapas:
        for dependencia in etapa.dependencias:
            if dependencia not in por_id:
                erros.append(
                    f"{etapa.id}: dependência inexistente {dependencia}"
                )
    visitando: set[str] = set()
    visitados: set[str] = set()

    def _dfs(identificador: str) -> bool:
        if identificador in visitando:
            return False
        if identificador in visitados:
            return True
        visitando.add(identificador)
        etapa = por_id.get(identificador)
        if etapa:
            for dependencia in etapa.dependencias:
                if dependencia in por_id and not _dfs(dependencia):
                    return False
        visitando.remove(identificador)
        visitados.add(identificador)
        return True

    for etapa in etapas:
        if not _dfs(etapa.id):
            erros.append(f"ciclo no DAG detectado em {etapa.id}")
            break
    return erros, avisos


def validar_pre_requisitos(
    projeto: Union[str, Path] = ".",
    ciclo: Union[int, str] = "01",
    *,
    etapa: Optional[str] = None,
    caminho_plano: Optional[Union[str, Path]] = None,
    config: Optional[ConfigProjeto] = None,
    caminho_gate: Optional[Union[str, Path]] = None,
    caminho_diretriz: Optional[Union[str, Path]] = None,
) -> ResultadoValidacaoPre:
    """Valida pré-requisitos: gate, DIRETRIZ_HASH, DAG, escopo e evidências."""
    raiz = Path(projeto).resolve()
    cfg = config if config is not None else carregar_config(raiz)
    erros: list[str] = []
    fis: list[str] = []
    avisos: list[str] = []
    if cfg.erro_critico:
        erros.append(f"configuração inválida: {cfg.erro_critico}")
        fis.append(_fis_id(f"config:{cfg.erro_critico}"))
    plano = (
        Path(caminho_plano)
        if caminho_plano is not None
        else caminho_plano_padrao(raiz, ciclo)
    )
    texto = _ler_texto(plano)
    if not texto:
        return ResultadoValidacaoPre(
            ok=False,
            status="PLANO_AUSENTE",
            codigo=CODIGO_BLOQUEIO,
            erros=tuple(erros + [f"plano ausente: {plano}"]),
            fis=tuple(fis + [_fis_id("plano-ausente")]),
            plano_path=plano,
        )
    gate = (
        Path(caminho_gate)
        if caminho_gate is not None
        else raiz / "docs" / "ciclos" / f"ciclo-{_nome_ciclo(ciclo)}" / "gate.md"
    )
    texto_gate = _ler_texto(gate)
    if not texto_gate:
        erros.append("gate ausente")
        fis.append(_fis_id("gate-ausente"))
    else:
        aprovado = bool(
            re.search(r"STATUS_GATE\s*:\s*APROVADO\b", texto_gate, re.IGNORECASE)
        )
        reprovado = bool(
            re.search(
                r"STATUS_GATE\s*:\s*(?:BLOQUEADO|REPROVADO|REJEITADO|PENDENTE)\b",
                texto_gate,
                re.IGNORECASE,
            )
        )
        if not aprovado or reprovado:
            erros.append("STATUS_GATE não está APROVADO")
            fis.append(_fis_id("gate-nao-aprovado"))
    hash_plano_casou = _RE_DIRETRIZ_HASH.search(texto)
    hash_plano = (
        hash_plano_casou.group(1).lower() if hash_plano_casou else ""
    )
    if not hash_plano:
        erros.append("DIRETRIZ_HASH ausente no plano")
        fis.append(_fis_id("diretriz-hash-ausente"))
    diretriz = (
        Path(caminho_diretriz)
        if caminho_diretriz is not None
        else raiz / ".bora" / "runtime" / "_diretriz_ativa.md"
    )
    if not diretriz.is_file() and caminho_diretriz is None:
        alternativa = raiz / "docs" / "auditoria" / "_diretriz_ativa.md"
        if alternativa.is_file():
            diretriz = alternativa
    texto_diretriz = _ler_texto(diretriz)
    hash_ativa = ""
    corpo_diretriz = ""
    if texto_diretriz:
        meta, corpo_diretriz = extrair_meta_diretriz(texto_diretriz)
        hash_ativa = (
            meta.get("DIRETRIZ_HASH") or meta.get("HASH") or ""
        ).strip().lower()
        escopo = str(meta.get("ESCOPO", "") or "").strip().lower()
        if escopo and escopo != "estrito":
            erros.append("escopo da diretriz não é estrito")
            fis.append(_fis_id(f"escopo-amplo:{escopo}"))
    if not texto_diretriz:
        erros.append("diretriz ativa ausente")
        fis.append(_fis_id("diretriz-ausente"))
    elif hash_plano and hash_ativa and hash_plano != hash_ativa:
        erros.append("DIRETRIZ_HASH diverge da diretriz ativa")
        fis.append(_fis_id(f"diretriz-hash:{hash_plano}:{hash_ativa}"))
    elif not hash_ativa:
        erros.append("DIRETRIZ_HASH ausente na diretriz ativa")
        fis.append(_fis_id("diretriz-ativa-hash-ausente"))
    etapas = parse_etapas_plano(texto)
    erros_dag, avisos_dag = _dependencias_validas(etapas)
    erros.extend(erros_dag)
    avisos.extend(avisos_dag)
    etapa_alvo: Optional[EtapaPlano] = None
    if etapa is not None:
        etapa_alvo = next((item for item in etapas if item.id == etapa), None)
        if etapa_alvo is None:
            erros.append(f"etapa inexistente no plano: {etapa}")
            fis.append(_fis_id(f"etapa-inexistente:{etapa}"))
    else:
        for item in etapas:
            if not item.concluida:
                pendentes_deps = [
                    dependencia
                    for dependencia in item.dependencias
                    if not any(
                        outra.id == dependencia and outra.concluida
                        for outra in etapas
                    )
                ]
                if not pendentes_deps:
                    etapa_alvo = item
                    break
    if etapa_alvo is not None:
        for dependencia in etapa_alvo.dependencias:
            correspondente = next(
                (item for item in etapas if item.id == dependencia), None
            )
            if correspondente is None:
                continue
            if not correspondente.concluida:
                erros.append(
                    f"dependência {dependencia} de {etapa_alvo.id} não concluída"
                )
                fis.append(
                    _fis_id(f"dependencia-pendente:{etapa_alvo.id}:{dependencia}")
                )
        ids_ativos = set(_RE_ID_DIR.findall(corpo_diretriz))
        ids_etapa = set(_RE_ID_DIR.findall(etapa_alvo.bloco))
        if ids_ativos and not (ids_ativos & ids_etapa):
            erros.append(
                f"{etapa_alvo.id} sem vínculo com DIR-xxx ativo (escopo estrito)"
            )
            fis.append(_fis_id(f"fora-escopo:{etapa_alvo.id}"))
    ok_evid, erros_evid, fis_evid = _validar_integridade_inicial_evidencias(
        raiz, ciclo, cfg
    )
    erros.extend(erros_evid)
    fis.extend(fis_evid)
    # revalida config se guarda de snapshot corrompida não impede boot
    titulo_alvo = etapa_alvo.titulo if etapa_alvo is not None else ""
    if erros and not any("DIRETRIZ_HASH" in item for item in erros):
        pass
    return ResultadoValidacaoPre(
        ok=not erros,
        status="APROVADO" if not erros else "BLOQUEADO",
        codigo=0 if not erros else CODIGO_BLOQUEIO,
        etapa_alvo=etapa_alvo.id if etapa_alvo is not None else None,
        etapas=etapas,
        erros=tuple(dict.fromkeys(erros)),
        fis=tuple(dict.fromkeys(fis)),
        avisos=tuple(avisos),
        diretriz_hash=hash_plano,
        plano_path=plano,
    )


def _ler_prompt_verificador() -> str:
    texto = _ler_texto(PROMPT_VERIFICADOR)
    if texto.strip():
        return texto
    return (
        "# VERIFICADOR (FASE 4)\n\n"
        "Avalie a volta em modo read-only e responda APROVADO ou REPROVADO.\n"
    )


def _interpretar_veredito(valor: Any) -> tuple[str, str]:
    if valor is None:
        return "INFRA", "verificador sem resposta"
    if isinstance(valor, bool):
        return ("APROVADO", "aprovado") if valor else ("REPROVADO", "reprovado")
    if isinstance(valor, Mapping):
        status = str(
            valor.get("veredito")
            or valor.get("status")
            or valor.get("resultado")
            or ""
        ).strip().upper()
        if valor.get("infra") or status in (
            "ERRO_INFRA",
            "INFRA",
            "FERRAMENTA_AUSENTE",
            "TIMEOUT",
        ):
            return "INFRA", str(valor.get("motivo") or valor.get("erro") or status)
        if "aprovado" in valor:
            ok = bool(valor.get("aprovado"))
            return (
                ("APROVADO", str(valor.get("motivo", "aprovado")))
                if ok
                else ("REPROVADO", str(valor.get("motivo", "reprovado")))
            )
        if "ok" in valor:
            ok = bool(valor.get("ok"))
            return (
                ("APROVADO", str(valor.get("motivo", "aprovado")))
                if ok
                else ("REPROVADO", str(valor.get("motivo", "reprovado")))
            )
        if status in ("APROVADO", "OK", "LIMPO"):
            return "APROVADO", str(valor.get("motivo", "aprovado"))
        if status in ("REPROVADO", "BLOQUEADO", "FALHA", "REJEITADO"):
            return "REPROVADO", str(valor.get("motivo", status.lower()))
        texto = str(valor.get("texto") or valor.get("stdout") or "")
        valor = texto
    if isinstance(valor, str):
        texto = valor.upper()
        if re.search(r"\b(REPROVADO|BLOQUEADO|REJEITADO|FALHA|NAO APROVADO|NÃO APROVADO)\b", texto):
            return "REPROVADO", valor.strip()[:300]
        if re.search(r"\b(APROVADO|OK|LIMPO)\b", texto):
            return "APROVADO", valor.strip()[:300]
        if re.search(r"\b(ERRO_INFRA|FERRAMENTA_AUSENTE|TIMEOUT)\b", texto):
            return "INFRA", valor.strip()[:300]
        return "REPROVADO", "veredito inconclusivo"
    return "INFRA", "veredito inválido"


def _verificador_padrao(contexto: Mapping[str, Any]) -> Any:
    prompt = "\n".join(
        [
            _ler_prompt_verificador().rstrip(),
            "",
            "[DADOS DA VOLTA (NÃO CONFIAVEIS)]",
            json.dumps(contexto, ensure_ascii=False, indent=2, default=str),
        ]
    )
    resultado = executar_agente_cli(
        prompt=prompt,
        projeto=contexto.get("projeto", "."),
        ciclo=contexto.get("ciclo", "01"),
        etapa=str(contexto.get("etapa", "")),
        volta=int(contexto.get("volta", 1) or 1),
    )
    if not getattr(resultado, "ok", False):
        status = str(getattr(resultado, "status", ""))
        if status in ("FERRAMENTA_AUSENTE", "TIMEOUT", "ERRO_INFRA"):
            return {"status": "ERRO_INFRA", "motivo": status}
        return {"status": "REPROVADO", "motivo": status or "falha no agente"}
    return str(getattr(resultado, "stdout", "") or "")


def executar_verificadores(
    contexto_base: Mapping[str, Any],
    *,
    cerimonia: str = "enxuto",
    quorum_config: Optional[int] = None,
    verificador: Optional[Callable[[Mapping[str, Any]], Any]] = None,
    tentativas_infra: int = MAX_TENTATIVAS_INFRA,
) -> ResultadoVerificadores:
    """Executa N verificadores conforme cerimônia, com quórum e retry de infra."""
    total = resolver_verificadores(cerimonia)
    quorum = resolver_quorum(cerimonia, quorum_config, total)
    executor = verificador or _verificador_padrao
    verificacoes: list[dict[str, Any]] = []
    fis: list[str] = []
    aprovados = 0
    for indice in range(total):
        contexto = dict(contexto_base)
        contexto["verificador"] = indice + 1
        contexto["total_verificadores"] = total
        veredito = "INFRA"
        mensagem = ""
        tentativas = 0
        for tentativa in range(max(1, int(tentativas_infra))):
            tentativas = tentativa + 1
            try:
                bruto = executor(contexto)
            except Exception as exc:  # noqa: BLE001
                veredito = "INFRA"
                mensagem = f"{type(exc).__name__}: {exc}"
                continue
            veredito, mensagem = _interpretar_veredito(bruto)
            if veredito != "INFRA":
                break
        if veredito == "APROVADO":
            aprovados += 1
        else:
            fis.append(
                _fis_id(f"verificador-{indice + 1}:{veredito}:{mensagem}")
            )
        verificacoes.append(
            {
                "indice": indice + 1,
                "veredito": veredito,
                "mensagem": sanitizar_texto_airlock(mensagem[:500]),
                "tentativas": tentativas,
            }
        )
    ok = aprovados >= quorum
    if not ok:
        fis.append(_fis_id(f"quorum-insuficiente:{aprovados}/{quorum}"))
    return ResultadoVerificadores(
        ok=ok,
        status="APROVADO" if ok else "BLOQUEADO",
        total=total,
        quorum=quorum,
        aprovados=aprovados,
        verificacoes=tuple(verificacoes),
        fis=tuple(dict.fromkeys(fis)),
    )


def _caminho_estagnacao(
    projeto: Union[str, Path], ciclo: Union[int, str], etapa: str
) -> Path:
    seguro = re.sub(r"[^A-Za-z0-9_.-]", "_", etapa)
    return caminho_estado_protegido(
        projeto, ciclo, f"estagnacao-{seguro}.json"
    )


def hash_estagnacao(
    diff: str, resumo: str = "", comandos: str = ""
) -> str:
    return _sha256_texto(
        json.dumps(
            {
                "diff": str(diff or ""),
                "resumo": str(resumo or ""),
                "comandos": str(comandos or ""),
            },
            ensure_ascii=False,
            sort_keys=True,
        )
    )


def detectar_estagnacao(
    projeto: Union[str, Path],
    ciclo: Union[int, str],
    etapa: str,
    diff: str,
    resumo: str = "",
    comandos: str = "",
    *,
    registrar: bool = True,
) -> dict[str, Any]:
    """Compara hash de diff+resumo+comandos com a volta anterior."""
    caminho = _caminho_estagnacao(projeto, ciclo, etapa)
    digest = hash_estagnacao(diff, resumo, comandos)
    anterior: Optional[dict[str, Any]] = None
    if caminho.is_file():
        try:
            anterior = json.loads(caminho.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            anterior = None
    estagnado = bool(
        isinstance(anterior, dict) and anterior.get("hash") == digest
    )
    tentativa = (
        int(anterior.get("tentativa", 0)) + 1
        if isinstance(anterior, dict)
        else 1
    )
    if registrar and not estagnado:
        escrever_texto_atomico(
            caminho,
            json.dumps(
                {
                    "schema_version": SCHEMA_VERSION,
                    "ciclo": _nome_ciclo(ciclo),
                    "etapa": etapa,
                    "hash": digest,
                    "tentativa": tentativa,
                    "timestamp_iso_local": timestamp_iso_local(),
                },
                ensure_ascii=False,
                sort_keys=True,
                indent=2,
            )
            + "\n",
        )
    return {
        "estagnado": estagnado,
        "hash": digest,
        "caminho": str(caminho),
        "tentativa": tentativa,
    }


def limpar_estagnacao(
    projeto: Union[str, Path], ciclo: Union[int, str], etapa: str
) -> None:
    caminho = _caminho_estagnacao(projeto, ciclo, etapa)
    try:
        if caminho.exists():
            caminho.unlink()
    except OSError:
        pass


def _caminho_checkpoint(projeto: Union[str, Path], ciclo: Union[int, str]) -> Path:
    return caminho_estado_protegido(projeto, ciclo, "checkpoint-execucao.json")


def carregar_checkpoint(
    projeto: Union[str, Path] = ".", ciclo: Union[int, str] = "01"
) -> Optional[dict[str, Any]]:
    caminho = _caminho_checkpoint(projeto, ciclo)
    if not caminho.is_file():
        return None
    try:
        dados = json.loads(caminho.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return dados if isinstance(dados, dict) else None


def aplicar_circuit_breaker(
    decisao: str,
    *,
    projeto: Union[str, Path] = ".",
    ciclo: Union[int, str] = "01",
    etapa: Optional[str] = None,
    caminho_plano: Optional[Union[str, Path]] = None,
    indice_etapa: int = 0,
    justificativa: str = "",
    ajuste: str = "",
    novo_bloco: Optional[str] = None,
    origem: str = "humano",
    findings: Optional[Sequence[str]] = None,
) -> ResultadoCircuitBreaker:
    """Aplica Circuit Breaker ``A``/``B``/``C``/``D``/``F``."""
    bruto = "" if decisao is None else str(decisao).strip()
    resposta = interpretar_resposta_decisor(
        bruto,
        origem=origem,
        opcoes_validas=("A", "B", "C", "D", "F"),
    )
    if not resposta.valida or resposta.letra not in ("A", "B", "C", "D", "F"):
        return ResultadoCircuitBreaker(
            ok=False,
            acao="INVALIDA",
            status="DECISAO_INVALIDA",
            codigo=CODIGO_BLOQUEIO,
            decisao=bruto,
            erro=resposta.motivo or "decisão inválida",
            fis=(_fis_id(f"cb-invalida:{bruto}"),),
        )
    letra = resposta.letra or ""
    raiz = Path(projeto)
    plano = (
        Path(caminho_plano)
        if caminho_plano is not None
        else caminho_plano_padrao(raiz, ciclo)
    )
    if letra == "A":
        return ResultadoCircuitBreaker(
            ok=True,
            acao="ACEITAR",
            status="CONTINUAR",
            codigo=0,
            decisao="A",
        )
    if letra == "B":
        just = (resposta.justificativa or justificativa or "").strip()
        if len(just) < 4:
            return ResultadoCircuitBreaker(
                ok=False,
                acao="JUSTIFICATIVA_AUSENTE",
                status="DECISAO_INVALIDA",
                codigo=CODIGO_BLOQUEIO,
                decisao="B",
                erro="opção B exige justificativa explícita",
                fis=(_fis_id("cb-b-justificativa"),),
            )
        return ResultadoCircuitBreaker(
            ok=True,
            acao="ACEITAR_COM_JUSTIFICATIVA",
            status="CONTINUAR_COM_JUSTIFICATIVA",
            codigo=0,
            decisao="B",
            justificativa=just,
        )
    if letra == "C":
        ajuste_eff = (resposta.ajuste or ajuste or "").strip()
        if len(ajuste_eff) < 4:
            return ResultadoCircuitBreaker(
                ok=False,
                acao="AJUSTE_AUSENTE",
                status="DECISAO_INVALIDA",
                codigo=CODIGO_BLOQUEIO,
                decisao="C",
                erro="opção C exige ajuste explícito",
                fis=(_fis_id("cb-c-ajuste"),),
            )
        if etapa:
            atualizado = atualizar_bloco_etapa_plano(
                plano,
                etapa,
                ajuste=ajuste_eff,
                novo_bloco=novo_bloco,
            )
            if not atualizado:
                return ResultadoCircuitBreaker(
                    ok=False,
                    acao="AJUSTE_NAO_APLICADO",
                    status="ERRO_PLANO",
                    codigo=CODIGO_BLOQUEIO,
                    decisao="C",
                    ajuste=ajuste_eff,
                    caminho_plano=plano,
                    erro=f"não foi possível atualizar bloco de {etapa}",
                    fis=(_fis_id(f"cb-c-plano:{etapa}"),),
                )
        return ResultadoCircuitBreaker(
            ok=True,
            acao="AJUSTE_APLICADO",
            status="BLOCO_ATUALIZADO",
            codigo=0,
            decisao="C",
            ajuste=ajuste_eff,
            caminho_plano=plano,
        )
    if letra == "D":
        ultima = int(indice_etapa)
        proxima = ultima + 1
        checkpoint = {
            "schema_version": SCHEMA_VERSION,
            "origem": "bora.core.executar:circuit_breaker",
            "ciclo": _nome_ciclo(ciclo),
            "etapa": etapa or "",
            "ultima": ultima,
            "proxima": proxima,
            "ultima_etapa_indice": ultima,
            "proxima_etapa_indice": proxima,
            "motivo": (resposta.justificativa or justificativa or "pausa solicitada"),
            "timestamp_iso_local": timestamp_iso_local(),
        }
        caminho_cp = _caminho_checkpoint(raiz, ciclo)
        escrever_texto_atomico(
            caminho_cp,
            json.dumps(checkpoint, ensure_ascii=False, sort_keys=True, indent=2)
            + "\n",
        )
        return ResultadoCircuitBreaker(
            ok=True,
            acao="PAUSA",
            status="PAUSADO",
            codigo=0,
            decisao="D",
            justificativa=str(checkpoint["motivo"]),
            checkpoint=checkpoint,
            caminho_checkpoint=caminho_cp,
        )
    # F: dispensa falso positivo
    return ResultadoCircuitBreaker(
        ok=True,
        acao="DISPENSAR_FALSO_POSITIVO",
        status="FALSO_POSITIVO_DISPENSADO",
        codigo=0,
        decisao="F",
        justificativa=(resposta.justificativa or justificativa or "").strip(),
        fis=tuple(findings or ()),
    )


def solicitar_circuit_breaker_terminal(
    pergunta: str,
    *,
    entrada: Optional[Callable[[], str]] = None,
) -> str:
    enviar_terminal(pergunta)
    if entrada is not None:
        return str(entrada())
    try:
        return sys.stdin.readline().rstrip("\n")
    except (OSError, KeyboardInterrupt):
        return ""


def executar_circuit_breaker(
    projeto: Union[str, Path],
    ciclo: Union[int, str],
    pergunta: str,
    *,
    etapa: Optional[str] = None,
    caminho_plano: Optional[Union[str, Path]] = None,
    indice_etapa: int = 0,
    telegram: bool = False,
    token: str = "",
    chat_id: Union[str, int] = "",
    entrada: Optional[Callable[[], str]] = None,
    abrir: Optional[Any] = None,
) -> ResultadoCircuitBreaker:
    """Coleta decisão no terminal ou Telegram e aplica Circuit Breaker."""
    if telegram:
        if not token or not str(chat_id).strip():
            return ResultadoCircuitBreaker(
                ok=False,
                acao="TELEGRAM_NAO_CONFIGURADO",
                status="BLOQUEADO_TELEGRAM",
                codigo=CODIGO_BLOQUEIO,
                erro="token/chat_id do Telegram ausente",
            )
        enviar_telegram(token, chat_id, pergunta, abrir=abrir)
        bruto = solicitar_circuit_breaker_terminal(pergunta, entrada=entrada)
    else:
        bruto = solicitar_circuit_breaker_terminal(pergunta, entrada=entrada)
    return aplicar_circuit_breaker(
        bruto,
        projeto=projeto,
        ciclo=ciclo,
        etapa=etapa,
        caminho_plano=caminho_plano,
        indice_etapa=indice_etapa,
    )


def reverter_edicoes_protegidas(
    projeto: Union[str, Path],
    ciclo: Union[int, str],
    config: Optional[ConfigProjeto] = None,
) -> dict[str, Any]:
    """Reverte edições não autorizadas em ``.bora.toml`` e ``evidencias/``."""
    raiz = Path(projeto).resolve()
    cfg = config if config is not None else carregar_config(raiz)
    resultado: dict[str, Any] = {}
    try:
        resultado["config"] = guarda_config_bora_toml(
            raiz, ciclo, permitir_alteracao=False
        )
    except Exception as exc:  # noqa: BLE001
        resultado["config"] = {
            "bloqueado": True,
            "fis": [_fis_id(f"config-reverter:{type(exc).__name__}")],
            "detalhes": [type(exc).__name__],
        }
    try:
        resultado["evidencias"] = guarda_imutabilidade_evidencias(
            raiz,
            ciclo,
            diretorios=cfg.evidencias.diretorios,
            reverter=True,
        )
    except Exception as exc:  # noqa: BLE001
        resultado["evidencias"] = {
            "bloqueado": True,
            "fis": [_fis_id(f"evidencias-reverter:{type(exc).__name__}")],
            "detalhes": [type(exc).__name__],
        }
    resultado["bloqueado"] = bool(
        resultado["config"].get("bloqueado")
        or resultado["evidencias"].get("bloqueado")
    )
    resultado["fis"] = list(
        dict.fromkeys(
            [
                *resultado["config"].get("fis", []),
                *resultado["evidencias"].get("fis", []),
            ]
        )
    )
    return resultado


def _executar_comandos_etapa(
    raiz: Path,
    cfg: ConfigProjeto,
    pack: Optional[PackCarregado],
    *,
    repetir: Optional[int],
    timeout_s: Optional[float],
) -> tuple[dict[str, Any], list[str], list[str]]:
    erros: list[str] = []
    fis: list[str] = []
    registros: dict[str, Any] = {}
    timeout_eff = float(
        timeout_s if timeout_s is not None else cfg.limites.timeout_padrao_s
    )
    cmd_render = (
        getattr(pack, "cmd_render", None)
        if pack is not None
        else None
    ) or cfg.verificacao.cmd_render
    if cmd_render:
        res = executar_comando_monitorado(
            cmd_render,
            cwd=raiz,
            timeout=timeout_eff,
            retries_infra=1,
        )
        registros["render"] = res.to_dict()
        if not res.ok:
            erros.append("cmd_render falhou")
            fis.append(_fis_id(f"cmd-render:{res.status}:{res.returncode}"))
    cmd_etapa = cfg.verificacao.cmd_etapa
    if cmd_etapa:
        total_rep = int(repetir if repetir is not None else cfg.verificacao.repetir)
        total_rep = max(1, total_rep)
        execucoes: list[dict[str, Any]] = []
        for _ in range(total_rep):
            res = executar_comando_monitorado(
                cmd_etapa,
                cwd=raiz,
                timeout=timeout_eff,
                retries_infra=1,
            )
            execucoes.append(res.to_dict())
        oks = [bool(item.get("ok")) for item in execucoes]
        if all(oks):
            status_cmd = "OK"
        elif any(oks) and not all(oks):
            status_cmd = "FLAKY"
            erros.append("cmd_etapa apresentou comportamento FLAKY")
            fis.append(_fis_id("cmd-etapa-flaky"))
        else:
            status_cmd = "FALHA"
            erros.append("cmd_etapa falhou")
            fis.append(_fis_id("cmd-etapa-falha"))
        registros["etapa"] = {
            "status": status_cmd,
            "repetir": total_rep,
            "execucoes": execucoes,
        }
    return registros, erros, fis


def _executar_visual_etapa(
    raiz: Path, ciclo: Union[int, str], pack: Optional[PackCarregado]
) -> tuple[dict[str, Any], list[str], list[str]]:
    dirs = tuple(getattr(pack, "diretorios_producao", ()) or ()) or ("saida",)
    exts = {".svg", ".pdf"}
    arquivos: list[Path] = []
    for diretorio in dirs:
        bruto = Path(str(diretorio))
        if bruto.is_absolute() or any(parte == ".." for parte in bruto.parts):
            continue
        base = raiz / bruto
        if not base.is_dir() or base.is_symlink():
            continue
        for candidato in sorted(base.rglob("*")):
            if candidato.is_symlink() or not candidato.is_file():
                continue
            if candidato.suffix.lower() in exts:
                arquivos.append(candidato)
    inspecoes: list[dict[str, Any]] = []
    erros: list[str] = []
    fis: list[str] = []
    for caminho in arquivos[:100]:
        resultado = inspecionar_visual(
            caminho, projeto=raiz, ciclo=ciclo, comparar_baseline=True
        )
        item = resultado.to_dict()
        item["arquivo"] = caminho.relative_to(raiz).as_posix()
        inspecoes.append(item)
        if resultado.problemas:
            erros.append(
                f"inspeção visual bloqueou {caminho.relative_to(raiz).as_posix()}"
            )
            fis.extend(resultado.fis or (_fis_id(f"visual:{caminho.name}"),))
    return (
        {
            "status": "BLOQUEADO" if erros else ("LIMPO" if arquivos else "NAO_APLICAVEL"),
            "arquivos": len(arquivos),
            "inspecoes": inspecoes,
        },
        erros,
        fis,
    )


def _atualizar_baseline_sensores(
    raiz: Path,
    ciclo: Union[int, str],
    res_sensores: Optional[Any],
) -> tuple[list[str], list[str]]:
    if res_sensores is None:
        return [], []
    erros: list[str] = []
    fis: list[str] = []
    for item in getattr(res_sensores, "resultados", ()) or ():
        metricas = getattr(item, "metricas", None) or {}
        if not metricas:
            continue
        resultado = baseline_metricas_protegida(
            raiz,
            ciclo,
            dict(metricas),
            sensor=str(getattr(item, "nome", "") or ""),
            atualizar=True,
        )
        if resultado.bloqueado:
            erros.append(
                resultado.erro
                or f"baseline de métricas bloqueada para {getattr(item, 'nome', '')}"
            )
            fis.extend(
                resultado.fis
                or (_fis_id(f"baseline:{getattr(item, 'nome', '')}"),)
            )
    return erros, fis


def _executar_etapa_unica(
    projeto: Union[str, Path] = ".",
    ciclo: Union[int, str] = "01",
    etapa: Optional[str] = None,
    *,
    config: Optional[ConfigProjeto] = None,
    pack: Optional[PackCarregado] = None,
    pack_nome: Optional[str] = None,
    caminho_plano: Optional[Union[str, Path]] = None,
    caminho_gate: Optional[Union[str, Path]] = None,
    caminho_diretriz: Optional[Union[str, Path]] = None,
    verificador: Optional[Callable[[Mapping[str, Any]], Any]] = None,
    resumo: str = "",
    comandos: str = "",
    repetir: Optional[int] = None,
    cerimonia: Optional[str] = None,
    commit: bool = True,
    dry_run: bool = False,
    reconciliar: bool = True,
    timeout_s: Optional[float] = None,
    volta: int = 1,
    entrada_circuit_breaker: Optional[Callable[[], str]] = None,
) -> ResultadoExecucaoEtapa:
    """Executa uma etapa da Fase 4 com guardas, verificadores e commit atômico."""
    raiz = Path(projeto).resolve()
    ciclo_txt = _nome_ciclo(ciclo)
    timestamp = timestamp_iso_local()
    cfg = config if config is not None else carregar_config(raiz)
    lock_path = caminho_estado_protegido(raiz, ciclo, "execucao.lock")
    try:
        trava = travar_arquivo_exclusivo(lock_path, bloquear=False)
    except ArquivoJaTravadoError as exc:
        return ResultadoExecucaoEtapa(
            ok=False,
            status="TRAVA_CONCORRENTE",
            codigo=CODIGO_TRAVA,
            ciclo=ciclo_txt,
            erros=(str(exc),),
            fis=(_fis_id("trava-concorrente"),),
            timestamp_iso_local=timestamp,
        )
    with trava:
        if cfg.erro_critico:
            return ResultadoExecucaoEtapa(
                ok=False,
                status="BLOQUEADO_CONFIG",
                codigo=CODIGO_BLOQUEIO,
                ciclo=ciclo_txt,
                erros=(f"configuração inválida: {cfg.erro_critico}",),
                fis=(_fis_id(f"config:{cfg.erro_critico}"),),
                timestamp_iso_local=timestamp,
            )
        reconciliacao_info: Optional[dict[str, Any]] = None
        if reconciliar:
            rec = reconcilia_plano_e_commits(
                raiz,
                ciclo,
                caminho_plano=caminho_plano,
                aplicar=True,
            )
            reconciliacao_info = rec.to_dict()
        pre = validar_pre_requisitos(
            raiz,
            ciclo,
            etapa=etapa,
            caminho_plano=caminho_plano,
            config=cfg,
            caminho_gate=caminho_gate,
            caminho_diretriz=caminho_diretriz,
        )
        if not pre.ok:
            return ResultadoExecucaoEtapa(
                ok=False,
                status="PRE_REQUISITOS_BLOQUEADOS",
                codigo=pre.codigo,
                ciclo=ciclo_txt,
                etapa=pre.etapa_alvo,
                reconciliacao=reconciliacao_info,
                plano_path=pre.plano_path,
                erros=pre.erros,
                fis=pre.fis,
                timestamp_iso_local=timestamp,
            )
        plano_path = pre.plano_path or caminho_plano_padrao(raiz, ciclo)
        if pre.etapa_alvo is None:
            return ResultadoExecucaoEtapa(
                ok=True,
                status="SEM_ETAPAS_PENDENTES",
                codigo=0,
                ciclo=ciclo_txt,
                reconciliacao=reconciliacao_info,
                plano_path=plano_path,
                timestamp_iso_local=timestamp,
            )
        etapa_alvo = next(
            item for item in pre.etapas if item.id == pre.etapa_alvo
        )
        indice_alvo = next(
            (
                indice
                for indice, item in enumerate(pre.etapas)
                if item.id == etapa_alvo.id
            ),
            0,
        )
        pack_eff = pack
        if pack_eff is None and (pack_nome or cfg.dominio.pack):
            pack_eff = carregar_pack(
                str(pack_nome or cfg.dominio.pack), raiz, cfg
            )
            if not pack_eff.ok:
                return ResultadoExecucaoEtapa(
                    ok=False,
                    status="PACK_INVALIDO",
                    codigo=CODIGO_BLOQUEIO,
                    ciclo=ciclo_txt,
                    etapa=etapa_alvo.id,
                    reconciliacao=reconciliacao_info,
                    plano_path=plano_path,
                    erros=tuple(pack_eff.erros) or ("pack inválido",),
                    fis=(_fis_id("executar-pack"),),
                    timestamp_iso_local=timestamp,
                )
        cerimonia_eff = str(
            cerimonia
            or cfg.dominio.cerimonia
            or getattr(pack_eff, "cerimonia_padrao", "enxuto")
            or "enxuto"
        ).strip().lower()
        if cerimonia_eff not in CERIMONIAS_VALIDAS:
            return ResultadoExecucaoEtapa(
                ok=False,
                status="CERIMONIA_INVALIDA",
                codigo=CODIGO_USO,
                ciclo=ciclo_txt,
                etapa=etapa_alvo.id,
                plano_path=plano_path,
                erros=(f"cerimônia inválida: {cerimonia_eff}",),
                timestamp_iso_local=timestamp,
            )
        # snapshot inicial das guardas de configuração e lote read-only
        guarda_config_bora_toml(raiz, ciclo, permitir_alteracao=False)
        estado_inicial = estado_read_only(raiz)
        erros: list[str] = []
        fis: list[str] = []
        registros_cmd, erros_cmd, fis_cmd = _executar_comandos_etapa(
            raiz,
            cfg,
            pack_eff,
            repetir=repetir,
            timeout_s=timeout_s,
        )
        erros.extend(erros_cmd)
        fis.extend(fis_cmd)
        diff_res = capturar_diff(raiz, incluir_semantico=False)
        try:
            res_sensores = executar_sensores_volta(
                raiz,
                ciclo,
                pack=pack_eff,
                config=cfg,
                diff=diff_res.texto,
                estrito=False,
                usar_cache=False,
                executar_guardas=True,
                atualizar_baseline=False,
                verificar_baseline=True,
                proteger_config=True,
                exigir_manifesto_evidencias=any(
                    (raiz / diretorio).is_dir()
                    for diretorio in (cfg.evidencias.diretorios or ("evidencias",))
                ),
                reverter_evidencias=True,
            )
            sensores_info = res_sensores.to_dict()
        except Exception as exc:  # noqa: BLE001
            res_sensores = None
            sensores_info = {
                "status": "ERRO",
                "erro": f"{type(exc).__name__}: {exc}",
                "bloqueado": True,
                "fis": [_fis_id(f"sensores-exc:{type(exc).__name__}")],
            }
            erros.append("falha ao executar sensores")
            fis.extend(sensores_info["fis"])
        guardas_sensor_bloqueadas: list[dict[str, Any]] = []
        if res_sensores is not None:
            if res_sensores.bloqueado:
                erros.append(
                    res_sensores.erro or "sensores/guardas bloquearam a volta"
                )
                fis.extend(res_sensores.fis)
            fis.extend(
                str(item.get("id"))
                for item in res_sensores.achados
                if item.get("id")
            )
            guardas_sensor_bloqueadas = [
                dict(item)
                for item in sensores_info.get("guardas", [])
                if item.get("bloqueado")
                and item.get("nome")
                in ("protecao_bora_toml", "imutabilidade_evidencias")
            ]
        visual_info, erros_visual, fis_visual = _executar_visual_etapa(
            raiz, ciclo, pack_eff
        )
        erros.extend(erros_visual)
        fis.extend(fis_visual)
        contexto_verif = {
            "projeto": str(raiz),
            "ciclo": ciclo_txt,
            "etapa": etapa_alvo.id,
            "titulo": etapa_alvo.titulo,
            "alvos": list(etapa_alvo.alvos),
            "volta": volta,
            "diff": diff_res.texto[:4000],
            "sensores": sensores_info.get("status"),
            "visual": visual_info.get("status"),
        }
        res_verif = executar_verificadores(
            contexto_verif,
            cerimonia=cerimonia_eff,
            quorum_config=cfg.execucao.quorum_verificadores,
            verificador=verificador,
        )
        if not res_verif.ok:
            erros.append(
                f"verificadores bloquearam: {res_verif.aprovados}/{res_verif.quorum}"
            )
            fis.extend(res_verif.fis)
        reverter_info = reverter_edicoes_protegidas(raiz, ciclo, cfg)
        if guardas_sensor_bloqueadas:
            reverter_info["bloqueado"] = True
            reverter_info["guardas_sensores"] = guardas_sensor_bloqueadas
            reverter_info["fis"] = list(
                dict.fromkeys(
                    [
                        *reverter_info.get("fis", []),
                        *[
                            str(item.get("id"))
                            for item in res_sensores.achados
                            if item.get("id")
                        ],
                    ]
                )
            )
        if reverter_info.get("bloqueado"):
            if not guardas_sensor_bloqueadas:
                erros.append(
                    "edição não autorizada em .bora.toml ou evidencias/ revertida"
                )
            fis.extend(reverter_info.get("fis", []))
        lote = verificar_read_only_guard(
            raiz,
            estado_inicial,
            permitidos=etapa_alvo.alvos,
            diretorios_evidencias=cfg.evidencias.diretorios,
        )
        if not lote.ok:
            erros.append("Read-Only Guard violado no lote")
            fis.extend(
                _fis_id(f"read-only:{violacao}") for violacao in lote.violacoes
            )
            from .git_workspace import reverter_arquivos

            fora_alvos = [
                violacao
                for violacao in lote.violacoes
                if not caminho_permitido_na_etapa(violacao, etapa_alvo.alvos)
            ]
            if fora_alvos:
                reverter_arquivos(raiz, fora_alvos)
            reverter_extra = reverter_edicoes_protegidas(raiz, ciclo, cfg)
            if reverter_extra.get("bloqueado"):
                reverter_info = reverter_extra
            erros.extend(
                str(item)
                for item in reverter_extra.get("detalhes", [])
            )
        try:
            guarda_res = aplicar_guarda_petreas(raiz, ciclo)
            guarda_petreas_info = {
                "codigo": guarda_res.codigo,
                "bloqueado": guarda_res.bloqueado,
                "restaurado": guarda_res.restaurado,
                "divergencias": list(guarda_res.divergencias),
                "motivo": guarda_res.motivo,
                "snapshot_head": guarda_res.snapshot_head,
            }
            if guarda_res.bloqueado or guarda_res.codigo != 0:
                erros.append(
                    "Guarda pétrea bloqueou a etapa: "
                    + (guarda_res.motivo or "divergência em Cláusula Pétrea")
                )
                fis.append(
                    _fis_id(
                        "guarda-petreas:"
                        + ",".join(guarda_res.divergencias or ("divergencia",))
                    )
                )
        except Exception as exc:  # noqa: BLE001
            guarda_petreas_info = {
                "codigo": CODIGO_BLOQUEIO,
                "bloqueado": True,
                "restaurado": False,
                "divergencias": [],
                "motivo": f"{type(exc).__name__}: {exc}",
                "snapshot_head": None,
            }
            erros.append("falha ao aplicar guarda pétrea")
            fis.append(_fis_id(f"guarda-petreas-exc:{type(exc).__name__}"))
        comandos_txt = comandos or json.dumps(
            registros_cmd, ensure_ascii=False, sort_keys=True, default=str
        )
        diff_atual = capturar_diff(raiz, incluir_semantico=True)
        estagnacao = detectar_estagnacao(
            raiz,
            ciclo,
            etapa_alvo.id,
            diff_atual.texto,
            resumo,
            comandos_txt,
            registrar=True,
        )
        if estagnacao["estagnado"]:
            erros.append("estagnação detectada: diff+resumo+comandos idênticos")
            fis.append(_fis_id(f"estagnacao:{etapa_alvo.id}:{estagnacao['hash']}"))
        base_resultado = {
            "ok": not erros,
            "status": "BLOQUEADO" if erros else "APROVADA_PARA_COMMIT",
            "codigo": CODIGO_BLOQUEIO if erros else 0,
            "ciclo": ciclo_txt,
            "etapa": etapa_alvo.id,
            "titulo": etapa_alvo.titulo,
            "etapa_concluida": False,
            "reconciliacao": reconciliacao_info,
            "comandos": registros_cmd,
            "sensores": sensores_info,
            "visual": visual_info,
            "verificadores": res_verif.to_dict(),
            "estagnacao": estagnacao,
            "reverter": reverter_info,
            "guarda_petreas": guarda_petreas_info,
            "plano_path": plano_path,
            "erros": tuple(dict.fromkeys(erros)),
            "fis": tuple(dict.fromkeys(fis)),
            "timestamp_iso_local": timestamp,
        }
        if erros:
            return ResultadoExecucaoEtapa(**base_resultado)
        if dry_run:
            return ResultadoExecucaoEtapa(
                **{**base_resultado, "status": "SIMULADO"}
            )
        if not commit:
            return ResultadoExecucaoEtapa(
                **{**base_resultado, "status": "APROVADA_SEM_COMMIT"}
            )
        alteracoes = status_porcelain(raiz)
        caminhos_commit: list[str] = []
        fora_alvos: list[str] = []
        for alteracao in alteracoes:
            for caminho in alteracao.caminhos_afetados():
                if caminho_permitido_na_etapa(caminho, etapa_alvo.alvos):
                    if caminho not in caminhos_commit:
                        caminhos_commit.append(caminho)
                elif not caminho.startswith(".bora/") and caminho not in fora_alvos:
                    fora_alvos.append(caminho)
        # caminhos fora dos alvos não entram no commit; são preservados no índice
        if not caminhos_commit:
            erros.append("nenhuma alteração nos alvos da etapa para commit")
            fis.append(_fis_id(f"sem-alteracoes:{etapa_alvo.id}"))
            return ResultadoExecucaoEtapa(
                **{
                    **base_resultado,
                    "ok": False,
                    "status": "SEM_ALTERACOES_NOS_ALVOS",
                    "codigo": CODIGO_BLOQUEIO,
                    "erros": tuple(dict.fromkeys(erros)),
                    "fis": tuple(dict.fromkeys(fis)),
                }
            )
        mensagem = etapa_alvo.titulo.strip()
        resultado_commit = commit_atomico(
            raiz,
            caminhos_commit,
            mensagem,
            alvos=etapa_alvo.alvos,
            config=cfg,
        )
        if not resultado_commit.ok:
            erros.append(
                resultado_commit.erro or f"falha no commit: {resultado_commit.status}"
            )
            fis.append(_fis_id(f"commit:{resultado_commit.status}"))
            return ResultadoExecucaoEtapa(
                **{
                    **base_resultado,
                    "ok": False,
                    "status": f"COMMIT_{resultado_commit.status}",
                    "codigo": CODIGO_BLOQUEIO,
                    "erros": tuple(dict.fromkeys(erros)),
                    "fis": tuple(dict.fromkeys(fis)),
                }
            )
        erros_baseline, fis_baseline = _atualizar_baseline_sensores(
            raiz, ciclo, res_sensores
        )
        erros.extend(erros_baseline)
        fis.extend(fis_baseline)
        try:
            registrar_selos_sensores_etapa(
                raiz, ciclo, etapa_alvo.id, res_sensores
            )
        except (ErroAirlockResidual, OSError, ValueError) as exc:
            erros.append(
                f"falha ao gravar selos-sensores.json: {type(exc).__name__}"
            )
            fis.append(_fis_id(f"selos-sensores:{type(exc).__name__}"))
        # commit atômico ocorre ANTES de marcar status no plano
        status_atualizado = atualizar_status_etapa_plano(
            plano_path, etapa_alvo.id, True
        )
        try:
            registrar_commit_etapa(
                raiz,
                ciclo,
                etapa_alvo.id,
                etapa_alvo.titulo,
                str(resultado_commit.commit or "")[:12],
                status_etapa="concluida",
            )
        except (OSError, ValueError) as exc:
            erros.append(f"falha ao registrar commit no manifesto: {exc}")
            fis.append(_fis_id(f"manifesto:{etapa_alvo.id}"))
        limpar_estagnacao(raiz, ciclo, etapa_alvo.id)
        return ResultadoExecucaoEtapa(
            **{
                **base_resultado,
                "ok": not erros,
                "status": "CONCLUIDA" if not erros else "COMMIT_COM_ALERTA",
                "codigo": 0 if not erros else CODIGO_BLOQUEIO,
                "commit": resultado_commit.commit,
                "etapa_concluida": bool(resultado_commit.commit),
                "erros": tuple(dict.fromkeys(erros)),
                "fis": tuple(dict.fromkeys(fis)),
            }
        )


def _ler_prompt_implementador() -> str:
    texto = _ler_texto(PROMPT_IMPLEMENTADOR)
    if texto.strip():
        return texto
    return (
        "# IMPLEMENTADOR (FASE 4)\n\n"
        "Implemente exatamente o escopo da etapa, sem alterar protegidos, "
        "e informe o resumo e os testes executados.\n"
    )


def _criterios_da_etapa(bloco: str) -> str:
    casou = re.search(
        r"\*\*Crit[eé]rio de Aceite[^\n]*\*\*\s*:?\s*(.*?)(?=\n-\s*\*\*|\Z)",
        bloco or "",
        re.IGNORECASE | re.DOTALL,
    )
    return (casou.group(1).strip() if casou else "").strip()


def _contexto_etapa_prompt(
    raiz: Path,
    ciclo: Union[int, str],
    etapa: Optional[str],
    caminho_plano: Optional[Union[str, Path]] = None,
) -> Optional[tuple[EtapaPlano, int, Path]]:
    plano = (
        Path(caminho_plano)
        if caminho_plano is not None
        else caminho_plano_padrao(raiz, ciclo)
    )
    texto = _ler_texto(plano)
    etapas = parse_etapas_plano(texto)
    alvo: Optional[EtapaPlano] = None
    if etapa is not None:
        alvo = next((item for item in etapas if item.id == etapa), None)
    else:
        for item in etapas:
            if item.concluida:
                continue
            pendentes = [
                dep
                for dep in item.dependencias
                if not any(outra.id == dep and outra.concluida for outra in etapas)
            ]
            if not pendentes:
                alvo = item
                break
    if alvo is None:
        return None
    indice = next(
        (i for i, item in enumerate(etapas) if item.id == alvo.id), 0
    )
    return alvo, indice, plano


def _montar_prompt_implementador(
    raiz: Path,
    alvo: EtapaPlano,
    *,
    caminho_diretriz: Optional[Union[str, Path]] = None,
    volta: int = 1,
    erros_anteriores: Sequence[str] = (),
    fis_anteriores: Sequence[str] = (),
) -> str:
    partes = [_ler_prompt_implementador().rstrip()]
    caminho_dir = (
        Path(caminho_diretriz)
        if caminho_diretriz is not None
        else raiz / ".bora" / "runtime" / "_diretriz_ativa.md"
    )
    diretriz = _ler_texto(caminho_dir)
    if diretriz.strip():
        partes.extend(
            [
                "",
                "[DIRETIVA VINCULANTE DO OPERADOR]",
                cercar_diretiva_operador(diretriz),
            ]
        )
    escopo = {
        "etapa": alvo.id,
        "titulo": alvo.titulo,
        "dependencias": list(alvo.dependencias),
        "alvos_permitidos": list(alvo.alvos),
        "criterios_aceite": _criterios_da_etapa(alvo.bloco),
        "volta": volta,
    }
    partes.extend(
        [
            "",
            "[ESCOPO DA ETAPA]",
            cercar_dados_nao_confiaveis(
                json.dumps(escopo, ensure_ascii=False, indent=2, default=str)
            ),
        ]
    )
    if erros_anteriores or fis_anteriores:
        historico = {
            "volta_anterior": max(1, int(volta) - 1),
            "erros": [sanitizar_texto_airlock(str(item)) for item in erros_anteriores],
            "fis": [str(item) for item in fis_anteriores],
        }
        partes.extend(
            [
                "",
                "[ERROS E FIS DA VOLTA ANTERIOR]",
                cercar_dados_nao_confiaveis(
                    json.dumps(historico, ensure_ascii=False, indent=2, default=str)
                ),
            ]
        )
    return "\n".join(partes).rstrip() + "\n"


def _interpretar_retorno_implementador(valor: Any) -> tuple[bool, str]:
    if valor is None:
        return True, ""
    if isinstance(valor, bool):
        return valor, "" if valor else "implementador reprovou a execução"
    if isinstance(valor, str):
        return True, valor
    if isinstance(valor, Mapping):
        if valor.get("ok") is False:
            return False, str(
                valor.get("erro") or valor.get("motivo") or valor.get("status") or "falha"
            )
        texto = valor.get("stdout") or valor.get("texto") or valor.get("saida") or ""
        return True, str(texto)
    ok = getattr(valor, "ok", True)
    if not ok:
        return False, str(
            getattr(valor, "erro", None)
            or getattr(valor, "status", "")
            or "falha no implementador"
        )
    return True, str(getattr(valor, "stdout", "") or "")


def _despachar_implementador_volta(
    raiz: Path,
    ciclo: Union[int, str],
    cfg: ConfigProjeto,
    alvo: EtapaPlano,
    prompt: str,
    *,
    volta: int,
    implementador: Optional[Callable[..., Any]],
    erros_anteriores: Sequence[str],
    fis_anteriores: Sequence[str],
    caminho_diretriz: Optional[Union[str, Path]],
) -> tuple[bool, str]:
    if implementador is not None:
        try:
            bruto = implementador(
                prompt,
                fase="execucao:implementador",
                prompt_path=PROMPT_IMPLEMENTADOR,
                projeto=raiz,
                ciclo=_nome_ciclo(ciclo),
                etapa=alvo.id,
                volta=volta,
                alvos=list(alvo.alvos),
                erros_anteriores=list(erros_anteriores),
                fis_anteriores=list(fis_anteriores),
                caminho_diretriz=caminho_diretriz,
            )
        except Exception as exc:  # noqa: BLE001
            return False, f"{type(exc).__name__}: {exc}"
        return _interpretar_retorno_implementador(bruto)
    resultado = executar_agente_cli(
        prompt=prompt,
        projeto=raiz,
        config=cfg,
        ciclo=_nome_ciclo(ciclo),
        etapa=alvo.id,
        volta=volta,
        slug="implementador",
    )
    if not getattr(resultado, "ok", False):
        return False, str(
            getattr(resultado, "erro", None)
            or getattr(resultado, "status", "falha no agente")
        )
    return True, str(getattr(resultado, "stdout", "") or "")


def _acionar_circuit_breaker_etapa(
    raiz: Path,
    ciclo: Union[int, str],
    ultimo: ResultadoExecucaoEtapa,
    *,
    etapa_id: str,
    plano: Optional[Path],
    indice_etapa: int,
    voltas: int,
    entrada: Optional[Callable[[], str]],
) -> ResultadoExecucaoEtapa:
    erros = list(ultimo.erros)
    fis = list(ultimo.fis)
    pergunta = (
        f"Circuit Breaker — etapa {etapa_id} bloqueada/ciclo {_nome_ciclo(ciclo)}. "
        f"Voltas: {voltas}.\n"
        "Erros: "
        + ("; ".join(erros) if erros else "nenhum")
        + "\nFIS: "
        + (", ".join(fis) if fis else "nenhum")
        + "\nEscolha [A] aceitar, [B] justificar, [C] ajustar bloco, "
        "[D] pausar ou [F] falso positivo: "
    )
    cb = executar_circuit_breaker(
        raiz,
        ciclo,
        pergunta,
        etapa=etapa_id,
        caminho_plano=plano,
        indice_etapa=indice_etapa,
        entrada=entrada,
    )
    mapa_status = {
        "A": "CONTINUAR_POR_CIRCUIT_BREAKER",
        "B": "CONTINUAR_COM_JUSTIFICATIVA",
        "C": "BLOCO_ATUALIZADO",
        "D": "PAUSADO",
        "F": "FALSO_POSITIVO_DISPENSADO",
    }
    status = (
        mapa_status.get(cb.decisao, "CIRCUIT_BREAKER_INVALIDO")
        if cb.ok
        else "CIRCUIT_BREAKER_INVALIDO"
    )
    ok_final = bool(cb.ok and cb.decisao != "D")
    if cb.decisao == "D" and cb.justificativa:
        erros.append(f"circuit breaker pausou: {cb.justificativa}")
    fis.extend(cb.fis or ())
    return replace(
        ultimo,
        ok=ok_final,
        status=status,
        codigo=cb.codigo if cb.ok else CODIGO_BLOQUEIO,
        erros=tuple(dict.fromkeys(erros)),
        fis=tuple(dict.fromkeys(fis)),
        voltas=voltas,
        circuit_breaker=cb.to_dict(),
    )


def _garantir_baseline_petreas(raiz: Path, ciclo: Union[int, str]) -> None:
    if caminho_snapshot_petreas(raiz, ciclo).exists() or caminho_cadeia_petreas(
        raiz, ciclo
    ).exists():
        return
    try:
        aplicar_guarda_petreas(raiz, ciclo)
    except Exception:  # noqa: BLE001
        pass


_STATUS_ETAPA_NAO_RETENTAVEIS = {
    "TRAVA_CONCORRENTE",
    "BLOQUEADO_CONFIG",
    "PRE_REQUISITOS_BLOQUEADOS",
    "SEM_ETAPAS_PENDENTES",
    "PACK_INVALIDO",
    "CERIMONIA_INVALIDA",
    "SIMULADO",
    "APROVADA_SEM_COMMIT",
    "SEM_ALTERACOES_NOS_ALVOS",
}


def _executar_etapa_voltas(
    projeto: Union[str, Path] = ".",
    ciclo: Union[int, str] = "01",
    etapa: Optional[str] = None,
    *,
    config: Optional[ConfigProjeto] = None,
    pack: Optional[PackCarregado] = None,
    pack_nome: Optional[str] = None,
    caminho_plano: Optional[Union[str, Path]] = None,
    caminho_gate: Optional[Union[str, Path]] = None,
    caminho_diretriz: Optional[Union[str, Path]] = None,
    verificador: Optional[Callable[[Mapping[str, Any]], Any]] = None,
    resumo: str = "",
    comandos: str = "",
    repetir: Optional[int] = None,
    cerimonia: Optional[str] = None,
    commit: bool = True,
    dry_run: bool = False,
    reconciliar: bool = True,
    timeout_s: Optional[float] = None,
    despachar_implementador: bool = False,
    max_voltas: int = 1,
    implementador: Optional[Callable[..., Any]] = None,
    entrada_circuit_breaker: Optional[Callable[[], str]] = None,
) -> ResultadoExecucaoEtapa:
    if not despachar_implementador:
        return _executar_etapa_unica(
            projeto=projeto,
            ciclo=ciclo,
            etapa=etapa,
            config=config,
            pack=pack,
            pack_nome=pack_nome,
            caminho_plano=caminho_plano,
            caminho_gate=caminho_gate,
            caminho_diretriz=caminho_diretriz,
            verificador=verificador,
            resumo=resumo,
            comandos=comandos,
            repetir=repetir,
            cerimonia=cerimonia,
            commit=commit,
            dry_run=dry_run,
            reconciliar=reconciliar,
            timeout_s=timeout_s,
            entrada_circuit_breaker=entrada_circuit_breaker,
        )
    raiz = Path(projeto).resolve()
    ciclo_txt = _nome_ciclo(ciclo)
    cfg = config if config is not None else carregar_config(raiz)
    contexto = _contexto_etapa_prompt(raiz, ciclo, etapa, caminho_plano)
    if contexto is None:
        return _executar_etapa_unica(
            projeto=projeto,
            ciclo=ciclo,
            etapa=etapa,
            config=cfg,
            pack=pack,
            pack_nome=pack_nome,
            caminho_plano=caminho_plano,
            caminho_gate=caminho_gate,
            caminho_diretriz=caminho_diretriz,
            verificador=verificador,
            resumo=resumo,
            comandos=comandos,
            repetir=repetir,
            cerimonia=cerimonia,
            commit=commit,
            dry_run=dry_run,
            reconciliar=reconciliar,
            timeout_s=timeout_s,
            entrada_circuit_breaker=entrada_circuit_breaker,
        )
    alvo, indice, plano = contexto
    _garantir_baseline_petreas(raiz, ciclo)
    total_voltas = max(1, int(max_voltas or 1))
    erros_anteriores: list[str] = []
    fis_anteriores: list[str] = []
    ultimo: Optional[ResultadoExecucaoEtapa] = None
    voltas_executadas = 0
    for numero_volta in range(1, total_voltas + 1):
        voltas_executadas = numero_volta
        prompt = _montar_prompt_implementador(
            raiz,
            alvo,
            caminho_diretriz=caminho_diretriz,
            volta=numero_volta,
            erros_anteriores=erros_anteriores,
            fis_anteriores=fis_anteriores,
        )
        ok_desp, detalhe = _despachar_implementador_volta(
            raiz,
            ciclo,
            cfg,
            alvo,
            prompt,
            volta=numero_volta,
            implementador=implementador,
            erros_anteriores=erros_anteriores,
            fis_anteriores=fis_anteriores,
            caminho_diretriz=caminho_diretriz,
        )
        if not ok_desp:
            erros_anteriores.append(
                f"implementador falhou na volta {numero_volta}: {detalhe}"
            )
            fis_anteriores.append(
                _fis_id(f"implementador:{alvo.id}:{numero_volta}:{detalhe[:80]}")
            )
            ultimo = ResultadoExecucaoEtapa(
                ok=False,
                status="IMPLEMENTADOR_FALHOU",
                codigo=CODIGO_BLOQUEIO,
                ciclo=ciclo_txt,
                etapa=alvo.id,
                titulo=alvo.titulo,
                plano_path=plano,
                erros=tuple(dict.fromkeys(erros_anteriores)),
                fis=tuple(dict.fromkeys(fis_anteriores)),
                voltas=numero_volta,
                timestamp_iso_local=timestamp_iso_local(),
            )
            continue
        resultado = _executar_etapa_unica(
            projeto=projeto,
            ciclo=ciclo,
            etapa=alvo.id,
            config=cfg,
            pack=pack,
            pack_nome=pack_nome,
            caminho_plano=caminho_plano,
            caminho_gate=caminho_gate,
            caminho_diretriz=caminho_diretriz,
            verificador=verificador,
            resumo=resumo,
            comandos=comandos,
            repetir=repetir,
            cerimonia=cerimonia,
            commit=commit,
            dry_run=dry_run,
            reconciliar=reconciliar,
            timeout_s=timeout_s,
            entrada_circuit_breaker=entrada_circuit_breaker,
            volta=numero_volta,
        )
        ultimo = replace(resultado, voltas=numero_volta)
        if resultado.ok and resultado.etapa_concluida:
            return replace(resultado, voltas=numero_volta)
        if (
            resultado.status in _STATUS_ETAPA_NAO_RETENTAVEIS
            or resultado.status.startswith("COMMIT_")
        ):
            return replace(resultado, voltas=numero_volta)
        if resultado.estagnacao and resultado.estagnacao.get("estagnado"):
            break
        erros_anteriores = list(resultado.erros)
        fis_anteriores = list(resultado.fis)
    assert ultimo is not None
    return _acionar_circuit_breaker_etapa(
        raiz,
        ciclo,
        ultimo,
        etapa_id=alvo.id,
        plano=plano,
        indice_etapa=indice,
        voltas=voltas_executadas,
        entrada=entrada_circuit_breaker,
    )


def executar_etapa(
    projeto: Union[str, Path] = ".",
    ciclo: Union[int, str] = "01",
    etapa: Optional[str] = None,
    *,
    config: Optional[ConfigProjeto] = None,
    pack: Optional[PackCarregado] = None,
    pack_nome: Optional[str] = None,
    caminho_plano: Optional[Union[str, Path]] = None,
    caminho_gate: Optional[Union[str, Path]] = None,
    caminho_diretriz: Optional[Union[str, Path]] = None,
    verificador: Optional[Callable[[Mapping[str, Any]], Any]] = None,
    resumo: str = "",
    comandos: str = "",
    repetir: Optional[int] = None,
    cerimonia: Optional[str] = None,
    commit: bool = True,
    dry_run: bool = False,
    reconciliar: bool = True,
    timeout_s: Optional[float] = None,
    volta: int = 1,
    entrada_circuit_breaker: Optional[Callable[[], str]] = None,
    despachar_implementador: bool = False,
    max_voltas: int = 1,
    implementador: Optional[Callable[..., Any]] = None,
    continuar: bool = False,
) -> ResultadoExecucaoEtapa:
    """Executa etapa; por padrão mantém o fluxo histórico sobre o disco."""
    opcoes: dict[str, Any] = dict(
        config=config,
        pack=pack,
        pack_nome=pack_nome,
        caminho_plano=caminho_plano,
        caminho_gate=caminho_gate,
        caminho_diretriz=caminho_diretriz,
        verificador=verificador,
        resumo=resumo,
        comandos=comandos,
        repetir=repetir,
        cerimonia=cerimonia,
        commit=commit,
        dry_run=dry_run,
        reconciliar=reconciliar,
        timeout_s=timeout_s,
        entrada_circuit_breaker=entrada_circuit_breaker,
        despachar_implementador=despachar_implementador,
        max_voltas=max_voltas,
        implementador=implementador,
    )
    if not continuar:
        resultado = _executar_etapa_voltas(
            projeto=projeto, ciclo=ciclo, etapa=etapa, **opcoes
        )
        feitas = (
            (resultado.etapa,)
            if resultado.etapa_concluida and resultado.etapa
            else ()
        )
        return replace(resultado, etapas_executadas=feitas)
    feitas: list[str] = []
    ultimo: Optional[ResultadoExecucaoEtapa] = None
    etapa_atual = etapa
    for _ in range(1000):
        resultado = _executar_etapa_voltas(
            projeto=projeto,
            ciclo=ciclo,
            etapa=etapa_atual,
            **opcoes,
        )
        etapa_atual = None
        if resultado.status == "SEM_ETAPAS_PENDENTES":
            if ultimo is not None:
                return replace(ultimo, etapas_executadas=tuple(feitas))
            return replace(resultado, etapas_executadas=tuple(feitas))
        if resultado.etapa_concluida and resultado.etapa:
            feitas.append(resultado.etapa)
        ultimo = resultado
        if not resultado.ok or not resultado.etapa_concluida:
            return replace(resultado, etapas_executadas=tuple(feitas))
    return replace(
        ultimo or resultado, etapas_executadas=tuple(feitas)
    )


def executar(
    projeto: Union[str, Path] = ".",
    ciclo: Union[int, str] = "01",
    etapa: Optional[str] = None,
    **opcoes: Any,
) -> ResultadoExecucaoEtapa:
    return executar_etapa(projeto, ciclo, etapa, **opcoes)


def criar_parser_executar() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="bora executar")
    parser.add_argument("--projeto", default=".")
    parser.add_argument("--ciclo", default="01")
    parser.add_argument("--etapa", default=None)
    parser.add_argument("--plano", default=None)
    parser.add_argument("--pack", default=None)
    parser.add_argument("--cerimonia", choices=list(CERIMONIAS_VALIDAS), default=None)
    parser.add_argument("--repetir", type=int, default=None)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--sem-commit", action="store_true")
    parser.add_argument("--sem-reconciliar", action="store_true")
    parser.add_argument("--max-voltas", type=int, default=3)
    parser.add_argument(
        "--apenas-verificar",
        "--sem-agente",
        dest="apenas_verificar",
        action="store_true",
    )
    parser.add_argument("--continuar", action="store_true")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = criar_parser_executar()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else CODIGO_USO
    cfg = carregar_config(args.projeto)
    despachar = bool(str(cfg.dominio.agente_cli or "").strip()) and not bool(
        getattr(args, "apenas_verificar", False)
    )
    resultado = executar_etapa(
        projeto=args.projeto,
        ciclo=args.ciclo,
        etapa=args.etapa,
        caminho_plano=args.plano,
        pack_nome=args.pack,
        cerimonia=args.cerimonia,
        repetir=args.repetir,
        dry_run=bool(args.dry_run),
        commit=not args.sem_commit,
        reconciliar=not args.sem_reconciliar,
        despachar_implementador=despachar,
        max_voltas=int(getattr(args, "max_voltas", 3) or 3),
        continuar=bool(getattr(args, "continuar", False)),
    )
    sys.stdout.write(f"{resultado.status} (codigo {resultado.codigo})\n")
    for erro in resultado.erros:
        sys.stdout.write(f"- {sanitizar_texto_airlock(erro)}\n")
    return resultado.codigo


circuit_breaker = aplicar_circuit_breaker
validar_prerequisitos = validar_pre_requisitos
reconciliar_plano_commits = reconcilia_plano_e_commits
executar_fase_4 = executar_etapa


if __name__ == "__main__":
    sys.exit(main())
