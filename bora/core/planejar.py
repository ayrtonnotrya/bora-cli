"""Fase 3: planejamento 3A->3B->3C, cerimônia adaptativa e importação híbrida."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Mapping, Optional, Sequence, Union

from . import packs as _mod_packs
from .airlock import ErroAirlockResidual, sanitizar_texto_airlock, verificar_residual_airlock
from .caminhos import (
    NORMATIVA_PATH,
    escrever_texto_atomico,
    timestamp_iso_local,
)
from .config import ConfigProjeto, carregar_config
from .normatizar import (
    ItemDelta,
    ResultadoElo,
    aplicar_delta_normativo,
    parse_delta_normativo,
    validar_consistencia_deliberacao,
    validar_elo_1_pauta_decreto,
    validar_elo_2_decreto_normativa,
)
from .petreas import (
    CODIGO_BLOQUEIO_PETREA,
    aplicar_guarda_petreas,
    capturar_baseline_sem_trava,
    caminho_cadeia_petreas,
    caminho_snapshot_petreas,
    parse_blocos_normativa,
    travar_petreas,
)
from .runner import (
    cercar_dados_nao_confiaveis,
    cercar_diretiva_operador,
    executar_agente_cli,
)
from .validar_plano import (
    ContextoPlanejamento,
    ResultadoRecorte,
    ResultadoValidacaoPlano,
    montar_contexto_planejamento,
    recortar_contexto_para_esqueleto,
    validar_plano_completo,
)

SCHEMA_VERSION = 1
ORIGEM_PLANEJAR = "bora.core.planejar:planejar"
ORIGEM_HIBRIDO = "bora.core.planejar:importar_hibrido"
CODIGO_USO = 1
CODIGO_BLOQUEIO = 2

CERIMONIAS_VALIDAS = _mod_packs.CERIMONIAS_VALIDAS
PackCarregado = _mod_packs.PackCarregado
carregar_pack = _mod_packs.carregar_pack

REVISORES_POR_CERIMONIA = {"rapido": 0, "enxuto": 1, "completo": 3}
LIMITE_ETAPAS_RAPIDO = 2
LIMITE_ARQUIVOS_ETAPA_PADRAO = 6

PROMPTS_DIR = Path(__file__).resolve().parent / "prompts"
PROMPT_ESQUELETO = PROMPTS_DIR / "planejamento" / "01a-esqueleto.md"
PROMPT_PLANEJADOR = PROMPTS_DIR / "planejamento" / "01-planejador.md"
PROMPT_REVISOR = PROMPTS_DIR / "planejamento" / "02-revisor.md"
PROMPT_CONSOLIDADOR_PLN = PROMPTS_DIR / "planejamento" / "03-consolidador-pln.md"
PROMPT_JUIZ_GATE = PROMPTS_DIR / "planejamento" / "04-juiz-gate.md"
PROMPT_HIBRIDO_DELIBERACAO = PROMPTS_DIR / "hibrido" / "01-abertura-e-deliberacao.md"
PROMPT_HIBRIDO_DELTA = PROMPTS_DIR / "hibrido" / "02-gerar-delta-normativo.md"
PROMPT_HIBRIDO_PLANO = PROMPTS_DIR / "hibrido" / "03-gerar-plano-execucao.md"

_RE_ESCALAR = re.compile(
    r"ESCALAR_DECISOR\s*[:\-—]?\s*\[([RD])\]", re.IGNORECASE
)
_RE_ESCALAR_LINHA = re.compile(r"ESCALAR_DECISOR[^\n]*", re.IGNORECASE)
_RE_HEADING_ETAPA = re.compile(
    r"^###\s+(ETP-[A-Za-z0-9_-]+|[A-Z]{3}-\d{3})\b[^\n]*$", re.MULTILINE
)
_RE_BACKTICK = re.compile(r"`([^`\n]+)`")
_RE_STATUS_GATE_BLOQUEADO = re.compile(
    r"(?:STATUS_GATE|GATE)\s*:\s*(?:BLOQUEADO|REPROVADO|REJEITADO)",
    re.IGNORECASE,
)
_RE_GATE_REPROVADO = re.compile(r"\bREPROVADO\b|\bBLOQUEAR_GATE\b", re.IGNORECASE)
_RE_HEADING_DOS = re.compile(r"^###\s+(DOS-\d{3})\b[^\n]*$", re.MULTILINE)
_RE_RESOLUCAO_DOS = re.compile(
    r"^\s*-\s*(?:\*\*)?Resolução:(?:\*\*)?\s*([A-ZÇÃ]+)\b",
    re.MULTILINE | re.IGNORECASE,
)
_RE_SECAO_4_PLANO = re.compile(
    r"^##\s*4(?:\b|[.\-:])[^\n]*\n(.*?)(?=^##\s+|\Z)",
    re.MULTILINE | re.DOTALL,
)


def _nome_ciclo(ciclo: Union[int, str]) -> str:
    if isinstance(ciclo, int):
        return f"{ciclo:02d}"
    return str(ciclo)


def _sha256_texto(texto: str) -> str:
    return hashlib.sha256(texto.encode("utf-8")).hexdigest()


def _fis_id(regra: str, alvo: str) -> str:
    return f"FIS-{int(_sha256_texto(f'{regra}|{alvo}')[:8], 16) % 1000:03d}"


def _ler_prompt(caminho: Path, fallback: str = "") -> str:
    try:
        if caminho.is_file():
            return caminho.read_text(encoding="utf-8", errors="replace")
    except OSError:
        pass
    return fallback or f"# PROTOCOLO ESTÁTICO — {caminho.stem}\n"


def _extrair_saida(resultado: Any) -> str:
    if resultado is None:
        return ""
    if isinstance(resultado, str):
        return resultado
    if hasattr(resultado, "stdout"):
        return str(getattr(resultado, "stdout") or "")
    if isinstance(resultado, Mapping):
        return str(
            resultado.get("stdout")
            or resultado.get("texto")
            or resultado.get("saida")
            or ""
        )
    if hasattr(resultado, "texto"):
        return str(getattr(resultado, "texto") or "")
    return str(resultado)


def _executor_padrao(
    prompt: str,
    *,
    fase: str,
    prompt_path: Optional[Path] = None,
    projeto: Union[str, Path] = ".",
    ciclo: Union[int, str] = "01",
    **_: Any,
) -> str:
    resultado = executar_agente_cli(
        prompt=prompt,
        projeto=projeto,
        ciclo=ciclo,
        etapa=fase,
        volta=1,
    )
    if not getattr(resultado, "ok", False):
        raise RuntimeError(
            f"agente CLI falhou na fase {fase}: {getattr(resultado, 'status', 'ERRO')}"
        )
    return _extrair_saida(resultado)


@dataclass(frozen=True)
class EscalarDecisor:
    tipo: str
    trecho: str = ""
    motivo: str = ""
    fase: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "tipo": self.tipo,
            "trecho": self.trecho,
            "motivo": self.motivo,
            "fase": self.fase,
        }


@dataclass(frozen=True)
class ResultadoContagemAtomicidade:
    etapas: tuple[str, ...]
    arquivos_por_etapa: Mapping[str, tuple[str, ...]]
    extensoes_producao: tuple[str, ...]
    diretorios_producao: tuple[str, ...]
    max_arquivos_por_etapa: int = LIMITE_ARQUIVOS_ETAPA_PADRAO

    @property
    def total_arquivos(self) -> int:
        return sum(len(itens) for itens in self.arquivos_por_etapa.values())

    @property
    def excede_limite_por_etapa(self) -> bool:
        return any(
            len(itens) > self.max_arquivos_por_etapa
            for itens in self.arquivos_por_etapa.values()
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "etapas": list(self.etapas),
            "quantidade_etapas": len(self.etapas),
            "arquivos_por_etapa": {
                chave: list(valor) for chave, valor in self.arquivos_por_etapa.items()
            },
            "total_arquivos": self.total_arquivos,
            "extensoes_producao": list(self.extensoes_producao),
            "diretorios_producao": list(self.diretorios_producao),
            "max_arquivos_por_etapa": self.max_arquivos_por_etapa,
            "excede_limite_por_etapa": self.excede_limite_por_etapa,
        }


@dataclass(frozen=True)
class ResultadoPreGate:
    ok: bool
    bloqueado: bool
    codigo: int
    cerimonia: str
    recomendacao: str = ""
    motivos: tuple[str, ...] = ()
    contagem: Optional[ResultadoContagemAtomicidade] = None
    status: str = "APROVADO"

    def __bool__(self) -> bool:
        return self.ok

    def __int__(self) -> int:
        return self.codigo

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "bloqueado": self.bloqueado,
            "codigo": self.codigo,
            "cerimonia": self.cerimonia,
            "recomendacao": self.recomendacao,
            "motivos": list(self.motivos),
            "contagem": self.contagem.to_dict() if self.contagem else None,
            "status": self.status,
        }


@dataclass(frozen=True)
class ResultadoPlanejamento:
    ok: bool
    codigo: int
    status: str
    texto: str = ""
    esqueleto: str = ""
    revisoes: tuple[str, ...] = ()
    parecer_gate: str = ""
    modo: str = "pipeline"
    cerimonia: str = "enxuto"
    escalar: Optional[EscalarDecisor] = None
    pre_gate: Optional[ResultadoPreGate] = None
    elo3: Optional[ResultadoValidacaoPlano] = None
    recorte: Optional[ResultadoRecorte] = None
    caminho_plano: Optional[Path] = None
    plano_anterior_preservado: Optional[Path] = None
    erros: tuple[str, ...] = ()
    avisos: tuple[str, ...] = ()
    fis: tuple[str, ...] = ()
    timestamp_iso_local: str = ""

    def __bool__(self) -> bool:
        return self.ok

    def __int__(self) -> int:
        return self.codigo

    @property
    def aguardando_decisor(self) -> bool:
        return self.escalar is not None

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "origem": ORIGEM_PLANEJAR,
            "ok": self.ok,
            "codigo": self.codigo,
            "status": self.status,
            "modo": self.modo,
            "cerimonia": self.cerimonia,
            "escalar": self.escalar.to_dict() if self.escalar else None,
            "pre_gate": self.pre_gate.to_dict() if self.pre_gate else None,
            "elo3": self.elo3.to_dict() if self.elo3 else None,
            "caminho_plano": str(self.caminho_plano) if self.caminho_plano else None,
            "plano_anterior_preservado": (
                str(self.plano_anterior_preservado)
                if self.plano_anterior_preservado
                else None
            ),
            "erros": list(self.erros),
            "avisos": list(self.avisos),
            "fis": list(self.fis),
            "timestamp_iso_local": self.timestamp_iso_local,
        }


@dataclass(frozen=True)
class ResultadoImportacaoHibrida:
    ok: bool
    codigo: int
    status: str
    deliberacao: str = ""
    delta: str = ""
    plano: str = ""
    normativa: str = ""
    gate: str = ""
    prompt_ordem: tuple[str, ...] = ()
    caminho_deliberacao: Optional[Path] = None
    caminho_delta: Optional[Path] = None
    caminho_plano: Optional[Path] = None
    caminho_normativa: Optional[Path] = None
    caminho_gate: Optional[Path] = None
    elo1: Optional[ResultadoElo] = None
    elo2: Optional[ResultadoElo] = None
    elo3: Optional[ResultadoValidacaoPlano] = None
    guarda_petreas: Any = None
    autoaprovacao_operador: bool = False
    rolled_back: bool = False
    erros: tuple[str, ...] = ()
    fis: tuple[str, ...] = ()
    avisos: tuple[str, ...] = ()
    timestamp_iso_local: str = ""

    def __bool__(self) -> bool:
        return self.ok

    def __int__(self) -> int:
        return self.codigo

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "origem": ORIGEM_HIBRIDO,
            "ok": self.ok,
            "codigo": self.codigo,
            "status": self.status,
            "prompt_ordem": list(self.prompt_ordem),
            "caminho_deliberacao": (
                str(self.caminho_deliberacao) if self.caminho_deliberacao else None
            ),
            "caminho_delta": str(self.caminho_delta) if self.caminho_delta else None,
            "caminho_plano": str(self.caminho_plano) if self.caminho_plano else None,
            "caminho_normativa": (
                str(self.caminho_normativa) if self.caminho_normativa else None
            ),
            "caminho_gate": str(self.caminho_gate) if self.caminho_gate else None,
            "elo1": self.elo1.to_dict() if self.elo1 else None,
            "elo2": self.elo2.to_dict() if self.elo2 else None,
            "elo3": self.elo3.to_dict() if self.elo3 else None,
            "autoaprovacao_operador": self.autoaprovacao_operador,
            "rolled_back": self.rolled_back,
            "erros": list(self.erros),
            "fis": list(self.fis),
            "avisos": list(self.avisos),
            "timestamp_iso_local": self.timestamp_iso_local,
        }


def resolver_revisores(cerimonia: str) -> int:
    """Retorna o número de revisores conforme a cerimônia."""
    normalizada = str(cerimonia or "enxuto").strip().lower()
    if normalizada not in CERIMONIAS_VALIDAS:
        raise ValueError(f"cerimônia inválida: {cerimonia}")
    return REVISORES_POR_CERIMONIA[normalizada]


def _path_producao(caminho: str, pack: Optional[PackCarregado]) -> bool:
    bruto = str(caminho or "").strip().strip("`")
    if not bruto or "://" in bruto or " " in bruto:
        return False
    while bruto.startswith("./"):
        bruto = bruto[2:]
    if not bruto or bruto.startswith("."):
        return False
    extensoes = tuple(
        str(item).lower()
        for item in (getattr(pack, "extensoes_producao", ()) or ())
    )
    diretorios = tuple(
        str(item).strip("/").lower()
        for item in (getattr(pack, "diretorios_producao", ()) or ())
    )
    caminho_email = bruto.lower()
    if extensoes:
        if any(caminho_email.endswith(ext) for ext in extensoes):
            return True
    if diretorios:
        partes = caminho_email.split("/")
        if any(parte in diretorios for parte in partes):
            return True
        if any(caminho_email.startswith(diretorio + "/") for diretorio in diretorios):
            return True
    if not extensoes and not diretorios:
        return "/" in bruto or "." in Path(bruto).name
    return False


def contar_atomicidade(
    plano_texto: str,
    pack: Optional[PackCarregado] = None,
    *,
    max_arquivos_por_etapa: int = LIMITE_ARQUIVOS_ETAPA_PADRAO,
) -> ResultadoContagemAtomicidade:
    """Conta arquivos de produção por etapa usando extensões/diretórios do pack."""
    texto = "" if plano_texto is None else str(plano_texto)
    matches = list(_RE_HEADING_ETAPA.finditer(texto))
    etapas: list[str] = []
    arquivos_por_etapa: dict[str, tuple[str, ...]] = {}
    for indice, match in enumerate(matches):
        identificador = match.group(1)
        if identificador.startswith("DOS-"):
            continue
        inicio = match.start()
        proximo_heading = re.search(
            r"^#{1,3}\s+", texto[match.end() :], re.MULTILINE
        )
        fim = (
            match.end() + proximo_heading.start()
            if proximo_heading
            else len(texto)
        )
        bloco = texto[inicio:fim]
        alvos_match = re.search(
            r"Alvos e Wiring Real:\**\s*(.+?)(?=\n-\s*\*\*|\Z)",
            bloco,
            re.IGNORECASE | re.DOTALL,
        )
        fonte = alvos_match.group(1) if alvos_match else bloco
        caminhos: list[str] = []
        for bruto in _RE_BACKTICK.findall(fonte):
            candidato = bruto.strip()
            if _path_producao(candidato, pack) and candidato not in caminhos:
                caminhos.append(candidato)
        if identificador not in etapas:
            etapas.append(identificador)
            arquivos_por_etapa[identificador] = tuple(caminhos)
    return ResultadoContagemAtomicidade(
        etapas=tuple(etapas),
        arquivos_por_etapa=arquivos_por_etapa,
        extensoes_producao=tuple(
            getattr(pack, "extensoes_producao", ()) or ()
        ),
        diretorios_producao=tuple(
            getattr(pack, "diretorios_producao", ()) or ()
        ),
        max_arquivos_por_etapa=int(max_arquivos_por_etapa),
    )


def avaliar_pre_gate_cerimonia(
    plano_texto: str,
    cerimonia: str,
    pack: Optional[PackCarregado] = None,
    *,
    normativa_texto: str = "",
    max_etapas_rapido: int = LIMITE_ETAPAS_RAPIDO,
    max_arquivos_por_etapa: int = LIMITE_ARQUIVOS_ETAPA_PADRAO,
) -> ResultadoPreGate:
    """Avalia o limiar seguro do modo ``rapido``; complexidade bloqueia."""
    normalizada = str(cerimonia or "enxuto").strip().lower()
    if normalizada not in CERIMONIAS_VALIDAS:
        raise ValueError(f"cerimônia inválida: {cerimonia}")
    contagem = contar_atomicidade(
        plano_texto, pack, max_arquivos_por_etapa=max_arquivos_por_etapa
    )
    if normalizada != "rapido":
        return ResultadoPreGate(
            ok=True,
            bloqueado=False,
            codigo=0,
            cerimonia=normalizada,
            recomendacao="",
            contagem=contagem,
        )
    motivos: list[str] = []
    toca_petrea = False
    if len(contagem.etapas) > max_etapas_rapido:
        motivos.append(
            f"rapido excede limite de atomicidade: {len(contagem.etapas)} "
            f"etapas > {max_etapas_rapido}"
        )
    if contagem.excede_limite_por_etapa:
        motivos.append(
            f"rapido excede limite de {max_arquivos_por_etapa} arquivos por etapa"
        )
    texto = "" if plano_texto is None else str(plano_texto)
    ids_petreas = {
        bloco.id
        for bloco in (parse_blocos_normativa(normativa_texto) if normativa_texto else [])
        if bloco.petrea
    }
    for identificador in sorted(ids_petreas):
        if re.search(rf"(?<![A-Za-z0-9-]){re.escape(identificador)}(?![A-Za-z0-9-])", texto):
            toca_petrea = True
            motivos.append(f"rapido não pode tocar Cláusula Pétrea {identificador}")
    if re.search(r"cláusula\s+pétrea|clausula\s+petrea", texto, re.IGNORECASE):
        toca_petrea = True
        if not any("Pétrea" in motivo for motivo in motivos):
            motivos.append("rapido não pode tocar Cláusula Pétrea")
    if not motivos:
        return ResultadoPreGate(
            ok=True,
            bloqueado=False,
            codigo=0,
            cerimonia=normalizada,
            contagem=contagem,
        )
    recomendacao = "completo" if toca_petrea else "enxuto"
    return ResultadoPreGate(
        ok=False,
        bloqueado=True,
        codigo=CODIGO_BLOQUEIO,
        cerimonia=normalizada,
        recomendacao=recomendacao,
        motivos=tuple(dict.fromkeys(motivos)),
        contagem=contagem,
        status="BLOQUEADO",
    )


def _dos_aprovados_deliberacao(texto: str) -> tuple[str, ...]:
    bruto = "" if texto is None else str(texto)
    aprovados: list[str] = []
    achados = list(_RE_HEADING_DOS.finditer(bruto))
    for indice, achado in enumerate(achados):
        inicio = achado.start()
        fim = achados[indice + 1].start() if indice + 1 < len(achados) else len(bruto)
        bloco = bruto[inicio:fim]
        casou = _RE_RESOLUCAO_DOS.search(bloco)
        if casou and casou.group(1).upper() == "APROVADA":
            aprovados.append(achado.group(1))
    if aprovados:
        return tuple(dict.fromkeys(aprovados))
    secao = _RE_SECAO_4_PLANO.search(bruto)
    if secao:
        return tuple(dict.fromkeys(re.findall(r"\bDOS-\d{3}\b", secao.group(1))))
    return ()


def _validar_entradas_planejamento(
    normativa_texto: str, deliberacao_texto: str, nome_ciclo: str
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    erros: list[str] = []
    fis: list[str] = []
    if not str(normativa_texto or "").strip():
        erros.append(
            "NORMATIVA ausente ou vazia em docs/NORMATIVA.md; "
            "execute `bora normatizar` antes de `bora planejar`."
        )
        fis.append(_fis_id("ENTRADA_PLANEJAMENTO_AUSENTE", "NORMATIVA"))
    if not str(deliberacao_texto or "").strip():
        erros.append(
            f"deliberação do ciclo {nome_ciclo} ausente ou vazia; "
            "execute a Fase 2 (`bora deliberar`) antes de `bora planejar`."
        )
        fis.append(
            _fis_id(
                "ENTRADA_PLANEJAMENTO_AUSENTE",
                f"deliberacao-ciclo-{nome_ciclo}",
            )
        )
    else:
        consistencia = validar_consistencia_deliberacao(deliberacao_texto)
        if not consistencia.ok:
            erros.append(
                "deliberação inválida: " + "; ".join(consistencia.erros)
            )
            fis.extend(consistencia.fis)
        elif not _dos_aprovados_deliberacao(deliberacao_texto):
            erros.append(
                f"deliberação do ciclo {nome_ciclo} sem escopo aprovado "
                "(nenhum DOS-xxx aprovado); planejamento não pode inventar escopo."
            )
            fis.append(_fis_id("SEM_ESCOPO_APROVADO", f"ciclo-{nome_ciclo}"))
    return tuple(erros), tuple(dict.fromkeys(fis))


def detectar_escalar_decisor(
    texto: str, *, fase: str = ""
) -> Optional[EscalarDecisor]:
    """Detecta ``ESCALAR_DECISOR`` com decisão ``[R]`` ou ``[D]``."""
    bruto = "" if texto is None else str(texto)
    casou = _RE_ESCALAR.search(bruto)
    if not casou:
        return None
    linha = _RE_ESCALAR_LINHA.search(bruto)
    trecho = linha.group(0).strip() if linha else casou.group(0).strip()
    motivo = _RE_ESCALAR_LINHA.sub("", trecho).strip(" :—-")
    motivo = re.sub(r"^ESCALAR_DECISOR\s*[:\-—]?\s*", "", trecho, flags=re.IGNORECASE)
    motivo = re.sub(r"^\[[RD]\]\s*", "", motivo).strip(" :—-")
    return EscalarDecisor(
        tipo=casou.group(1).upper(),
        trecho=trecho,
        motivo=motivo,
        fase=fase,
    )


def _diretorio_arquivo_padrao(
    caminho_plano: Path, projeto: Optional[Union[str, Path]]
) -> Path:
    if projeto is not None:
        return Path(projeto) / "docs" / "auditoria" / "_arquivo"
    return caminho_plano.parent / "_arquivo"


def preservar_plano_anterior(
    caminho_plano: Union[str, Path],
    *,
    diretorio_arquivo: Optional[Union[str, Path]] = None,
    projeto: Optional[Union[str, Path]] = None,
    ciclo: Union[int, str] = "01",
    destino: Optional[Union[str, Path]] = None,
) -> Optional[Path]:
    """Preserva o plano anterior antes de regenerar, sem apagar histórico."""
    origem = Path(caminho_plano)
    if not origem.is_file():
        return None
    if destino is not None:
        alvo = Path(destino)
    else:
        base = (
            Path(diretorio_arquivo)
            if diretorio_arquivo is not None
            else _diretorio_arquivo_padrao(origem, projeto)
        )
        carimbo = datetime.now().strftime("%Y%m%dT%H%M%S%f")
        alvo = base / (
            f"plano-implementacao-ciclo-{_nome_ciclo(ciclo)}-anterior-{carimbo}.md"
        )
    conteudo = origem.read_text(encoding="utf-8", errors="replace")
    escrever_texto_atomico(alvo, conteudo)
    return alvo


def _montar_prompt_fase(
    prompt_path: Path,
    *,
    diretriz_texto: str = "",
    dados: Sequence[tuple[str, str]] = (),
    fallback: str = "",
) -> str:
    estatico = _ler_prompt(prompt_path, fallback=fallback).rstrip()
    partes = [estatico]
    if diretriz_texto.strip():
        partes.extend(
            [
                "",
                "[DIRETIVA VINCULANTE DO OPERADOR]",
                cercar_diretiva_operador(diretriz_texto),
            ]
        )
    for rotulo, conteudo in dados:
        partes.extend(
            [
                "",
                f"[{rotulo}]",
                cercar_dados_nao_confiaveis(conteudo),
            ]
        )
    return "\n".join(partes).rstrip() + "\n"


def _chamar_prompt(
    executor: Callable[..., Any],
    prompt_path: Path,
    prompt: str,
    *,
    fase: str,
    projeto: Union[str, Path],
    ciclo: Union[int, str],
) -> str:
    resultado = executor(
        prompt,
        fase=fase,
        prompt_path=prompt_path,
        projeto=projeto,
        ciclo=ciclo,
    )
    return _extrair_saida(resultado)


def _resultado_escalar(
    escalar: EscalarDecisor,
    *,
    cerimonia: str,
    modo: str,
    recorte: Optional[ResultadoRecorte] = None,
    esqueleto: str = "",
    revisoes: Sequence[str] = (),
) -> ResultadoPlanejamento:
    return ResultadoPlanejamento(
        ok=False,
        codigo=0,
        status="ESCALAR_DECISOR",
        texto="",
        esqueleto=esqueleto,
        revisoes=tuple(revisoes),
        modo=modo,
        cerimonia=cerimonia,
        escalar=escalar,
        recorte=recorte,
        erros=(f"ESCALAR_DECISOR [{escalar.tipo}] {escalar.motivo}".strip(),),
        timestamp_iso_local=timestamp_iso_local(),
    )


def executar_pipeline_planejamento(
    contexto_recortado: str,
    *,
    pack: Optional[PackCarregado] = None,
    projeto: Union[str, Path] = ".",
    ciclo: Union[int, str] = "01",
    cerimonia: str = "enxuto",
    executar_prompt: Optional[Callable[..., Any]] = None,
    diretriz_texto: str = "",
    modo_monolitico: bool = False,
    plano_anterior_texto: str = "",
    normativa_texto: str = "",
    permitir_fallback: bool = True,
    recorte: Optional[ResultadoRecorte] = None,
    max_arquivos_por_etapa: int = LIMITE_ARQUIVOS_ETAPA_PADRAO,
) -> ResultadoPlanejamento:
    """Pipeline 3A->3B->3C com fallback monolítico e gate de cerimônia."""
    normalizada = str(cerimonia or "enxuto").strip().lower()
    if normalizada not in CERIMONIAS_VALIDAS:
        return ResultadoPlanejamento(
            ok=False,
            codigo=CODIGO_USO,
            status="ERRO_USO",
            cerimonia=normalizada,
            erros=(f"cerimônia inválida: {cerimonia}",),
            timestamp_iso_local=timestamp_iso_local(),
        )
    executor = executar_prompt or _executor_padrao
    revisores = resolver_revisores(normalizada)

    def _pre_gate(texto: str) -> ResultadoPreGate:
        return avaliar_pre_gate_cerimonia(
            texto,
            normalizada,
            pack,
            normativa_texto=normativa_texto,
            max_arquivos_por_etapa=max_arquivos_por_etapa,
        )

    def _monolitico(motivo: str = "") -> ResultadoPlanejamento:
        prompt = _montar_prompt_fase(
            PROMPT_PLANEJADOR,
            diretriz_texto=diretriz_texto,
            dados=[
                ("Contexto Priorizado (P1>P2>P3>P4)", contexto_recortado),
                (
                    "Plano Anterior (preservar apenas como referência)",
                    plano_anterior_texto or "(sem plano anterior)",
                ),
                ("Instrução de Fallback Monolítico", motivo or "fallback monolítico"),
            ],
            fallback="# PROTOCOLO ESTÁTICO — PLANEJADOR (FALLBACK MONOLÍTICO)\n",
        )
        texto = _chamar_prompt(
            executor,
            PROMPT_PLANEJADOR,
            prompt,
            fase="planejamento:monolitico",
            projeto=projeto,
            ciclo=ciclo,
        )
        escalar = detectar_escalar_decisor(texto, fase="monolitico")
        if escalar:
            return _resultado_escalar(
                escalar, cerimonia=normalizada, modo="monolitico", recorte=recorte
            )
        pre_gate = _pre_gate(texto)
        if pre_gate.bloqueado:
            return ResultadoPlanejamento(
                ok=False,
                codigo=CODIGO_BLOQUEIO,
                status="BLOQUEADO_PRE_GATE",
                texto=texto,
                modo="monolitico",
                cerimonia=normalizada,
                pre_gate=pre_gate,
                recorte=recorte,
                erros=pre_gate.motivos,
                fis=tuple(
                    _fis_id("PRE_GATE_RAPIDO", motivo)
                    for motivo in pre_gate.motivos
                ),
                timestamp_iso_local=timestamp_iso_local(),
            )
        return ResultadoPlanejamento(
            ok=True,
            codigo=0,
            status="CONCLUIDO",
            texto=texto,
            modo="monolitico",
            cerimonia=normalizada,
            parecer_gate="",
            pre_gate=pre_gate,
            recorte=recorte,
            timestamp_iso_local=timestamp_iso_local(),
        )

    if modo_monolitico:
        return _monolitico()

    try:
        prompt_3a = _montar_prompt_fase(
            PROMPT_ESQUELETO,
            diretriz_texto=diretriz_texto,
            dados=[("Contexto Priorizado (P1>P2>P3>P4)", contexto_recortado)],
            fallback="# PROTOCOLO ESTÁTICO — ESQUELETO 3A\n",
        )
        esqueleto = _chamar_prompt(
            executor,
            PROMPT_ESQUELETO,
            prompt_3a,
            fase="planejamento:3A_esqueleto",
            projeto=projeto,
            ciclo=ciclo,
        )
        escalar = detectar_escalar_decisor(esqueleto, fase="3A")
        if escalar:
            return _resultado_escalar(
                escalar, cerimonia=normalizada, modo="pipeline", recorte=recorte
            )
        pre_gate_3a = _pre_gate(esqueleto)
        if pre_gate_3a.bloqueado:
            return ResultadoPlanejamento(
                ok=False,
                codigo=CODIGO_BLOQUEIO,
                status="BLOQUEADO_PRE_GATE",
                esqueleto=esqueleto,
                modo="pipeline",
                cerimonia=normalizada,
                pre_gate=pre_gate_3a,
                recorte=recorte,
                erros=pre_gate_3a.motivos,
                fis=tuple(
                    _fis_id("PRE_GATE_RAPIDO", motivo)
                    for motivo in pre_gate_3a.motivos
                ),
                timestamp_iso_local=timestamp_iso_local(),
            )
        prompt_3b = _montar_prompt_fase(
            PROMPT_PLANEJADOR,
            diretriz_texto=diretriz_texto,
            dados=[
                ("Contexto Priorizado (P1>P2>P3>P4)", contexto_recortado),
                ("Esqueleto 3A", esqueleto),
                (
                    "Plano Anterior (referência)",
                    plano_anterior_texto or "(sem plano anterior)",
                ),
            ],
            fallback="# PROTOCOLO ESTÁTICO — PLANEJADOR 3B\n",
        )
        plano_expandido = _chamar_prompt(
            executor,
            PROMPT_PLANEJADOR,
            prompt_3b,
            fase="planejamento:3B_planejador",
            projeto=projeto,
            ciclo=ciclo,
        )
        escalar = detectar_escalar_decisor(plano_expandido, fase="3B")
        if escalar:
            return _resultado_escalar(
                escalar,
                cerimonia=normalizada,
                modo="pipeline",
                recorte=recorte,
                esqueleto=esqueleto,
            )
        revisoes: list[str] = []
        for indice in range(revisores):
            prompt_revisor = _montar_prompt_fase(
                PROMPT_REVISOR,
                diretriz_texto=diretriz_texto,
                dados=[
                    ("Plano Expandido 3B", plano_expandido),
                    ("Contexto Priorizado", contexto_recortado),
                    ("Revisor", f"{indice + 1}/{revisores}"),
                ],
                fallback="# PROTOCOLO ESTÁTICO — REVISOR\n",
            )
            revisao = _chamar_prompt(
                executor,
                PROMPT_REVISOR,
                prompt_revisor,
                fase=f"planejamento:3C_revisor_{indice + 1}",
                projeto=projeto,
                ciclo=ciclo,
            )
            escalar = detectar_escalar_decisor(revisao, fase=f"3C_revisor_{indice + 1}")
            if escalar:
                return _resultado_escalar(
                    escalar,
                    cerimonia=normalizada,
                    modo="pipeline",
                    recorte=recorte,
                    esqueleto=esqueleto,
                    revisoes=revisoes,
                )
            revisoes.append(revisao)
        prompt_consolidador = _montar_prompt_fase(
            PROMPT_CONSOLIDADOR_PLN,
            diretriz_texto=diretriz_texto,
            dados=[
                ("Plano Expandido 3B", plano_expandido),
                (
                    "Revisões",
                    "\n\n".join(
                        f"### Revisão {i + 1}\n{texto}"
                        for i, texto in enumerate(revisoes)
                    )
                    or "(sem revisores no modo rapido)",
                ),
                ("Contexto Priorizado", contexto_recortado),
            ],
            fallback="# PROTOCOLO ESTÁTICO — CONSOLIDADOR DE PLANO\n",
        )
        plano_consolidado = _chamar_prompt(
            executor,
            PROMPT_CONSOLIDADOR_PLN,
            prompt_consolidador,
            fase="planejamento:3C_consolidador",
            projeto=projeto,
            ciclo=ciclo,
        )
        escalar = detectar_escalar_decisor(plano_consolidado, fase="3C_consolidador")
        if escalar:
            return _resultado_escalar(
                escalar,
                cerimonia=normalizada,
                modo="pipeline",
                recorte=recorte,
                esqueleto=esqueleto,
                revisoes=revisoes,
            )
        prompt_juiz = _montar_prompt_fase(
            PROMPT_JUIZ_GATE,
            diretriz_texto=diretriz_texto,
            dados=[
                ("Plano Consolidado", plano_consolidado),
                (
                    "Revisões",
                    "\n\n".join(revisoes) or "(sem revisores no modo rapido)",
                ),
                ("Contexto Priorizado", contexto_recortado),
            ],
            fallback="# PROTOCOLO ESTÁTICO — JUIZ DE GATE\n",
        )
        parecer = _chamar_prompt(
            executor,
            PROMPT_JUIZ_GATE,
            prompt_juiz,
            fase="planejamento:3C_juiz_gate",
            projeto=projeto,
            ciclo=ciclo,
        )
        escalar = detectar_escalar_decisor(parecer, fase="3C_juiz_gate")
        if escalar:
            return _resultado_escalar(
                escalar,
                cerimonia=normalizada,
                modo="pipeline",
                recorte=recorte,
                esqueleto=esqueleto,
                revisoes=revisoes,
            )
        pre_gate_final = _pre_gate(plano_consolidado)
        if pre_gate_final.bloqueado:
            return ResultadoPlanejamento(
                ok=False,
                codigo=CODIGO_BLOQUEIO,
                status="BLOQUEADO_PRE_GATE",
                texto=plano_consolidado,
                esqueleto=esqueleto,
                revisoes=tuple(revisoes),
                parecer_gate=parecer,
                modo="pipeline",
                cerimonia=normalizada,
                pre_gate=pre_gate_final,
                recorte=recorte,
                erros=pre_gate_final.motivos,
                fis=tuple(
                    _fis_id("PRE_GATE_RAPIDO", motivo)
                    for motivo in pre_gate_final.motivos
                ),
                timestamp_iso_local=timestamp_iso_local(),
            )
        gate_bloqueado = bool(
            _RE_STATUS_GATE_BLOQUEADO.search(parecer)
            or _RE_GATE_REPROVADO.search(parecer)
        )
        if gate_bloqueado:
            return ResultadoPlanejamento(
                ok=False,
                codigo=CODIGO_BLOQUEIO,
                status="BLOQUEADO_GATE",
                texto=plano_consolidado,
                esqueleto=esqueleto,
                revisoes=tuple(revisoes),
                parecer_gate=parecer,
                modo="pipeline",
                cerimonia=normalizada,
                recorte=recorte,
                erros=("juiz de gate bloqueou o plano",),
                fis=(_fis_id("GATE_BLOQUEADO", plano_consolidado),),
                timestamp_iso_local=timestamp_iso_local(),
            )
        return ResultadoPlanejamento(
            ok=True,
            codigo=0,
            status="CONCLUIDO",
            texto=plano_consolidado,
            esqueleto=esqueleto,
            revisoes=tuple(revisoes),
            parecer_gate=parecer,
            modo="pipeline",
            cerimonia=normalizada,
            pre_gate=pre_gate_final,
            recorte=recorte,
            timestamp_iso_local=timestamp_iso_local(),
        )
    except Exception as exc:  # noqa: BLE001
        if not permitir_fallback:
            return ResultadoPlanejamento(
                ok=False,
                codigo=CODIGO_BLOQUEIO,
                status="ERRO_PIPELINE",
                modo="pipeline",
                cerimonia=normalizada,
                erros=(f"falha no pipeline 3A->3B->3C: {exc}",),
                timestamp_iso_local=timestamp_iso_local(),
            )
        fallback = _monolitico(f"fallback após falha no pipeline: {exc}")
        if fallback.ok:
            fallback = ResultadoPlanejamento(
                ok=fallback.ok,
                codigo=fallback.codigo,
                status=fallback.status,
                texto=fallback.texto,
                esqueleto=esqueleto if "esqueleto" in locals() else "",
                revisoes=tuple(revisoes) if "revisoes" in locals() else (),
                parecer_gate=fallback.parecer_gate,
                modo="monolitico_fallback",
                cerimonia=normalizada,
                escalar=fallback.escalar,
                pre_gate=fallback.pre_gate,
                recorte=recorte,
                erros=fallback.erros,
                avisos=fallback.avisos + (f"fallback monolítico: {exc}",),
                fis=fallback.fis,
                timestamp_iso_local=timestamp_iso_local(),
            )
        return fallback


def _pack_vazio() -> PackCarregado:
    return PackCarregado(
        ok=True,
        status="VALIDO",
        nome="",
        timestamp_iso_local=timestamp_iso_local(),
        hash_referencia=_sha256_texto("pack-vazio"),
    )


def _ler_texto(caminho: Path) -> str:
    try:
        return caminho.read_text(encoding="utf-8") if caminho.is_file() else ""
    except OSError:
        return ""


def _normalizar_alteracao(item: Any) -> Optional[str]:
    if isinstance(item, str):
        bruto = item
    elif isinstance(item, Mapping):
        bruto = str(item.get("caminho") or item.get("path") or "")
    else:
        bruto = str(getattr(item, "caminho", "") or getattr(item, "path", "") or "")
    bruto = bruto.strip().replace("\\", "/")
    while bruto.startswith("./"):
        bruto = bruto[2:]
    return bruto or None


def _alteracoes_git(projeto: Union[str, Path]) -> tuple[str, ...]:
    try:
        from .git_workspace import status_porcelain

        alteracoes = status_porcelain(projeto)
    except Exception:  # noqa: BLE001
        return ()
    caminhos: list[str] = []
    for alteracao in alteracoes:
        caminho = getattr(alteracao, "caminho", None)
        if caminho is None and isinstance(alteracao, Mapping):
            caminho = alteracao.get("caminho") or alteracao.get("path")
        if caminho:
            normalizado = _normalizar_alteracao(caminho)
            if normalizado:
                caminhos.append(normalizado)
    return tuple(dict.fromkeys(caminhos))


def planejar(
    projeto: Union[str, Path] = ".",
    ciclo: Union[int, str] = "01",
    *,
    config: Optional[ConfigProjeto] = None,
    pack: Optional[PackCarregado] = None,
    pack_nome: Optional[str] = None,
    cerimonia: Optional[str] = None,
    contexto: Optional[Union[ContextoPlanejamento, Mapping[str, Any], Sequence[Any]]] = None,
    contexto_recortado: Optional[str] = None,
    orcamento_bytes: Optional[int] = None,
    caminho_plano: Optional[Union[str, Path]] = None,
    diretriz_texto: str = "",
    normativa_texto: Optional[str] = None,
    deliberacao_texto: Optional[str] = None,
    decreto_texto: str = "",
    alteracoes: Optional[Sequence[Any]] = None,
    autorizacao_expressa: Union[bool, str, Sequence[str], None] = False,
    executar_prompt: Optional[Callable[..., Any]] = None,
    modo_monolitico: bool = False,
    validar_elo3: bool = True,
    escrever: bool = True,
    max_arquivos_por_etapa: Optional[int] = None,
) -> ResultadoPlanejamento:
    """Planeja com recorte P1>P2>P3>P4, pipeline 3A->3B->3C e Elo 3."""
    timestamp = timestamp_iso_local()
    cfg = config if config is not None else carregar_config(projeto)
    if cfg.erro_critico:
        return ResultadoPlanejamento(
            ok=False,
            codigo=CODIGO_BLOQUEIO,
            status="BLOQUEADO",
            erros=(f"configuração inválida: {cfg.erro_critico}",),
            timestamp_iso_local=timestamp,
        )
    nome_pack = pack_nome or cfg.dominio.pack
    pack_eff = pack
    if pack_eff is None:
        if str(nome_pack or "").strip():
            pack_eff = carregar_pack(str(nome_pack), projeto, cfg)
            if not pack_eff.ok:
                return ResultadoPlanejamento(
                    ok=False,
                    codigo=CODIGO_BLOQUEIO,
                    status="BLOQUEADO",
                    erros=tuple(pack_eff.erros) or ("pack inválido",),
                    timestamp_iso_local=timestamp,
                )
        else:
            pack_eff = _pack_vazio()
    cerimonia_eff = str(
        cerimonia or cfg.dominio.cerimonia or getattr(pack_eff, "cerimonia_padrao", "enxuto")
    ).strip().lower()
    if cerimonia_eff not in CERIMONIAS_VALIDAS:
        return ResultadoPlanejamento(
            ok=False,
            codigo=CODIGO_USO,
            status="ERRO_USO",
            erros=(f"cerimônia inválida: {cerimonia_eff}",),
            timestamp_iso_local=timestamp,
        )
    raiz = Path(projeto)
    nome_ciclo = _nome_ciclo(ciclo)
    normativa_eff = (
        normativa_texto
        if normativa_texto is not None
        else _ler_texto(raiz / NORMATIVA_PATH)
    )
    if deliberacao_texto is not None:
        delib_eff = deliberacao_texto
    else:
        delib_eff = ""
        for candidato in (
            raiz / "docs" / "ciclos" / f"ciclo-{nome_ciclo}" / "deliberacao.md",
            raiz
            / "docs"
            / "auditoria"
            / "consolidado"
            / f"deliberacao-ciclo-{nome_ciclo}.md",
        ):
            texto_candidato = _ler_texto(candidato)
            if texto_candidato.strip():
                delib_eff = texto_candidato
                break
    erros_entrada, fis_entrada = _validar_entradas_planejamento(
        normativa_eff, delib_eff, nome_ciclo
    )
    if erros_entrada:
        return ResultadoPlanejamento(
            ok=False,
            codigo=CODIGO_BLOQUEIO,
            status="BLOQUEADO_ENTRADAS",
            cerimonia=cerimonia_eff,
            erros=erros_entrada,
            fis=fis_entrada,
            timestamp_iso_local=timestamp,
        )
    caminho = (
        Path(caminho_plano)
        if caminho_plano is not None
        else raiz / "docs" / "auditoria" / "consolidado"
        / f"plano-implementacao-ciclo-{nome_ciclo}.md"
    )
    plano_anterior_texto = _ler_texto(caminho)
    recorte: Optional[ResultadoRecorte] = None
    if contexto_recortado is None:
        contexto_eff = (
            contexto
            if contexto is not None
            else montar_contexto_planejamento(
                raiz,
                ciclo,
                deliberacao_texto=delib_eff,
                normativa_texto=normativa_eff,
            )
        )
        orcamento = (
            int(orcamento_bytes)
            if orcamento_bytes is not None
            else int(cfg.planejamento.orcamento_mapa_bytes)
        )
        recorte = recortar_contexto_para_esqueleto(
            contexto_eff,
            orcamento,
            normativa_texto=normativa_eff,
        )
        texto_contexto = recorte.texto
    else:
        texto_contexto = str(contexto_recortado)
    max_arquivos = (
        int(max_arquivos_por_etapa)
        if max_arquivos_por_etapa is not None
        else int(cfg.planejamento.max_arquivos_por_etapa)
    )
    resultado = executar_pipeline_planejamento(
        texto_contexto,
        pack=pack_eff,
        projeto=raiz,
        ciclo=ciclo,
        cerimonia=cerimonia_eff,
        executar_prompt=executar_prompt,
        diretriz_texto=diretriz_texto,
        modo_monolitico=modo_monolitico,
        plano_anterior_texto=plano_anterior_texto,
        normativa_texto=normativa_eff,
        recorte=recorte,
        max_arquivos_por_etapa=max_arquivos,
    )
    if not resultado.ok:
        return resultado
    try:
        texto_limpo = sanitizar_texto_airlock(resultado.texto)
        verificar_residual_airlock(texto_limpo, arquivo=caminho.name)
    except ErroAirlockResidual as exc:
        return ResultadoPlanejamento(
            ok=False,
            codigo=exc.codigo,
            status="BLOQUEADO_AIRLOCK",
            esqueleto=resultado.esqueleto,
            revisoes=resultado.revisoes,
            parecer_gate=resultado.parecer_gate,
            modo=resultado.modo,
            cerimonia=cerimonia_eff,
            escalar=resultado.escalar,
            pre_gate=resultado.pre_gate,
            recorte=recorte,
            erros=(str(exc),),
            fis=(_fis_id("AIRLOCK_PLANO", str(exc)),),
            timestamp_iso_local=timestamp,
        )
    elo3: Optional[ResultadoValidacaoPlano] = None
    if validar_elo3:
        alteracoes_eff = (
            list(alteracoes) if alteracoes is not None else list(_alteracoes_git(raiz))
        )
        elo3 = validar_plano_completo(
            texto_limpo,
            normativa_texto=normativa_eff,
            decreto_texto=decreto_texto,
            deliberacao_texto=delib_eff,
            pauta_texto=delib_eff,
            contexto=contexto if contexto is not None else None,
            ciclo=ciclo,
            alteracoes=alteracoes_eff,
            autorizacao_expressa=autorizacao_expressa,
            diretriz_texto=diretriz_texto,
        )
        if not elo3.ok:
            return ResultadoPlanejamento(
                ok=False,
                codigo=CODIGO_BLOQUEIO,
                status="BLOQUEADO_ELO3",
                texto=texto_limpo,
                esqueleto=resultado.esqueleto,
                revisoes=resultado.revisoes,
                parecer_gate=resultado.parecer_gate,
                modo=resultado.modo,
                cerimonia=cerimonia_eff,
                elo3=elo3,
                recorte=recorte,
                erros=elo3.erros,
                fis=elo3.fis,
                timestamp_iso_local=timestamp,
            )
    preservado: Optional[Path] = None
    if escrever:
        preservado = preservar_plano_anterior(
            caminho, projeto=raiz, ciclo=ciclo
        )
        escrever_texto_atomico(caminho, texto_limpo)
    return ResultadoPlanejamento(
        ok=True,
        codigo=0,
        status="CONCLUIDO",
        texto=texto_limpo,
        esqueleto=resultado.esqueleto,
        revisoes=resultado.revisoes,
        parecer_gate=resultado.parecer_gate,
        modo=resultado.modo,
        cerimonia=cerimonia_eff,
        elo3=elo3,
        recorte=recorte,
        caminho_plano=caminho if escrever else None,
        plano_anterior_preservado=preservado,
        avisos=resultado.avisos,
        timestamp_iso_local=timestamp,
    )


def _montar_gate_autoaprovacao(ciclo: Union[int, str]) -> str:
    nome = _nome_ciclo(ciclo)
    ts = timestamp_iso_local()
    return "\n".join(
        [
            f"# GATE DE PLANEJAMENTO — CICLO {nome}",
            "",
            "STATUS_GATE: APROVADO",
            f"- **Ciclo:** {nome}",
            "- **Parecer:** autoaprovação do operador",
            "- **Responsável:** operador",
            f"- **Timestamp:** {ts}",
            "",
        ]
    )


def importar_hibrido(
    projeto: Union[str, Path] = ".",
    ciclo: Union[int, str] = "01",
    *,
    config: Optional[ConfigProjeto] = None,
    pack: Optional[PackCarregado] = None,
    pack_nome: Optional[str] = None,
    cerimonia: Optional[str] = None,
    executar_prompt: Optional[Callable[..., Any]] = None,
    diretriz_texto: str = "",
    contexto_texto: str = "",
    caminho_deliberacao: Optional[Union[str, Path]] = None,
    caminho_delta: Optional[Union[str, Path]] = None,
    caminho_plano: Optional[Union[str, Path]] = None,
    caminho_normativa: Optional[Union[str, Path]] = None,
    caminho_gate: Optional[Union[str, Path]] = None,
    caminho_decreto: Optional[Union[str, Path]] = None,
    aprovar_gate: bool = False,
    args: Any = None,
    desbloqueios: Optional[Mapping[str, str]] = None,
    autorizacao_expressa: Union[bool, str, Sequence[str], None] = False,
    alteracoes: Optional[Sequence[Any]] = None,
    escrever: bool = True,
    importar_deliberacao: Optional[Union[str, Path, bool]] = None,
    importar_delta: Optional[Union[str, Path, bool]] = None,
    importar_plano: Optional[Union[str, Path, bool]] = None,
) -> ResultadoImportacaoHibrida:
    """Importação híbrida transacional sob ``petreas.lock`` único.

    Ordem causal obrigatória: 1 Deliberação → 2 Delta → 3 Plano. Proíbe inferir
    deliberação ou delta a partir do plano. Em falha, restaura pré-imagens e
    remove arquivos recém-criados; ``NORMATIVA.md`` é gravada por último.
    """
    timestamp = timestamp_iso_local()
    raiz = Path(projeto)
    cfg = config if config is not None else carregar_config(raiz)
    if cfg.erro_critico:
        return ResultadoImportacaoHibrida(
            ok=False,
            codigo=CODIGO_BLOQUEIO,
            status="BLOQUEADO",
            erros=(f"configuração inválida: {cfg.erro_critico}",),
            timestamp_iso_local=timestamp,
        )
    nome_pack = pack_nome or cfg.dominio.pack
    pack_eff = pack
    if pack_eff is None:
        if str(nome_pack or "").strip():
            pack_eff = carregar_pack(str(nome_pack), raiz, cfg)
        else:
            pack_eff = _pack_vazio()
    nome = _nome_ciclo(ciclo)
    delib_path = (
        Path(caminho_deliberacao)
        if caminho_deliberacao is not None
        else raiz / "docs" / "ciclos" / f"ciclo-{nome}" / "deliberacao.md"
    )
    delta_path = (
        Path(caminho_delta)
        if caminho_delta is not None
        else raiz / "docs" / "ciclos" / f"ciclo-{nome}" / f"delta-normativo-ciclo-{nome}.md"
    )
    plano_path = (
        Path(caminho_plano)
        if caminho_plano is not None
        else raiz / "docs" / "ciclos" / f"ciclo-{nome}" / "plano.md"
    )
    norm_path = (
        Path(caminho_normativa)
        if caminho_normativa is not None
        else raiz / NORMATIVA_PATH
    )
    gate_path = (
        Path(caminho_gate)
        if caminho_gate is not None
        else raiz / "docs" / "ciclos" / f"ciclo-{nome}" / "gate.md"
    )
    executor = executar_prompt or _executor_padrao
    ordem_prompts: list[str] = []
    pre_imagens: dict[Path, Optional[str]] = {}

    def _registrar_pre_imagem(caminho: Path) -> None:
        if caminho in pre_imagens:
            return
        try:
            pre_imagens[caminho] = (
                caminho.read_text(encoding="utf-8") if caminho.is_file() else None
            )
        except OSError:
            pre_imagens[caminho] = None

    def _restaurar_pre_imagens() -> None:
        for caminho, conteudo in reversed(list(pre_imagens.items())):
            try:
                if conteudo is None:
                    if caminho.exists():
                        caminho.unlink()
                else:
                    escrever_texto_atomico(caminho, conteudo)
            except OSError:
                pass

    def _falhar(
        motivo: str,
        *,
        codigo: int = CODIGO_BLOQUEIO,
        status: str = "BLOQUEADO",
        deliberacao: str = "",
        delta: str = "",
        plano: str = "",
        elo1: Optional[ResultadoElo] = None,
        elo2: Optional[ResultadoElo] = None,
        elo3: Optional[ResultadoValidacaoPlano] = None,
        fis: Sequence[str] = (),
        rolled_back: bool = True,
    ) -> ResultadoImportacaoHibrida:
        if rolled_back:
            _restaurar_pre_imagens()
        return ResultadoImportacaoHibrida(
            ok=False,
            codigo=codigo,
            status=status,
            deliberacao=deliberacao,
            delta=delta,
            plano=plano,
            prompt_ordem=tuple(ordem_prompts),
            caminho_deliberacao=delib_path,
            caminho_delta=delta_path,
            caminho_plano=plano_path,
            caminho_normativa=norm_path,
            caminho_gate=gate_path,
            elo1=elo1,
            elo2=elo2,
            elo3=elo3,
            autoaprovacao_operador=bool(aprovar_gate),
            rolled_back=rolled_back,
            erros=(motivo,),
            fis=tuple(dict.fromkeys(fis)),
            timestamp_iso_local=timestamp,
        )

    modo_arquivos = any(
        valor is not None and valor is not False
        for valor in (importar_deliberacao, importar_delta, importar_plano)
    )

    def _ler_arquivo_importado(
        valor: Optional[Union[str, Path, bool]],
        caminho_alvo: Path,
        rotulo: str,
    ) -> tuple[Optional[str], Optional[str]]:
        if (
            valor is None
            or valor is False
            or valor is True
            or str(valor).strip() == ""
        ):
            origem = caminho_alvo
        else:
            origem = Path(str(valor))
            if not origem.is_absolute() and not origem.is_file():
                origem = raiz / origem
        if not origem.is_file():
            return (
                None,
                f"arquivo de {rotulo} ausente para importação híbrida: {origem}",
            )
        try:
            texto = origem.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return None, f"falha ao ler arquivo de {rotulo}: {exc}"
        if not texto.strip():
            return None, f"arquivo de {rotulo} vazio: {origem}"
        return texto, None

    for caminho in (delib_path, delta_path, plano_path, norm_path, gate_path):
        _registrar_pre_imagem(caminho)
    if caminho_decreto is not None:
        _registrar_pre_imagem(Path(caminho_decreto))

    try:
        with travar_petreas(raiz, ciclo):
            normativa_original = _ler_texto(norm_path)
            if not normativa_original:
                return _falhar(
                    "NORMATIVA.md ausente para importação híbrida",
                    rolled_back=False,
                )
            if (
                not caminho_snapshot_petreas(raiz, ciclo).exists()
                and not caminho_cadeia_petreas(raiz, ciclo).exists()
            ):
                capturar_baseline_sem_trava(raiz, ciclo, norm_path)

            if modo_arquivos:
                deliberacao, erro_import = _ler_arquivo_importado(
                    importar_deliberacao, delib_path, "deliberação"
                )
                ordem_prompts.append("1: Deliberação (arquivo)")
                if erro_import or deliberacao is None:
                    return _falhar(
                        erro_import or "arquivo de deliberação ausente",
                        status="BLOQUEADO_IMPORTACAO",
                    )
            else:
                prompt_1 = _montar_prompt_fase(
                    PROMPT_HIBRIDO_DELIBERACAO,
                    diretriz_texto=diretriz_texto,
                    dados=[("Contexto do Projeto", contexto_texto or "(sem contexto)")],
                    fallback="# PROTOCOLO ESTÁTICO — HÍBRIDO 1: ABERTURA E DELIBERAÇÃO\n",
                )
                ordem_prompts.append("1: Deliberação")
                deliberacao = _chamar_prompt(
                    executor,
                    PROMPT_HIBRIDO_DELIBERACAO,
                    prompt_1,
                    fase="hibrido:1_deliberacao",
                    projeto=raiz,
                    ciclo=ciclo,
                )
            if not deliberacao.strip():
                return _falhar(
                    "prompt 1 não produziu deliberação; proibido inferir pelo plano",
                    status="BLOQUEADO",
                )
            elo1 = validar_consistencia_deliberacao(deliberacao)
            delib_valida = bool(elo1.ok)

            if modo_arquivos:
                delta, erro_import = _ler_arquivo_importado(
                    importar_delta, delta_path, "delta"
                )
                ordem_prompts.append("2: Delta (arquivo)")
                if erro_import or delta is None:
                    return _falhar(
                        erro_import or "arquivo de delta ausente",
                        status="BLOQUEADO_IMPORTACAO",
                        deliberacao=deliberacao,
                        elo1=elo1,
                    )
            else:
                prompt_2 = _montar_prompt_fase(
                    PROMPT_HIBRIDO_DELTA,
                    diretriz_texto=diretriz_texto,
                    dados=[
                        ("Deliberação Validada", deliberacao),
                        ("Contexto do Projeto", contexto_texto or "(sem contexto)"),
                    ],
                    fallback="# PROTOCOLO ESTÁTICO — HÍBRIDO 2: DELTA E DECRETO NORMATIVO\n",
                )
                ordem_prompts.append("2: Delta")
                delta = _chamar_prompt(
                    executor,
                    PROMPT_HIBRIDO_DELTA,
                    prompt_2,
                    fase="hibrido:2_delta",
                    projeto=raiz,
                    ciclo=ciclo,
                )
            itens_delta = parse_delta_normativo(delta)
            sem_alteracao = bool(
                re.search(
                    r"SEM[_ ]ALTERA[CÇ][AÃ]O[_ ]NORMATIVA|SEM ALTERA[CÇ][AÃ]O NORMATIVA",
                    delta or "",
                    re.IGNORECASE,
                )
            )
            delta_valido = bool(itens_delta) or sem_alteracao
            if not delib_valida and not delta_valido:
                return _falhar(
                    "importação híbrida exige delta ou deliberação validada "
                    "(proibido inferir pelo plano)",
                    status="BLOQUEADO_ELO1",
                    deliberacao=deliberacao,
                    delta=delta,
                    elo1=elo1,
                    fis=elo1.fis,
                )

            if modo_arquivos:
                plano_texto, erro_import = _ler_arquivo_importado(
                    importar_plano, plano_path, "plano"
                )
                ordem_prompts.append("3: Plano (arquivo)")
                if erro_import or plano_texto is None:
                    return _falhar(
                        erro_import or "arquivo de plano ausente",
                        status="BLOQUEADO_IMPORTACAO",
                        deliberacao=deliberacao,
                        delta=delta,
                        elo1=elo1,
                    )
            else:
                prompt_3 = _montar_prompt_fase(
                    PROMPT_HIBRIDO_PLANO,
                    diretriz_texto=diretriz_texto,
                    dados=[
                        ("Deliberação", deliberacao),
                        ("Delta Normativo", delta),
                        ("Contexto Priorizado", contexto_texto or "(sem contexto)"),
                    ],
                    fallback="# PROTOCOLO ESTÁTICO — HÍBRIDO 3: PLANO SUBORDINADO\n",
                )
                ordem_prompts.append("3: Plano")
                plano_texto = _chamar_prompt(
                    executor,
                    PROMPT_HIBRIDO_PLANO,
                    prompt_3,
                    fase="hibrido:3_plano",
                    projeto=raiz,
                    ciclo=ciclo,
                )
            escalar = detectar_escalar_decisor(plano_texto, fase="hibrido_plano")
            if escalar:
                return _falhar(
                    f"ESCALAR_DECISOR [{escalar.tipo}] {escalar.motivo}".strip(),
                    status="ESCALAR_DECISOR",
                    deliberacao=deliberacao,
                    delta=delta,
                    plano=plano_texto,
                )
            if not delib_valida:
                if caminho_decreto and Path(caminho_decreto).is_file():
                    decreto_txt = Path(caminho_decreto).read_text(encoding="utf-8")
                    elo1 = validar_elo_1_pauta_decreto(decreto_txt, deliberacao)
                    if not elo1.ok:
                        return _falhar(
                            "Elo 1 bloqueou importação híbrida: "
                            + "; ".join(elo1.erros),
                            status="BLOQUEADO_ELO1",
                            deliberacao=deliberacao,
                            delta=delta,
                            plano=plano_texto,
                            elo1=elo1,
                            fis=elo1.fis,
                        )

            if itens_delta:
                aplicacao = aplicar_delta_normativo(
                    normativa_original, itens_delta, ciclo=ciclo
                )
                if not aplicacao.ok:
                    return _falhar(
                        "falha ao aplicar delta normativo: "
                        + "; ".join(aplicacao.erros),
                        deliberacao=deliberacao,
                        delta=delta,
                        plano=plano_texto,
                    )
                normativa_candidata = aplicacao.texto
            else:
                normativa_candidata = normativa_original

            try:
                normativa_candidata = sanitizar_texto_airlock(normativa_candidata)
                verificar_residual_airlock(
                    normativa_candidata, arquivo=norm_path.name
                )
                plano_limpo = sanitizar_texto_airlock(plano_texto)
                verificar_residual_airlock(plano_limpo, arquivo=plano_path.name)
                delib_limpa = sanitizar_texto_airlock(deliberacao)
                verificar_residual_airlock(delib_limpa, arquivo=delib_path.name)
                delta_limpo = sanitizar_texto_airlock(delta)
                verificar_residual_airlock(delta_limpo, arquivo=delta_path.name)
            except ErroAirlockResidual as exc:
                return _falhar(
                    f"Airlock bloqueou importação híbrida: {exc}",
                    status="BLOQUEADO_AIRLOCK",
                    deliberacao=deliberacao,
                    delta=delta,
                    plano=plano_texto,
                    fis=(_fis_id("AIRLOCK_HIBRIDO", str(exc)),),
                )

            elo2 = validar_elo_2_decreto_normativa(
                delta,
                normativa_candidata,
                ciclo=ciclo,
                delta_texto=delta,
            )
            if not elo2.ok:
                return _falhar(
                    "Elo 2 (Decreto ↔ NORMATIVA) bloqueou: "
                    + "; ".join(elo2.erros),
                    status="BLOQUEADO_ELO2",
                    deliberacao=deliberacao,
                    delta=delta,
                    plano=plano_texto,
                    elo1=elo1,
                    elo2=elo2,
                    fis=elo2.fis,
                )

            alteracoes_eff = (
                list(alteracoes) if alteracoes is not None else list(_alteracoes_git(raiz))
            )
            elo3 = validar_plano_completo(
                plano_limpo,
                normativa_texto=normativa_candidata,
                decreto_texto=delta,
                deliberacao_texto=delib_limpa,
                pauta_texto=delib_limpa,
                ciclo=ciclo,
                alteracoes=alteracoes_eff,
                autorizacao_expressa=autorizacao_expressa,
                diretriz_texto=diretriz_texto,
            )
            if not elo3.ok:
                return _falhar(
                    "Elo 3 (Plano) bloqueou: " + "; ".join(elo3.erros),
                    status="BLOQUEADO_ELO3",
                    deliberacao=deliberacao,
                    delta=delta,
                    plano=plano_texto,
                    elo1=elo1,
                    elo2=elo2,
                    elo3=elo3,
                    fis=elo3.fis,
                )

            gate_texto = _montar_gate_autoaprovacao(ciclo) if aprovar_gate else ""
            if not escrever:
                return ResultadoImportacaoHibrida(
                    ok=True,
                    codigo=0,
                    status="VALIDADA_SEM_ESCRITA",
                    deliberacao=delib_limpa,
                    delta=delta_limpo,
                    plano=plano_limpo,
                    normativa=normativa_candidata,
                    gate=gate_texto,
                    prompt_ordem=tuple(ordem_prompts),
                    caminho_deliberacao=delib_path,
                    caminho_delta=delta_path,
                    caminho_plano=plano_path,
                    caminho_normativa=norm_path,
                    caminho_gate=gate_path if aprovar_gate else None,
                    elo1=elo1,
                    elo2=elo2,
                    elo3=elo3,
                    autoaprovacao_operador=bool(aprovar_gate),
                    timestamp_iso_local=timestamp,
                )

            arquivo_anterior: Optional[Path] = None
            if plano_path.is_file():
                carimbo = datetime.now().strftime("%Y%m%dT%H%M%S%f")
                destino_arquivo = (
                    raiz
                    / "docs"
                    / "auditoria"
                    / "_arquivo"
                    / f"plano-implementacao-ciclo-{nome}-anterior-{carimbo}.md"
                )
                _registrar_pre_imagem(destino_arquivo)
                arquivo_anterior = preservar_plano_anterior(
                    plano_path,
                    projeto=raiz,
                    ciclo=ciclo,
                    destino=destino_arquivo,
                )

            escrever_texto_atomico(delib_path, delib_limpa)
            escrever_texto_atomico(delta_path, delta_limpo)
            escrever_texto_atomico(plano_path, plano_limpo)
            if aprovar_gate:
                escrever_texto_atomico(gate_path, sanitizar_texto_airlock(gate_texto))
            escrever_texto_atomico(norm_path, normativa_candidata)
            guarda = aplicar_guarda_petreas(
                raiz,
                ciclo,
                norm_path,
                deliberacao_path=delib_path,
                args=args,
                desbloqueios=desbloqueios,
            )
            if guarda.codigo != 0:
                return _falhar(
                    "Guarda pétrea bloqueou importação híbrida: " + guarda.motivo,
                    status="BLOQUEADO_PETREA",
                    deliberacao=deliberacao,
                    delta=delta,
                    plano=plano_texto,
                    elo1=elo1,
                    elo2=elo2,
                    elo3=elo3,
                    fis=(_fis_id("GUARDA_PETREAS", ",".join(guarda.divergencias)),),
                )
            return ResultadoImportacaoHibrida(
                ok=True,
                codigo=0,
                status="IMPORTADA",
                deliberacao=delib_limpa,
                delta=delta_limpo,
                plano=plano_limpo,
                normativa=normativa_candidata,
                gate=gate_texto,
                prompt_ordem=tuple(ordem_prompts),
                caminho_deliberacao=delib_path,
                caminho_delta=delta_path,
                caminho_plano=plano_path,
                caminho_normativa=norm_path,
                caminho_gate=gate_path if aprovar_gate else None,
                elo1=elo1,
                elo2=elo2,
                elo3=elo3,
                guarda_petreas=guarda,
                autoaprovacao_operador=bool(aprovar_gate),
                rolled_back=False,
                avisos=(
                    (f"plano anterior preservado em {arquivo_anterior}",)
                    if arquivo_anterior
                    else ()
                ),
                timestamp_iso_local=timestamp,
            )
    except ErroAirlockResidual as exc:
        return _falhar(
            f"Airlock bloqueou importação híbrida: {exc}",
            status="BLOQUEADO_AIRLOCK",
        )
    except Exception as exc:  # noqa: BLE001
        return _falhar(f"falha transacional na importação híbrida: {exc}")


def criar_parser_planejar():
    import argparse

    parser = argparse.ArgumentParser(prog="bora planejar")
    parser.add_argument("--projeto", default=".")
    parser.add_argument("--ciclo", default="01")
    parser.add_argument("--pack", default=None)
    parser.add_argument("--cerimonia", default=None)
    parser.add_argument("--hibrido", action="store_true")
    parser.add_argument("--aprovar-gate", action="store_true")
    parser.add_argument("--modo-monolitico", action="store_true")
    parser.add_argument("--plano", default=None)
    parser.add_argument("--deliberacao", default=None)
    parser.add_argument("--delta", default=None)
    parser.add_argument(
        "--importar-deliberacao", nargs="?", const="", default=None, metavar="ARQUIVO"
    )
    parser.add_argument(
        "--importar-delta", nargs="?", const="", default=None, metavar="ARQUIVO"
    )
    parser.add_argument(
        "--importar-plano", nargs="?", const="", default=None, metavar="ARQUIVO"
    )
    parser.add_argument("--gate", default=None)
    parser.add_argument("--diretriz", default=None)
    parser.add_argument("--orcamento", type=int, default=None)
    parser.add_argument("--desbloquear-petrea", action="append", default=[])
    parser.add_argument("--motivo", default=None)
    return parser


def cmd_planejar(args: Any, *, saida=None) -> int:
    import sys

    fluxo = saida if saida is not None else sys.stdout
    projeto = getattr(args, "projeto", ".")
    ciclo = getattr(args, "ciclo", "01")
    diretriz_texto = ""
    caminho_diretriz = getattr(args, "diretriz", None)
    if caminho_diretriz and Path(caminho_diretriz).is_file():
        diretriz_texto = Path(caminho_diretriz).read_text(encoding="utf-8")
    if getattr(args, "hibrido", False):
        resultado = importar_hibrido(
            projeto,
            ciclo,
            pack_nome=getattr(args, "pack", None),
            cerimonia=getattr(args, "cerimonia", None),
            diretriz_texto=diretriz_texto,
            caminho_deliberacao=getattr(args, "deliberacao", None),
            caminho_delta=getattr(args, "delta", None),
            caminho_plano=getattr(args, "plano", None),
            caminho_gate=getattr(args, "gate", None),
            importar_deliberacao=getattr(args, "importar_deliberacao", None),
            importar_delta=getattr(args, "importar_delta", None),
            importar_plano=getattr(args, "importar_plano", None),
            aprovar_gate=bool(getattr(args, "aprovar_gate", False)),
            args=args,
        )
        if resultado.ok:
            fluxo.write(
                f"IMPORTACAO HIBRIDA: {resultado.status} "
                f"(etapas={','.join(resultado.prompt_ordem)})\n"
            )
        else:
            fluxo.write(
                f"[BLOQUEADO] {resultado.erros[0] if resultado.erros else 'falha'}\n"
            )
        return resultado.codigo
    resultado_plano = planejar(
        projeto,
        ciclo,
        pack_nome=getattr(args, "pack", None),
        cerimonia=getattr(args, "cerimonia", None),
        orcamento_bytes=getattr(args, "orcamento", None),
        caminho_plano=getattr(args, "plano", None),
        diretriz_texto=diretriz_texto,
        modo_monolitico=bool(getattr(args, "modo_monolitico", False)),
    )
    if resultado_plano.ok:
        fluxo.write(
            f"PLANO: {resultado_plano.caminho_plano} "
            f"(modo={resultado_plano.modo}, cerimonia={resultado_plano.cerimonia})\n"
        )
    else:
        fluxo.write(
            f"[BLOQUEADO] "
            f"{resultado_plano.erros[0] if resultado_plano.erros else resultado_plano.status}\n"
        )
    return resultado_plano.codigo
