"""Cláusulas Pétreas: hash normalizado, cadeia append-only, EARS e desbloqueio."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import threading
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional, Sequence, Union

from .caminhos import (
    NORMATIVA_PATH,
    caminho_estado_protegido,
    escrever_texto_atomico,
    timestamp_iso_local,
    travar_arquivo_exclusivo,
)
from .pauta import formalizar_texto_decisor

CODIGO_BLOQUEIO_PETREA = 2
SCHEMA_VERSION = 1
ORIGEM_BASELINE = "bora.core.petreas:capturar_baseline_sem_trava"
HASH_GENESIS = "0" * 64

NOME_CADEIA_PETREAS = "petreas-cadeia.jsonl"
NOME_HEAD_PETREAS = "petreas.head"
NOME_SNAPSHOT_PETREAS = "petreas-snapshot.json"
NOME_LOCK_PETREAS = "petreas.lock"

DEFAULT_SUJEITOS_EARS = ("O SISTEMA",)
SUJEITOS_EARS_CONHECIDOS = (
    "O SISTEMA",
    "O RELATÓRIO",
    "O LAUDO",
    "O DIAGRAMA",
    "O QUADRO",
)

_RE_HEADING_BLOCO = re.compile(
    r"^(#{2,3})\s+([A-Z]{3}-\d{3})\s+[—–-]\s*(.+?)\s*$", re.MULTILINE
)
_RE_QUALQUER_HEADING = re.compile(r"^(#{2,3})\s+", re.MULTILINE)
_RE_CLAUSULA = re.compile(
    r"^\s*-\s*(?:\*\*)?Cláusula Pétrea:(?:\*\*)?\s*(Sim|Não)\s*$",
    re.MULTILINE | re.IGNORECASE,
)
_RE_VIGENCIA = re.compile(
    r"^\s*-\s*(?:\*\*)?Vigência:(?:\*\*)?\s*(.+?)\s*$",
    re.MULTILINE,
)
_RE_ENUNCIADO = re.compile(
    r"^\s*-\s*(?:\*\*)?Enunciado:(?:\*\*)?\s*(.+?)\s*$",
    re.MULTILINE,
)
_RE_AJUSTE_NORMATIVO = re.compile(
    r"^##\s+Ajuste Normativo\s*$", re.MULTILINE
)
_RE_ID_PETREA = re.compile(r"^[A-Z]{3}-\d{3}$")
_RE_TRIGGER_EARS = re.compile(
    r"^(?:QUANDO|SE|SEMPRE QUE|ENQUANTO|ANTES DE|DEPOIS DE|APÓS|PARA QUE)\b",
    re.IGNORECASE,
)

_TRAVAS_LOCK = threading.Lock()
_TRAVAS_DETIDAS: dict[str, int] = {}
_TRAVAS_OBJETOS: dict[str, Any] = {}


@dataclass(frozen=True)
class BlocoNormativa:
    """Bloco normativo parseado de docs/NORMATIVA.md."""

    id: str
    titulo: str
    texto: str
    clausula_petrea: bool
    vigencia: str
    petrea: bool
    hash_sha256: str
    enunciado: str = ""


@dataclass(frozen=True)
class BaselinePetreas:
    """Resultado da captura de baseline pétrea protegida."""

    head: str
    hash_conteudo: str
    quantidade: int
    ids: tuple[str, ...]
    timestamp_iso_local: str
    caminho_cadeia: Path
    caminho_head: Path
    caminho_snapshot: Path
    status: str = "BASELINE_CAPTURADA"

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "origem": ORIGEM_BASELINE,
            "hash_referencia": self.head,
            "timestamp_iso_local": self.timestamp_iso_local,
            "status": self.status,
            "head": self.head,
            "hash_conteudo": self.hash_conteudo,
            "quantidade": self.quantidade,
            "ids": list(self.ids),
            "caminho_cadeia": str(self.caminho_cadeia),
            "caminho_head": str(self.caminho_head),
            "caminho_snapshot": str(self.caminho_snapshot),
        }


@dataclass(frozen=True)
class ResultadoHeadPetreas:
    """Veredicto de contaminação da cabeça canônica pétrea."""

    contaminado: bool
    autorizado: bool
    divergencias: tuple[str, ...]
    motivo: str
    deliberacao: Optional[Path] = None

    @property
    def bloqueado(self) -> bool:
        return self.contaminado and not self.autorizado

    @property
    def codigo(self) -> int:
        return CODIGO_BLOQUEIO_PETREA if self.bloqueado else 0

    def __bool__(self) -> bool:
        return not self.bloqueado


@dataclass(frozen=True)
class ResultadoGuardaPetreas:
    """Resultado da guarda pétrea de uma transação normativa."""

    codigo: int
    bloqueado: bool
    restaurado: bool
    divergencias: tuple[str, ...]
    ids_desbloqueados: tuple[str, ...] = ()
    motivo: str = ""
    snapshot_head: Optional[str] = None

    def __int__(self) -> int:
        return self.codigo

    def __bool__(self) -> bool:
        return self.codigo == 0


@dataclass(frozen=True)
class ResultadoEARS:
    """Resultado da validação de sintaxe EARS."""

    sujeitos: tuple[str, ...]
    validos: tuple[str, ...]
    invalidos: tuple[tuple[str, str], ...]

    @property
    def ok(self) -> bool:
        return not self.invalidos and bool(self.validos)

    @property
    def codigo(self) -> int:
        return 0 if self.ok else CODIGO_BLOQUEIO_PETREA

    @property
    def erros(self) -> tuple[str, ...]:
        return tuple(motivo for _, motivo in self.invalidos)

    def __bool__(self) -> bool:
        return self.ok


def _nome_ciclo(ciclo: Union[int, str]) -> str:
    if isinstance(ciclo, int):
        return f"{ciclo:02d}"
    return str(ciclo)


def normalizar_texto(texto: str) -> str:
    """Normaliza texto normativo para hash estável (acentos preservados)."""
    bruto = unicodedata.normalize("NFC", "" if texto is None else str(texto))
    bruto = bruto.replace("\r\n", "\n").replace("\r", "\n")
    linhas = []
    for linha in bruto.split("\n"):
        limpa = re.sub(r"[ \t]+", " ", linha.strip())
        linhas.append(limpa)
    while linhas and not linhas[0]:
        linhas.pop(0)
    while linhas and not linhas[-1]:
        linhas.pop()
    return "\n".join(linhas)


def hash_sha256_normalizado(texto: str) -> str:
    """SHA-256 determinístico sobre texto normalizado."""
    return hashlib.sha256(normalizar_texto(texto).encode("utf-8")).hexdigest()


def ler_normativa(projeto: Union[str, Path], normativa_path: Optional[Union[str, Path]] = None) -> str:
    caminho = Path(normativa_path) if normativa_path is not None else Path(projeto) / NORMATIVA_PATH
    if not caminho.exists():
        raise FileNotFoundError(f"NORMATIVA.md não encontrada em {caminho}")
    return caminho.read_text(encoding="utf-8")


def _spans_heading(texto: str) -> list[tuple[int, int, int, str, str]]:
    headings = list(_RE_QUALQUER_HEADING.finditer(texto))
    blocos: list[tuple[int, int, int, str, str]] = []
    for indice, match in enumerate(headings):
        nivel = len(match.group(1))
        if nivel != 3:
            continue
        inicio = match.start()
        fim = len(texto)
        for outro in headings[indice + 1 :]:
            fim = outro.start()
            break
        cabecalho_fim = texto.find("\n", inicio)
        linha_cabecalho = texto[inicio : cabecalho_fim if cabecalho_fim != -1 else len(texto)]
        casou = _RE_HEADING_BLOCO.match(linha_cabecalho)
        if not casou:
            continue
        blocos.append((inicio, fim, nivel, casou.group(2), casou.group(3).strip()))
    return blocos


def parse_blocos_normativa(texto: str) -> list[BlocoNormativa]:
    """Extrai todos os blocos `### ID — título` da normativa."""
    blocos: list[BlocoNormativa] = []
    for inicio, fim, _nivel, identificador, titulo in _spans_heading(texto):
        trecho = texto[inicio:fim]
        casou_clausula = _RE_CLAUSULA.search(trecho)
        clausula_sim = bool(casou_clausula and casou_clausula.group(1).lower() == "sim")
        casou_vigencia = _RE_VIGENCIA.search(trecho)
        vigencia = casou_vigencia.group(1).strip() if casou_vigencia else ""
        vigencia_petrea = "Pétrea (Produção)" in vigencia
        casou_enunciado = _RE_ENUNCIADO.search(trecho)
        enunciado = casou_enunciado.group(1).strip() if casou_enunciado else ""
        blocos.append(
            BlocoNormativa(
                id=identificador,
                titulo=titulo,
                texto=trecho,
                clausula_petrea=clausula_sim,
                vigencia=vigencia,
                petrea=clausula_sim or vigencia_petrea,
                hash_sha256=hash_sha256_normalizado(trecho),
                enunciado=enunciado,
            )
        )
    return blocos


def ler_blocos_petreos(texto: str) -> list[BlocoNormativa]:
    """Retorna apenas blocos reconhecidos como Cláusula Pétrea ou vigência pétrea."""
    return [bloco for bloco in parse_blocos_normativa(texto) if bloco.petrea]


def caminho_cadeia_petreas(projeto: Union[str, Path], ciclo: Union[int, str]) -> Path:
    return caminho_estado_protegido(projeto, ciclo, NOME_CADEIA_PETREAS)


def caminho_head_petreas(projeto: Union[str, Path], ciclo: Union[int, str]) -> Path:
    return caminho_estado_protegido(projeto, ciclo, NOME_HEAD_PETREAS)


def caminho_snapshot_petreas(projeto: Union[str, Path], ciclo: Union[int, str]) -> Path:
    return caminho_estado_protegido(projeto, ciclo, NOME_SNAPSHOT_PETREAS)


def caminho_lock_petreas(projeto: Union[str, Path], ciclo: Union[int, str]) -> Path:
    return caminho_estado_protegido(projeto, ciclo, NOME_LOCK_PETREAS)


@contextlib.contextmanager
def travar_petreas(projeto: Union[str, Path], ciclo: Union[int, str]):
    """Adquire `petreas.lock` reentrante no processo atual."""
    caminho = caminho_lock_petreas(projeto, ciclo)
    chave = str(caminho.resolve())
    with _TRAVAS_LOCK:
        if chave in _TRAVAS_DETIDAS:
            _TRAVAS_DETIDAS[chave] += 1
            objeto = _TRAVAS_OBJETOS.get(chave)
            ja_detida = True
        else:
            objeto = travar_arquivo_exclusivo(caminho, bloquear=True)
            _TRAVAS_DETIDAS[chave] = 1
            _TRAVAS_OBJETOS[chave] = objeto
            ja_detida = False
    try:
        yield objeto
    finally:
        with _TRAVAS_LOCK:
            if _TRAVAS_DETIDAS.get(chave, 0) > 1:
                _TRAVAS_DETIDAS[chave] -= 1
            else:
                _TRAVAS_DETIDAS.pop(chave, None)
                _TRAVAS_OBJETOS.pop(chave, None)
        if not ja_detida and objeto is not None:
            objeto.liberar()


def trava_petreas_detida(projeto: Union[str, Path], ciclo: Union[int, str]) -> bool:
    """Informa se a trava `petreas.lock` está detida no processo atual."""
    chave = str(caminho_lock_petreas(projeto, ciclo).resolve())
    with _TRAVAS_LOCK:
        return chave in _TRAVAS_DETIDAS


def _canonicalizar_json(dados: Any) -> str:
    return json.dumps(dados, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _ler_head(caminho: Path) -> str:
    if not caminho.exists():
        return HASH_GENESIS
    try:
        valor = caminho.read_text(encoding="utf-8").strip()
    except OSError:
        return HASH_GENESIS
    return valor or HASH_GENESIS


def _anexar_jsonl(caminho: Path, registro: Mapping[str, Any]) -> None:
    caminho.parent.mkdir(parents=True, exist_ok=True)
    linha = json.dumps(registro, ensure_ascii=False, sort_keys=True) + "\n"
    fd = os.open(caminho, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        with os.fdopen(fd, "a", encoding="utf-8", newline="") as arquivo:
            arquivo.write(linha)
            arquivo.flush()
            os.fsync(arquivo.fileno())
    except BaseException:
        raise
    try:
        os.chmod(caminho, 0o600)
    except OSError:
        pass


def _escrever_protegido(caminho: Path, texto: str) -> Path:
    destino = escrever_texto_atomico(caminho, texto)
    try:
        os.chmod(destino, 0o600)
    except OSError:
        pass
    return destino


def _ler_snapshot(caminho: Path) -> Optional[dict[str, Any]]:
    if not caminho.exists():
        return None
    try:
        dados = json.loads(caminho.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(dados, dict) or not isinstance(dados.get("blocos"), dict):
        return None
    return dados


def _ler_ultima_cadeia(caminho: Path) -> Optional[dict[str, Any]]:
    if not caminho.exists():
        return None
    ultimo: Optional[dict[str, Any]] = None
    try:
        for linha in caminho.read_text(encoding="utf-8").splitlines():
            linha = linha.strip()
            if not linha:
                continue
            ultimo = json.loads(linha)
    except (OSError, json.JSONDecodeError):
        return None
    return ultimo if isinstance(ultimo, dict) else None


def _payload_de_blocos(blocos: Sequence[BlocoNormativa]) -> dict[str, Any]:
    mapa: dict[str, Any] = {}
    ordem: list[str] = []
    for bloco in blocos:
        ordem.append(bloco.id)
        mapa[bloco.id] = {
            "titulo": bloco.titulo,
            "hash": bloco.hash_sha256,
            "texto": bloco.texto,
            "clausula_petrea": bloco.clausula_petrea,
            "vigencia": bloco.vigencia,
        }
    return {"blocos": mapa, "ordem": ordem}


def _registrar_ponteiro_telemetria(
    projeto: Union[str, Path],
    ciclo: Union[int, str],
    head: str,
    quantidade: int,
) -> None:
    from .runner import caminho_telemetria, registrar_telemetria

    registrar_telemetria(
        caminho_telemetria(projeto, ciclo),
        etapa="petreas",
        volta=1,
        resultado="OK",
        observacao=f"cadeia petreas head={head}; blocos={quantidade}",
    )


def capturar_baseline_sem_trava(
    projeto: Union[str, Path],
    ciclo: Union[int, str],
    normativa_path: Optional[Union[str, Path]] = None,
    *,
    registrar_ponteiro_telemetria: bool = True,
    status: str = "BASELINE_CAPTURADA",
) -> BaselinePetreas:
    """Captura a baseline pétrea assumindo que `petreas.lock` já está detida."""
    if not trava_petreas_detida(projeto, ciclo):
        raise RuntimeError(
            "capturar_baseline_sem_trava exige que petreas.lock esteja detida"
        )
    texto = ler_normativa(projeto, normativa_path)
    blocos = ler_blocos_petreos(texto)
    payload = _payload_de_blocos(blocos)
    caminho_cadeia = caminho_cadeia_petreas(projeto, ciclo)
    caminho_head = caminho_head_petreas(projeto, ciclo)
    caminho_snapshot = caminho_snapshot_petreas(projeto, ciclo)
    head_anterior = _ler_head(caminho_head)
    timestamp = timestamp_iso_local()
    hash_payload = hashlib.sha256(_canonicalizar_json(payload).encode("utf-8")).hexdigest()
    hash_cadeia = hashlib.sha256(
        (head_anterior + hash_payload + _canonicalizar_json(payload)).encode("utf-8")
    ).hexdigest()
    registro = {
        "schema_version": SCHEMA_VERSION,
        "origem": ORIGEM_BASELINE,
        "timestamp_iso_local": timestamp,
        "status": status,
        "ciclo": _nome_ciclo(ciclo),
        "head_anterior": head_anterior,
        "hash_conteudo": hash_payload,
        "hash_cadeia": hash_cadeia,
        "payload": payload,
    }
    _anexar_jsonl(caminho_cadeia, registro)
    _escrever_protegido(caminho_head, hash_cadeia + "\n")
    snapshot = {
        "schema_version": SCHEMA_VERSION,
        "origem": ORIGEM_BASELINE,
        "hash_referencia": hash_cadeia,
        "timestamp_iso_local": timestamp,
        "status": status,
        "ciclo": _nome_ciclo(ciclo),
        "head": hash_cadeia,
        "hash_conteudo": hash_payload,
        "normativa_hash": hash_sha256_normalizado(texto),
        "blocos": payload["blocos"],
        "ordem": payload["ordem"],
    }
    _escrever_protegido(
        caminho_snapshot,
        json.dumps(snapshot, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
    )
    if registrar_ponteiro_telemetria:
        _registrar_ponteiro_telemetria(projeto, ciclo, hash_cadeia, len(blocos))
    return BaselinePetreas(
        head=hash_cadeia,
        hash_conteudo=hash_payload,
        quantidade=len(blocos),
        ids=tuple(bloco.id for bloco in blocos),
        timestamp_iso_local=timestamp,
        caminho_cadeia=caminho_cadeia,
        caminho_head=caminho_head,
        caminho_snapshot=caminho_snapshot,
        status=status,
    )


def capturar_baseline_petreas(
    projeto: Union[str, Path],
    ciclo: Union[int, str],
    normativa_path: Optional[Union[str, Path]] = None,
    *,
    registrar_ponteiro_telemetria: bool = True,
    status: str = "BASELINE_CAPTURADA",
) -> BaselinePetreas:
    """Adquire `petreas.lock` e captura a baseline pétrea canônica."""
    with travar_petreas(projeto, ciclo):
        return capturar_baseline_sem_trava(
            projeto,
            ciclo,
            normativa_path,
            registrar_ponteiro_telemetria=registrar_ponteiro_telemetria,
            status=status,
        )


def _carregar_snapshot_ou_cadeia(
    projeto: Union[str, Path], ciclo: Union[int, str]
) -> Optional[dict[str, Any]]:
    snapshot = _ler_snapshot(caminho_snapshot_petreas(projeto, ciclo))
    if snapshot is not None:
        return snapshot
    ultimo = _ler_ultima_cadeia(caminho_cadeia_petreas(projeto, ciclo))
    if ultimo is not None and isinstance(ultimo.get("payload"), dict):
        payload = ultimo["payload"]
        if isinstance(payload.get("blocos"), dict):
            return {
                "head": ultimo.get("hash_cadeia"),
                "blocos": payload["blocos"],
                "ordem": payload.get("ordem", list(payload["blocos"].keys())),
            }
    return None


def _divergencias_contra_snapshot(
    texto_atual: str, snapshot: Mapping[str, Any]
) -> list[str]:
    atuais = {bloco.id: bloco for bloco in parse_blocos_normativa(texto_atual)}
    blocos_snapshot = snapshot.get("blocos", {})
    divergencias: list[str] = []
    for identificador in snapshot.get("ordem", list(blocos_snapshot.keys())):
        if identificador not in blocos_snapshot:
            continue
        bloco_base = blocos_snapshot[identificador]
        atual = atuais.get(identificador)
        if atual is None:
            divergencias.append(f"{identificador}:removida")
            continue
        if atual.hash_sha256 != bloco_base.get("hash"):
            divergencias.append(f"{identificador}:alterada")
    return divergencias


def _caminho_deliberacao_padrao(
    projeto: Union[str, Path], ciclo: Union[int, str]
) -> list[Path]:
    nome = _nome_ciclo(ciclo)
    base = Path(projeto)
    return [
        base / "docs" / "ciclos" / f"ciclo-{nome}" / f"deliberacao-ciclo-{nome}.md",
        base / "docs" / "auditoria" / "consolidado" / f"deliberacao-ciclo-{nome}.md",
    ]


def _secao_ajuste_normativo(texto: str) -> Optional[str]:
    casou = _RE_AJUSTE_NORMATIVO.search(texto)
    if not casou:
        return None
    inicio = casou.start()
    restante = texto[casou.end() :]
    proximo = re.search(r"^##\s+", restante, re.MULTILINE)
    fim = casou.end() + (proximo.start() if proximo else len(restante))
    return texto[inicio:fim]


def verificar_head_contaminado(
    projeto: Union[str, Path],
    ciclo: Union[int, str],
    normativa_path: Optional[Union[str, Path]] = None,
    deliberacao_path: Optional[Union[str, Path]] = None,
    head_esperado: Optional[str] = None,
) -> ResultadoHeadPetreas:
    """Verifica divergência da cabeça pétrea e autoriza só por Ajuste Normativo."""
    snapshot = _carregar_snapshot_ou_cadeia(projeto, ciclo)
    if snapshot is None:
        return ResultadoHeadPetreas(
            contaminado=False,
            autorizado=False,
            divergencias=(),
            motivo="sem baseline pétrea canônica",
            deliberacao=None,
        )
    texto = ler_normativa(projeto, normativa_path)
    divergencias = _divergencias_contra_snapshot(texto, snapshot)
    if head_esperado is not None:
        head_atual = _ler_head(caminho_head_petreas(projeto, ciclo))
        if str(head_esperado).strip() != head_atual:
            divergencias.append("HEAD:divergente")
    if not divergencias:
        return ResultadoHeadPetreas(
            contaminado=False,
            autorizado=False,
            divergencias=(),
            motivo="cabeça pétrea íntegra",
            deliberacao=None,
        )
    candidatos: list[Path]
    if deliberacao_path is not None:
        candidatos = [Path(deliberacao_path)]
    else:
        candidatos = _caminho_deliberacao_padrao(projeto, ciclo)
    deliberacao = next((p for p in candidatos if p.exists()), candidatos[0] if candidatos else None)
    texto_deliberacao = ""
    if deliberacao is not None and deliberacao.exists():
        try:
            texto_deliberacao = deliberacao.read_text(encoding="utf-8")
        except OSError:
            texto_deliberacao = ""
    secao = _secao_ajuste_normativo(texto_deliberacao)
    ids_divergentes = [item.split(":", 1)[0] for item in divergencias]
    autorizado = bool(
        secao is not None
        and all(
            identificador == "HEAD" or re.search(
                rf"\b{re.escape(identificador)}\b", secao
            )
            for identificador in ids_divergentes
        )
    )
    if autorizado:
        motivo = "divergência autorizada por ## Ajuste Normativo na deliberação"
    else:
        motivo = (
            "divergência de HEAD sem ## Ajuste Normativo correspondente na deliberação"
        )
    return ResultadoHeadPetreas(
        contaminado=True,
        autorizado=autorizado,
        divergencias=tuple(divergencias),
        motivo=motivo,
        deliberacao=deliberacao,
    )


def desbloqueios_de_args(
    args: Any = None,
    motivo: Optional[str] = None,
) -> dict[str, str]:
    """Extrai múltiplos desbloqueios pétreos de args/Namespace com motivo válido."""
    ids: list[str] = []
    motivo_coletado: Optional[str] = motivo

    def _adicionar(valor: Any) -> None:
        if valor is None:
            return
        if isinstance(valor, (list, tuple, set)):
            for item in valor:
                _adicionar(item)
            return
        for parte in str(valor).split(","):
            identificador = parte.strip().upper()
            if not identificador:
                continue
            if not _RE_ID_PETREA.match(identificador):
                raise ValueError(f"identificador de Cláusula Pétrea inválido: {parte.strip()}")
            ids.append(identificador)

    if args is None:
        pass
    elif isinstance(args, Mapping):
        for chave in ("desbloquear_petrea", "desbloquear_petreas", "desbloqueios"):
            if chave in args:
                _adicionar(args.get(chave))
        if motivo_coletado is None and args.get("motivo") is not None:
            motivo_coletado = str(args.get("motivo"))
    elif hasattr(args, "desbloquear_petrea") or hasattr(args, "desbloquear_petreas"):
        valor = getattr(args, "desbloquear_petrea", None)
        if valor is None:
            valor = getattr(args, "desbloquear_petreas", None)
        _adicionar(valor)
        if motivo_coletado is None and getattr(args, "motivo", None) is not None:
            motivo_coletado = str(getattr(args, "motivo"))
    elif isinstance(args, str):
        if args.startswith("--"):
            args = [args]
        else:
            _adicionar(args)
    else:
        tokens = [str(item) for item in args]
        indice = 0
        while indice < len(tokens):
            token = tokens[indice]
            if token == "--desbloquear-petrea":
                if indice + 1 >= len(tokens):
                    raise ValueError("--desbloquear-petrea exige identificador")
                _adicionar(tokens[indice + 1])
                indice += 2
                continue
            if token.startswith("--desbloquear-petrea="):
                _adicionar(token.split("=", 1)[1])
                indice += 1
                continue
            if token == "--motivo":
                if indice + 1 >= len(tokens):
                    raise ValueError("--motivo exige justificativa")
                if motivo_coletado is None:
                    motivo_coletado = tokens[indice + 1]
                indice += 2
                continue
            if token.startswith("--motivo="):
                if motivo_coletado is None:
                    motivo_coletado = token.split("=", 1)[1]
                indice += 1
                continue
            indice += 1

    ids_unicos: list[str] = []
    for identificador in ids:
        if identificador not in ids_unicos:
            ids_unicos.append(identificador)
    if not ids_unicos:
        return {}
    bruto = "" if motivo_coletado is None else str(motivo_coletado).strip()
    if len(bruto) < 5:
        raise ValueError("--desbloquear-petrea exige --motivo com ao menos 5 caracteres")
    formalizado = formalizar_texto_decisor(bruto)
    if len(formalizado) < 5:
        raise ValueError("motivo do desbloqueio pétreo inválido")
    return {identificador: formalizado for identificador in ids_unicos}


def restaurar_snapshot_canonico(
    texto_atual: str, snapshot: Mapping[str, Any]
) -> str:
    """Restaura blocos pétreos ao texto canônico preservando edições comuns."""
    blocos_snapshot = snapshot.get("blocos", {})
    ordem = list(snapshot.get("ordem", list(blocos_snapshot.keys())))
    spans = _spans_heading(texto_atual)
    posicoes: dict[str, tuple[int, int]] = {}
    for inicio, fim, _nivel, identificador, _titulo in spans:
        posicoes[identificador] = (inicio, fim)
    resultado = texto_atual
    existentes: list[tuple[int, int, str]] = []
    faltantes: list[str] = []
    for identificador in ordem:
        dados = blocos_snapshot.get(identificador)
        if not isinstance(dados, Mapping):
            continue
        canonico = str(dados.get("texto", ""))
        if not canonico:
            continue
        canonico_limpo = canonico.rstrip("\n")
        if identificador in posicoes:
            inicio, fim = posicoes[identificador]
            separador = "\n\n" if fim < len(texto_atual) else "\n"
            existentes.append((inicio, fim, canonico_limpo + separador))
        else:
            faltantes.append(canonico_limpo)
    for inicio, fim, substituicao in sorted(existentes, reverse=True):
        resultado = resultado[:inicio] + substituicao + resultado[fim:]
    for canonico_limpo in faltantes:
        resultado = resultado.rstrip("\n") + "\n\n" + canonico_limpo + "\n"
    return resultado


def _adicionar_ajuste_normativo(caminho: Path, registros: Sequence[str]) -> None:
    texto = ""
    if caminho.exists():
        try:
            texto = caminho.read_text(encoding="utf-8")
        except OSError:
            texto = ""
    bloco = "\n".join(
        [
            "## Ajuste Normativo",
            "",
            *registros,
        ]
    ).strip()
    if _RE_AJUSTE_NORMATIVO.search(texto):
        casou = _RE_AJUSTE_NORMATIVO.search(texto)
        assert casou is not None
        restante = texto[casou.end() :]
        proximo = re.search(r"^##\s+", restante, re.MULTILINE)
        if proximo:
            posicao = casou.end() + proximo.start()
            novos_registros = "\n\n" + "\n\n".join(registros) + "\n\n"
            atualizado = texto[:posicao].rstrip("\n") + novos_registros + texto[posicao:]
        else:
            atualizado = texto.rstrip("\n") + "\n\n" + "\n\n".join(registros) + "\n"
    else:
        atualizado = (texto.rstrip("\n") + "\n\n" if texto.strip() else "") + bloco + "\n"
    escrever_texto_atomico(caminho, sanitizar_texto_atomico_seguro(atualizado))


def sanitizar_texto_atomico_seguro(texto: str) -> str:
    """Aplica o Airlock sem alterar conteúdo normativo canônico."""
    from .airlock import sanitizar_texto_airlock

    return sanitizar_texto_airlock(texto)


def _resolver_desbloqueios_para_guarda(
    args: Any, desbloqueios: Optional[Mapping[str, str]]
) -> tuple[dict[str, str], Optional[str]]:
    try:
        if desbloqueios is not None:
            resultado: dict[str, str] = {}
            for identificador, motivo in desbloqueios.items():
                chave = str(identificador).strip().upper()
                if not _RE_ID_PETREA.match(chave):
                    raise ValueError(f"identificador de Cláusula Pétrea inválido: {identificador}")
                bruto = str(motivo).strip()
                if len(bruto) < 5:
                    raise ValueError("motivo do desbloqueio pétreo curto")
                resultado[chave] = formalizar_texto_decisor(bruto)
            return resultado, None
        if args is not None:
            return desbloqueios_de_args(args), None
        return {}, None
    except ValueError as exc:
        return {}, str(exc)


def aplicar_guarda_petreas(
    projeto: Union[str, Path],
    ciclo: Union[int, str],
    normativa_path: Optional[Union[str, Path]] = None,
    deliberacao_path: Optional[Union[str, Path]] = None,
    args: Any = None,
    desbloqueios: Optional[Mapping[str, str]] = None,
    *,
    registrar_ponteiro_telemetria: bool = True,
) -> ResultadoGuardaPetreas:
    """Guarda Cláusulas Pétreas; violação sem flag restaura snapshot e retorna 2."""
    caminho_normativa = (
        Path(normativa_path) if normativa_path is not None else Path(projeto) / NORMATIVA_PATH
    )
    delib_path: Optional[Path] = None
    if deliberacao_path is not None:
        delib_path = Path(deliberacao_path)
    else:
        for candidato in _caminho_deliberacao_padrao(projeto, ciclo):
            if candidato.exists():
                delib_path = candidato
                break
        if delib_path is None:
            nome = _nome_ciclo(ciclo)
            delib_path = (
                Path(projeto)
                / "docs"
                / "ciclos"
                / f"ciclo-{nome}"
                / f"deliberacao-ciclo-{nome}.md"
            )
    with travar_petreas(projeto, ciclo):
        snapshot = _carregar_snapshot_ou_cadeia(projeto, ciclo)
        if snapshot is None:
            baseline = capturar_baseline_sem_trava(
                projeto,
                ciclo,
                caminho_normativa,
                registrar_ponteiro_telemetria=registrar_ponteiro_telemetria,
            )
            return ResultadoGuardaPetreas(
                codigo=0,
                bloqueado=False,
                restaurado=False,
                divergencias=(),
                motivo="baseline pétrea inicial capturada",
                snapshot_head=baseline.head,
            )
        texto_atual = ler_normativa(projeto, caminho_normativa)
        divergencias = _divergencias_contra_snapshot(texto_atual, snapshot)
        if not divergencias:
            return ResultadoGuardaPetreas(
                codigo=0,
                bloqueado=False,
                restaurado=False,
                divergencias=(),
                motivo="Cláusulas Pétreas íntegras",
                snapshot_head=str(snapshot.get("head", "")),
            )
        ids_divergentes = sorted(
            {item.split(":", 1)[0] for item in divergencias}
        )
        unlocks, erro_unlock = _resolver_desbloqueios_para_guarda(args, desbloqueios)
        if erro_unlock is not None or any(
            identificador not in unlocks for identificador in ids_divergentes
        ):
            restaurado = restaurar_snapshot_canonico(texto_atual, snapshot)
            escrever_texto_atomico(caminho_normativa, restaurado)
            motivo = erro_unlock or (
                "Cláusula Pétrea alterada sem --desbloquear-petrea válido; "
                "snapshot canônico restaurado"
            )
            return ResultadoGuardaPetreas(
                codigo=CODIGO_BLOQUEIO_PETREA,
                bloqueado=True,
                restaurado=True,
                divergencias=tuple(divergencias),
                ids_desbloqueados=(),
                motivo=motivo,
                snapshot_head=str(snapshot.get("head", "")),
            )
        timestamp = timestamp_iso_local()
        registros: list[str] = []
        for identificador in ids_divergentes:
            registros.append(
                "\n".join(
                    [
                        f"### Desbloqueio de Cláusula Pétrea — {identificador}",
                        f"- **ID:** {identificador}",
                        f"- **Motivo:** {unlocks[identificador]}",
                        "- **Responsável:** operador",
                        f"- **Timestamp:** {timestamp}",
                    ]
                )
            )
        if delib_path is not None:
            _adicionar_ajuste_normativo(delib_path, registros)
        baseline = capturar_baseline_sem_trava(
            projeto,
            ciclo,
            caminho_normativa,
            registrar_ponteiro_telemetria=registrar_ponteiro_telemetria,
            status="DESBLOQUEIO_AUTORIZADO",
        )
        return ResultadoGuardaPetreas(
            codigo=0,
            bloqueado=False,
            restaurado=False,
            divergencias=tuple(divergencias),
            ids_desbloqueados=tuple(ids_divergentes),
            motivo=f"desbloqueio auditado na deliberação ({delib_path})",
            snapshot_head=baseline.head,
        )


def _normalizar_sujeitos(sujeitos: Optional[Union[str, Iterable[str]]]) -> tuple[str, ...]:
    if sujeitos is None:
        return DEFAULT_SUJEITOS_EARS
    if isinstance(sujeitos, str):
        candidatos = [sujeitos]
    else:
        candidatos = [str(item) for item in sujeitos]
    limpos = tuple(item.strip() for item in candidatos if item and item.strip())
    if not limpos:
        return DEFAULT_SUJEITOS_EARS
    return limpos


def _extrair_enunciados_ears(texto: str) -> list[str]:
    enunciados: list[str] = []
    for linha in str(texto).splitlines():
        casou = _RE_ENUNCIADO.match(linha)
        if casou:
            enunciados.append(casou.group(1).strip())
    if enunciados:
        return enunciados
    for linha in str(texto).splitlines():
        limpa = linha.strip()
        if not limpa:
            continue
        limpa = re.sub(r"^[-*]\s*", "", limpa).strip()
        if limpa.startswith("#"):
            continue
        enunciados.append(limpa)
    return enunciados


def validar_sintaxe_ears(
    texto: str,
    sujeitos: Optional[Union[str, Iterable[str]]] = None,
) -> ResultadoEARS:
    """Valida enunciados EARS com sujeito configurável por pack."""
    configurados = _normalizar_sujeitos(sujeitos)
    enunciados = _extrair_enunciados_ears(texto)
    validos: list[str] = []
    invalidos: list[tuple[str, str]] = []
    for enunciado in enunciados:
        if not enunciado:
            continue
        if not _RE_TRIGGER_EARS.match(enunciado):
            invalidos.append(
                (
                    enunciado,
                    "estrutura EARS ausente: use QUANDO/SE seguido de sujeito e DEVE",
                )
            )
            continue
        encontrado = any(
            re.search(
                rf"(?<!\w){re.escape(sujeito)}\s+(?:NÃO\s+)?DEVE\b",
                enunciado,
                re.IGNORECASE,
            )
            for sujeito in configurados
        )
        if encontrado:
            validos.append(enunciado)
            continue
        sujeito_estranho = next(
            (
                sujeito
                for sujeito in SUJEITOS_EARS_CONHECIDOS
                if sujeito not in configurados
                and re.search(
                    rf"(?<!\w){re.escape(sujeito)}\s+(?:NÃO\s+)?DEVE\b",
                    enunciado,
                    re.IGNORECASE,
                )
            ),
            None,
        )
        if sujeito_estranho is not None:
            invalidos.append(
                (
                    enunciado,
                    f"sujeito EARS não autorizado pelo pack: {sujeito_estranho}",
                )
            )
        else:
            invalidos.append(
                (
                    enunciado,
                    "sujeito EARS configurado ausente antes de DEVE/NÃO DEVE",
                )
            )
    return ResultadoEARS(
        sujeitos=configurados,
        validos=tuple(validos),
        invalidos=tuple(invalidos),
    )
