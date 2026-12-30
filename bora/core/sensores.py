"""Barramento universal de sensores CLI, baseline de métricas e guardas nativos."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import sys
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional, Sequence, Union

from .caminhos import (
    caminho_estado_protegido,
    escrever_texto_atomico,
    timestamp_iso_local,
    travar_arquivo_exclusivo,
)
from .config import ConfigProjeto, carregar_config
from .evidencias import (
    sha256_arquivo,
    verificar_integridade_evidencias,
)
from . import packs as _mod_packs

PackCarregado = _mod_packs.PackCarregado
carregar_pack = _mod_packs.carregar_pack
from .pauta import caminho_fatos_confirmados
from .runner import (
    STATUS_FERRAMENTA_AUSENTE as STATUS_RUNNER_AUSENTE,
    executar_ferramenta_opcional,
)

SCHEMA_VERSION = 1
ORIGEM_EXECUTAR_SENSORES = "bora.core.sensores:executar_sensores_volta"
ORIGEM_BASELINE_METRICAS = "bora.core.sensores:baseline_metricas_protegida"
ORIGEM_GUARDA_CONFIG = "bora.core.sensores:guarda_config_bora_toml"

HASH_GENESIS = "0" * 64
NOME_CADEIA_BASELINE = "baseline-metricas.jsonl"
NOME_HEAD_BASELINE = "baseline-metricas.head"
NOME_LOCK_BASELINE = "baseline-metricas.lock"
NOME_SNAPSHOT_CONFIG = "bora-toml-snapshot.json"

STATUS_LIMPO = "LIMPO"
STATUS_APROVADO = "APROVADO"
STATUS_ALERTA = "ALERTA"
STATUS_BLOQUEADO = "BLOQUEADO"
STATUS_NAO_APLICAVEL = "NAO_APLICAVEL"
STATUS_FERRAMENTA_AUSENTE = "FERRAMENTA_AUSENTE"

STATUS_SENSOR_VALIDOS = (
    STATUS_APROVADO,
    STATUS_LIMPO,
    STATUS_ALERTA,
    STATUS_BLOQUEADO,
    STATUS_NAO_APLICAVEL,
    STATUS_FERRAMENTA_AUSENTE,
)

CODIGO_BLOQUEIO = 2
CAMPOS_CONTRATO_SENSOR = (
    "schema_version",
    "origem",
    "hash_referencia",
    "timestamp_iso_local",
    "selo",
    "status",
    "metricas",
    "detalhes",
    "fis",
)

_RE_HASH = re.compile(r"^[0-9a-f]{64}$")
_RE_INCERTEZA = re.compile(
    r"(INCERTEZA_FACTUAL|INLEGIVEL|ILEGIVEL|ILEGÍVEL|INCERTA|BORRAD[OA])",
    re.IGNORECASE,
)
_RE_ID_INCERTEZA = re.compile(r"\b[A-Z]{2,}-\d{3}\b")
_RE_NUMERO_TOKEN = re.compile(r"\d[\d.,]*")
_RE_PLACEHOLDER = re.compile(
    r"(?i)(TBD|TODO|\?\?\?|a\s+confirmar|pendente|preencher|preenchimento)"
)
_EXTENSOES_PRODUCAO_PADRAO = (
    ".md",
    ".typ",
    ".txt",
    ".json",
    ".csv",
    ".svg",
    ".pdf",
    ".yaml",
    ".yml",
    ".html",
)
_DIRETORIOS_PRODUCAO_PADRAO = ("modelo", "saida")


def _nome_ciclo(ciclo: Union[int, str]) -> str:
    return f"{ciclo:02d}" if isinstance(ciclo, int) else str(ciclo)


def _json_canonico(dados: Any) -> str:
    return json.dumps(dados, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _sha256_texto(texto: str) -> str:
    return hashlib.sha256(texto.encode("utf-8")).hexdigest()


def _fis_id(rotulo: str) -> str:
    return f"FIS-{int(_sha256_texto(rotulo)[:8], 16) % 1000:03d}"


@dataclass(frozen=True)
class ValidacaoSensor:
    """Resultado da validação do contrato JSON de um sensor CLI."""

    ok: bool
    erros: tuple[str, ...] = ()

    def __bool__(self) -> bool:
        return self.ok

    def to_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "erros": list(self.erros)}


@dataclass(frozen=True)
class ResultadoSensor:
    """Resultado normalizado de um sensor CLI."""

    nome: str
    origem: str
    status: str
    status_original: str
    selo: str
    metricas: Mapping[str, float] = field(default_factory=dict)
    detalhes: tuple[str, ...] = ()
    achados: tuple[Mapping[str, Any], ...] = ()
    fis: tuple[str, ...] = ()
    modo: str = "consultivo"
    bloqueado: bool = False
    alerta: bool = False
    ferramenta_ausente: bool = False
    erro: Optional[str] = None
    caminho_script: Optional[Path] = None
    returncode: Optional[int] = None
    duracao_s: float = 0.0
    envelope: Mapping[str, Any] = field(default_factory=dict)

    def __bool__(self) -> bool:
        return not self.bloqueado

    def __getitem__(self, chave: str) -> Any:
        return self.to_dict()[chave]

    def get(self, chave: str, padrao: Any = None) -> Any:
        return self.to_dict().get(chave, padrao)

    def to_dict(self) -> dict[str, Any]:
        return {
            "nome": self.nome,
            "origem": self.origem,
            "status": self.status,
            "status_original": self.status_original,
            "selo": self.selo,
            "metricas": dict(self.metricas),
            "detalhes": list(self.detalhes),
            "achados": [dict(item) for item in self.achados],
            "fis": list(self.fis),
            "modo": self.modo,
            "bloqueado": self.bloqueado,
            "alerta": self.alerta,
            "ferramenta_ausente": self.ferramenta_ausente,
            "erro": self.erro,
            "caminho_script": (
                str(self.caminho_script) if self.caminho_script is not None else None
            ),
            "returncode": self.returncode,
            "duracao_s": self.duracao_s,
            "envelope": dict(self.envelope),
        }


@dataclass(frozen=True)
class ResultadoSensoresVolta:
    """Resultado agregado da execução de sensores e guardas de uma volta."""

    status: str
    bloqueado: bool
    ok: bool
    resultados: tuple[ResultadoSensor, ...] = ()
    guardas: tuple[Mapping[str, Any], ...] = ()
    fis: tuple[str, ...] = ()
    achados: tuple[Mapping[str, Any], ...] = ()
    cache_hit: bool = False
    cache_key: Optional[str] = None
    baseline: Optional[Mapping[str, Any]] = None
    erro: Optional[str] = None
    envelope: Mapping[str, Any] = field(default_factory=dict)

    @property
    def codigo(self) -> int:
        return CODIGO_BLOQUEIO if self.bloqueado else 0

    def __int__(self) -> int:
        return self.codigo

    def __bool__(self) -> bool:
        return self.ok

    def __getitem__(self, chave: str) -> Any:
        return self.to_dict()[chave]

    def get(self, chave: str, padrao: Any = None) -> Any:
        return self.to_dict().get(chave, padrao)

    def to_dict(self) -> dict[str, Any]:
        base = {
            "schema_version": SCHEMA_VERSION,
            "origem": ORIGEM_EXECUTAR_SENSORES,
            "hash_referencia": self.envelope.get("hash_referencia", ""),
            "timestamp_iso_local": self.envelope.get(
                "timestamp_iso_local", timestamp_iso_local()
            ),
            "status": self.status,
            "bloqueado": self.bloqueado,
            "ok": self.ok,
            "codigo": self.codigo,
            "resultados": [item.to_dict() for item in self.resultados],
            "guardas": [dict(item) for item in self.guardas],
            "fis": list(self.fis),
            "achados": [dict(item) for item in self.achados],
            "cache_hit": self.cache_hit,
            "cache_key": self.cache_key,
            "baseline": dict(self.baseline) if self.baseline else None,
            "erro": self.erro,
        }
        base.update({"envelope": dict(self.envelope)})
        return base


@dataclass(frozen=True)
class ResultadoBaseline:
    """Resultado da leitura/atualização da baseline append-only de métricas."""

    ok: bool
    status: str
    bloqueado: bool = False
    fis: tuple[str, ...] = ()
    omissoes: tuple[str, ...] = ()
    metricas_atuais: Mapping[str, float] = field(default_factory=dict)
    metricas_baseline: Mapping[str, float] = field(default_factory=dict)
    registros: int = 0
    hash_head: str = ""
    caminho: Optional[Path] = None
    erro: Optional[str] = None
    envelope: Mapping[str, Any] = field(default_factory=dict)

    @property
    def codigo(self) -> int:
        return CODIGO_BLOQUEIO if self.bloqueado else 0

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
            "origem": ORIGEM_BASELINE_METRICAS,
            "hash_referencia": self.hash_head,
            "timestamp_iso_local": self.envelope.get(
                "timestamp_iso_local", timestamp_iso_local()
            ),
            "status": self.status,
            "ok": self.ok,
            "bloqueado": self.bloqueado,
            "codigo": self.codigo,
            "fis": list(self.fis),
            "omissoes": list(self.omissoes),
            "metricas_atuais": dict(self.metricas_atuais),
            "metricas_baseline": dict(self.metricas_baseline),
            "registros": self.registros,
            "hash_head": self.hash_head,
            "caminho": str(self.caminho) if self.caminho is not None else None,
            "erro": self.erro,
        }


def _validar_metricas(metricas: Any) -> tuple[bool, str]:
    if not isinstance(metricas, Mapping):
        return False, "metricas deve ser objeto JSON"
    for chave, valor in metricas.items():
        if not isinstance(chave, str) or not chave.strip():
            return False, "metricas contém chave inválida"
        if isinstance(valor, bool) or not isinstance(valor, (int, float)):
            return False, f"metrica {chave} não é numérica"
    return True, ""


def validar_resposta_sensor(dados: Any) -> ValidacaoSensor:
    """Valida o contrato JSON padronizado de sensor (schema_version=1)."""
    erros: list[str] = []
    if not isinstance(dados, Mapping):
        return ValidacaoSensor(False, ("resposta do sensor não é objeto JSON",))
    for campo in CAMPOS_CONTRATO_SENSOR:
        if campo not in dados:
            erros.append(f"campo obrigatório ausente: {campo}")
    if "schema_version" in dados:
        versao = dados["schema_version"]
        if isinstance(versao, bool) or versao != SCHEMA_VERSION:
            erros.append("schema_version deve ser 1")
    if "origem" in dados and (
        not isinstance(dados["origem"], str) or not dados["origem"].strip()
    ):
        erros.append("origem deve ser string não vazia")
    if "hash_referencia" in dados and not isinstance(dados["hash_referencia"], str):
        erros.append("hash_referencia deve ser string")
    if "timestamp_iso_local" in dados:
        carimbo = dados["timestamp_iso_local"]
        if not isinstance(carimbo, str):
            erros.append("timestamp_iso_local deve ser string ISO 8601")
        else:
            try:
                parseado = datetime.fromisoformat(carimbo)
                if parseado.utcoffset() is None:
                    erros.append("timestamp_iso_local sem offset de fuso")
            except ValueError:
                erros.append("timestamp_iso_local inválido")
    if "selo" in dados and (
        not isinstance(dados["selo"], str) or not dados["selo"].strip()
    ):
        erros.append("selo deve ser string não vazia")
    if "status" in dados and dados["status"] not in STATUS_SENSOR_VALIDOS:
        erros.append(f"status inválido: {dados['status']!r}")
    if "metricas" in dados:
        ok_metricas, motivo = _validar_metricas(dados["metricas"])
        if not ok_metricas:
            erros.append(motivo)
    if "detalhes" in dados:
        detalhes = dados["detalhes"]
        if not isinstance(detalhes, list) or not all(
            isinstance(item, str) for item in detalhes
        ):
            erros.append("detalhes deve ser lista de strings")
    if "fis" in dados:
        fis = dados["fis"]
        if not isinstance(fis, list):
            erros.append("fis deve ser lista")
        else:
            for indice, item in enumerate(fis):
                if isinstance(item, str):
                    if not item.strip():
                        erros.append(f"fis[{indice}] vazio")
                elif isinstance(item, Mapping):
                    if not isinstance(item.get("titulo"), str) or not item.get(
                        "titulo"
                    ).strip():
                        erros.append(f"fis[{indice}] sem titulo")
                    for campo in ("evidencia", "exigencia"):
                        if campo in item and not isinstance(item[campo], str):
                            erros.append(f"fis[{indice}].{campo} deve ser string")
                else:
                    erros.append(f"fis[{indice}] deve ser objeto ou string")
    return ValidacaoSensor(not erros, tuple(erros))


def _normalizar_achados(
    brutos: Iterable[Any],
    *,
    origem: str,
    nome: str,
    prefixo_rotulo: str = "",
) -> tuple[dict[str, Any], ...]:
    achados: list[dict[str, Any]] = []
    for indice, item in enumerate(brutos):
        if isinstance(item, str):
            base = {
                "titulo": item,
                "evidencia": "",
                "exigencia": "",
            }
        elif isinstance(item, Mapping):
            base = {
                "titulo": str(item.get("titulo", "")).strip(),
                "evidencia": str(item.get("evidencia", "")),
                "exigencia": str(item.get("exigencia", "")),
            }
            for chave in ("codigo", "regra", "selo"):
                if chave in item and isinstance(item[chave], str):
                    base[chave] = item[chave]
        else:
            base = {"titulo": str(item), "evidencia": "", "exigencia": ""}
        rotulo = "|".join(
            [
                prefixo_rotulo,
                origem,
                nome,
                str(indice),
                base.get("titulo", ""),
                base.get("evidencia", ""),
            ]
        )
        identificador = _fis_id(rotulo)
        base.setdefault("id", identificador)
        if not re.fullmatch(r"FIS-\d{3}", str(base["id"])):
            base["id"] = identificador
        achados.append(base)
    return tuple(achados)


def _ids_fis(achados: Iterable[Mapping[str, Any]]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(str(item.get("id")) for item in achados if item.get("id")))


def _resultado_sensor_bloqueado(
    nome: str,
    origem: str,
    motivo: str,
    *,
    modo: str,
    caminho_script: Optional[Path] = None,
    status: str = STATUS_BLOQUEADO,
    codigo_achado: str = "CONTRATO_SENSOR_INVALIDO",
) -> ResultadoSensor:
    achado = {
        "titulo": motivo,
        "evidencia": "",
        "exigencia": "Corrigir o sensor para respeitar o contrato JSON do BORÁ.",
        "codigo": codigo_achado,
        "id": _fis_id(f"{origem}:{nome}:{motivo}:{codigo_achado}"),
    }
    return ResultadoSensor(
        nome=nome,
        origem=origem,
        status=status,
        status_original=status,
        selo="STATUS_SENSOR_BLOQUEADO",
        achados=(achado,),
        fis=(str(achado["id"]),),
        modo=modo,
        bloqueado=status == STATUS_BLOQUEADO,
        alerta=status == STATUS_ALERTA,
        ferramenta_ausente=status == STATUS_FERRAMENTA_AUSENTE,
        erro=motivo,
        caminho_script=caminho_script,
        envelope={
            "schema_version": SCHEMA_VERSION,
            "origem": origem,
            "hash_referencia": "",
            "timestamp_iso_local": timestamp_iso_local(),
            "status": status,
        },
    )


def _interpretar_resposta_sensor(
    nome: str,
    dados: Any,
    *,
    modo: str,
    estrito: bool,
    caminho_script: Optional[Path],
    returncode: Optional[int] = None,
    duracao_s: float = 0.0,
    origem_fallback: str = "sensor",
) -> ResultadoSensor:
    validacao = validar_resposta_sensor(dados)
    if not validacao.ok:
        motivo = "contrato JSON inválido: " + "; ".join(validacao.erros)
        return _resultado_sensor_bloqueado(
            nome,
            origem_fallback,
            motivo,
            modo=modo,
            caminho_script=caminho_script,
            status=STATUS_BLOQUEADO,
        )
    status_original = str(dados["status"])
    origem = str(dados["origem"])
    selo = str(dados["selo"])
    metricas = {
        str(chave): float(valor) if isinstance(valor, float) else int(valor)
        for chave, valor in dict(dados["metricas"]).items()
    }
    detalhes = tuple(str(item) for item in dados["detalhes"])
    achados = _normalizar_achados(
        dados["fis"],
        origem=origem,
        nome=nome,
        prefixo_rotulo=f"{nome}_{selo}",
    )
    status = status_original
    bloqueado = status == STATUS_BLOQUEADO
    alerta = status == STATUS_ALERTA
    ausente = status == STATUS_FERRAMENTA_AUSENTE
    if status == STATUS_ALERTA and (modo == "bloqueante" or estrito):
        status = STATUS_BLOQUEADO
        bloqueado = True
        extra = {
            "titulo": (
                "ALERTA promovido a BLOQUEADO por modo bloqueante/--estrito"
            ),
            "evidencia": f"sensor {nome}",
            "exigencia": "Resolver o alerta antes do commit.",
            "codigo": "ALERTA_PROMOVIDO",
            "id": _fis_id(f"promocao:{origem}:{nome}:{selo}"),
        }
        achados = achados + (extra,)
    if status == STATUS_FERRAMENTA_AUSENTE and (modo == "bloqueante" or estrito):
        bloqueado = True
        extra = {
            "titulo": "FERRAMENTA_AUSENTE não pode ser mascarada como limpo",
            "evidencia": f"sensor {nome}",
            "exigencia": "Instalar a ferramenta opcional ou dispensar o sensor.",
            "codigo": "FERRAMENTA_AUSENTE",
            "id": _fis_id(f"ausente:{origem}:{nome}"),
        }
        achados = achados + (extra,)
    if status == STATUS_BLOQUEADO and not achados:
        extra = {
            "titulo": f"Sensor {nome} retornou BLOQUEADO",
            "evidencia": origem,
            "exigencia": "Corrigir as divergências apontadas pelo sensor.",
            "codigo": "SENSOR_BLOQUEADO",
            "id": _fis_id(f"bloqueado:{origem}:{nome}:{selo}"),
        }
        achados = achados + (extra,)
    if status == STATUS_ALERTA and not achados:
        extra = {
            "titulo": f"Sensor {nome} retornou ALERTA",
            "evidencia": origem,
            "exigencia": "Avaliar o alerta do sensor.",
            "codigo": "SENSOR_ALERTA",
            "id": _fis_id(f"alerta:{origem}:{nome}:{selo}"),
        }
        achados = achados + (extra,)
    envelope = dict(dados)
    envelope["status"] = status
    envelope["status_original"] = status_original
    return ResultadoSensor(
        nome=nome,
        origem=origem,
        status=status,
        status_original=status_original,
        selo=selo,
        metricas=metricas,
        detalhes=detalhes,
        achados=achados,
        fis=_ids_fis(achados),
        modo=modo,
        bloqueado=bloqueado or status == STATUS_BLOQUEADO,
        alerta=alerta and not bloqueado,
        ferramenta_ausente=ausente,
        erro=(
            "sensor retornou BLOQUEADO"
            if bloqueado
            else None
        ),
        caminho_script=caminho_script,
        returncode=returncode,
        duracao_s=duracao_s,
        envelope=envelope,
    )


def _argv_sensor(script: Path) -> tuple[str, list[str]]:
    if script.suffix.lower() == ".py":
        return sys.executable, [str(script)]
    return str(script), []


def _executar_contrato_sensor(
    *,
    nome: str,
    script: Path,
    modo: str,
    projeto: Path,
    ciclo: Union[int, str],
    diff_texto: str,
    evidencias_arg: str,
    timeout_s: float,
    estrito: bool,
) -> ResultadoSensor:
    executavel, prefixo = _argv_sensor(script)
    args = [
        *prefixo,
        "--projeto",
        str(projeto),
        "--diff",
        diff_texto,
        "--evidencias",
        evidencias_arg,
        "--ciclo",
        _nome_ciclo(ciclo),
    ]
    resultado = executar_ferramenta_opcional(
        executavel, args, cwd=projeto, timeout=timeout_s
    )
    if resultado.status == STATUS_RUNNER_AUSENTE:
        return _resultado_sensor_bloqueado(
            nome,
            f"sensor:{nome}",
            "ferramenta ausente para executar sensor",
            modo=modo,
            caminho_script=script,
            status=STATUS_FERRAMENTA_AUSENTE,
            codigo_achado="FERRAMENTA_AUSENTE",
        )
    saida = (resultado.stdout or "").strip()
    dados: Any = None
    if saida:
        try:
            dados = json.loads(saida)
        except json.JSONDecodeError:
            dados = None
    if dados is None:
        motivo = (
            f"sensor retornou código {resultado.returncode} sem JSON válido"
            if resultado.returncode != 0 or not saida
            else "saída do sensor não é JSON válido"
        )
        sensor = _resultado_sensor_bloqueado(
            nome,
            f"sensor:{nome}",
            motivo,
            modo=modo,
            caminho_script=script,
        )
        return ResultadoSensor(
            **{**sensor.__dict__, "returncode": resultado.returncode, "duracao_s": resultado.duracao_s}
        )
    sensor = _interpretar_resposta_sensor(
        nome,
        dados,
        modo=modo,
        estrito=estrito,
        caminho_script=script,
        returncode=resultado.returncode,
        duracao_s=resultado.duracao_s,
        origem_fallback=f"sensor:{nome}",
    )
    if resultado.returncode not in (0, None) and sensor.status in (
        STATUS_APROVADO,
        STATUS_LIMPO,
    ):
        motivo = f"sensor retornou código {resultado.returncode} com status limpo"
        return _resultado_sensor_bloqueado(
            nome,
            sensor.origem,
            motivo,
            modo=modo,
            caminho_script=script,
        )
    return sensor


def _caminho_seguro_em(base: Path, relativo: Any) -> Optional[Path]:
    if not isinstance(relativo, str) or not relativo.strip():
        return None
    texto = relativo.strip()
    if os.path.isabs(texto) or "\\" in texto:
        return None
    bruto = Path(texto)
    if any(parte == ".." for parte in bruto.parts):
        return None
    candidato = base / bruto
    try:
        resolvido = candidato.resolve(strict=False)
        base_resolvida = base.resolve()
    except OSError:
        return None
    if resolvido != base_resolvida and base_resolvida not in resolvido.parents:
        return None
    if candidato.is_symlink() or not candidato.is_file():
        return None
    return candidato


def _executar_guardas_custom(
    projeto: Path,
    ciclo: Union[int, str],
    guardas_config: Sequence[Mapping[str, Any]],
    guardas_pack: Sequence[Mapping[str, Any]],
    *,
    pack: Optional[PackCarregado] = None,
    permitir_scripts_pack: bool = False,
    diff_texto: str,
    evidencias_arg: str,
    estrito: bool,
    timeout_padrao_s: float,
) -> tuple[ResultadoSensor, ...]:
    resultados: list[ResultadoSensor] = []
    pack_embutido = bool(pack.embutido) if pack is not None else False
    pack_diretorio = pack.diretorio if pack is not None else None
    for indice, item in enumerate(guardas_pack):
        if not isinstance(item, Mapping):
            continue
        nome = str(item.get("nome") or item.get("id") or f"guarda_custom_pack_{indice}")
        modo = str(item.get("modo") or "consultivo").strip().lower()
        if modo not in ("consultivo", "bloqueante"):
            modo = "consultivo"
        origem_guarda = f"guarda_custom:{nome}"
        proibidos = sorted(
            _mod_packs.CAMPOS_SCRIPT_PROIBIDOS.intersection(item.keys())
        )
        if proibidos:
            resultados.append(
                _resultado_sensor_bloqueado(
                    nome,
                    origem_guarda,
                    "guarda customizada de pack não aceita comando livre: "
                    + ", ".join(proibidos),
                    modo=modo,
                    codigo_achado="GUARDA_SCRIPT_NAO_AUTORIZADO",
                )
            )
            continue
        script_rel = item.get("script")
        if not isinstance(script_rel, str) or not script_rel.strip():
            resultados.append(
                _resultado_sensor_bloqueado(
                    nome,
                    origem_guarda,
                    "guarda customizada de pack exige script relativo declarado",
                    modo=modo,
                    codigo_achado="GUARDA_SCRIPT_NAO_AUTORIZADO",
                )
            )
            continue
        if not pack_embutido and not permitir_scripts_pack:
            resultados.append(
                _resultado_sensor_bloqueado(
                    nome,
                    origem_guarda,
                    "guarda customizada de pack externo exige "
                    "[dominio].permitir_scripts_pack = true",
                    modo=modo,
                    codigo_achado="GUARDA_PACK_SEM_OPTIN",
                )
            )
            continue
        if pack_diretorio is None:
            resultados.append(
                _resultado_sensor_bloqueado(
                    nome,
                    origem_guarda,
                    "pack sem diretório para resolver script de guarda customizada",
                    modo=modo,
                    codigo_achado="GUARDA_SCRIPT_NAO_AUTORIZADO",
                )
            )
            continue
        script = _caminho_seguro_em(Path(pack_diretorio), script_rel)
        if script is None:
            resultados.append(
                _resultado_sensor_bloqueado(
                    nome,
                    origem_guarda,
                    f"script inválido ou traversal: {script_rel!r}",
                    modo=modo,
                    codigo_achado="GUARDA_SCRIPT_NAO_AUTORIZADO",
                )
            )
            continue
        sha_decl = item.get("sha256", item.get("sha256_declarado"))
        if sha_decl is not None:
            if not isinstance(sha_decl, str) or not re.fullmatch(
                r"[0-9a-fA-F]{64}", sha_decl.strip()
            ):
                resultados.append(
                    _resultado_sensor_bloqueado(
                        nome,
                        origem_guarda,
                        "sha256 do script de guarda customizado inválido",
                        modo=modo,
                        caminho_script=script,
                        codigo_achado="GUARDA_SHA256_INVALIDO",
                    )
                )
                continue
            if sha256_arquivo(script) != sha_decl.strip().lower():
                resultados.append(
                    _resultado_sensor_bloqueado(
                        nome,
                        origem_guarda,
                        "sha256 do script de guarda customizado divergente",
                        modo=modo,
                        caminho_script=script,
                        codigo_achado="GUARDA_SHA256_DIVERGENTE",
                    )
                )
                continue
        elif not pack_embutido:
            resultados.append(
                _resultado_sensor_bloqueado(
                    nome,
                    origem_guarda,
                    "pack externo exige sha256 do script da guarda customizada",
                    modo=modo,
                    caminho_script=script,
                    codigo_achado="GUARDA_SCRIPT_NAO_AUTORIZADO",
                )
            )
            continue
        timeout = item.get("timeout_s", timeout_padrao_s)
        try:
            timeout_val = float(timeout)
        except (TypeError, ValueError):
            timeout_val = timeout_padrao_s
        resultados.append(
            _executar_contrato_sensor(
                nome=nome,
                script=script,
                modo=modo,
                projeto=projeto,
                ciclo=ciclo,
                diff_texto=diff_texto,
                evidencias_arg=evidencias_arg,
                timeout_s=timeout_val,
                estrito=estrito,
            )
        )
    for indice, item in enumerate(guardas_config):
        if not isinstance(item, Mapping):
            continue
        nome = str(item.get("nome") or item.get("id") or f"guarda_custom_{indice}")
        modo = str(item.get("modo") or "consultivo").strip().lower()
        if modo not in ("consultivo", "bloqueante"):
            modo = "consultivo"
        script_rel = item.get("script")
        if isinstance(script_rel, str) and script_rel.strip():
            script = _caminho_seguro_em(projeto, script_rel)
            if script is None:
                resultados.append(
                    _resultado_sensor_bloqueado(
                        nome,
                        f"guarda_custom:{nome}",
                        f"script inválido ou traversal: {script_rel!r}",
                        modo=modo,
                    )
                )
                continue
            sha_decl = item.get("sha256")
            if isinstance(sha_decl, str) and re.fullmatch(
                r"[0-9a-fA-F]{64}", sha_decl.strip()
            ):
                if sha256_arquivo(script) != sha_decl.strip().lower():
                    resultados.append(
                        _resultado_sensor_bloqueado(
                            nome,
                            f"guarda_custom:{nome}",
                            "sha256 do script de guarda customizado divergente",
                            modo=modo,
                            caminho_script=script,
                        )
                    )
                    continue
        else:
            comando = item.get("cmd", item.get("comando"))
            if not comando:
                resultados.append(
                    _resultado_sensor_bloqueado(
                        nome,
                        f"guarda_custom:{nome}",
                        "guarda customizada sem script/cmd declarado",
                        modo=modo,
                    )
                )
                continue
            tokens = (
                shlex.split(comando) if isinstance(comando, str) else [str(x) for x in comando]
            )
            if not tokens:
                resultados.append(
                    _resultado_sensor_bloqueado(
                        nome,
                        f"guarda_custom:{nome}",
                        "comando de guarda customizada vazio",
                        modo=modo,
                    )
                )
                continue
            temp = Path(tokens[0])
            if temp.is_absolute() and temp.suffix.lower() == ".py":
                script = temp
            else:
                # usa executar_ferramenta_opcional pela resolução via PATH
                res, motivo_guard = _executar_comando_guard_custom(
                    tokens,
                    projeto=projeto,
                    ciclo=ciclo,
                    diff_texto=diff_texto,
                    evidencias_arg=evidencias_arg,
                    timeout_s=float(item.get("timeout_s", timeout_padrao_s)),
                )
                if motivo_guard == "AUSENTE":
                    resultados.append(
                        _resultado_sensor_bloqueado(
                            nome,
                            f"guarda_custom:{nome}",
                            "ferramenta da guarda customizada ausente",
                            modo=modo,
                            status=STATUS_FERRAMENTA_AUSENTE,
                            codigo_achado="FERRAMENTA_AUSENTE",
                        )
                    )
                elif motivo_guard == "INVALIDO":
                    resultados.append(
                        _resultado_sensor_bloqueado(
                            nome,
                            f"guarda_custom:{nome}",
                            "guarda customizada não retornou JSON válido",
                            modo=modo,
                        )
                    )
                else:
                    resultados.append(
                        _interpretar_resposta_sensor(
                            nome,
                            res,
                            modo=modo,
                            estrito=estrito,
                            caminho_script=None,
                            origem_fallback=f"guarda_custom:{nome}",
                        )
                    )
                continue
        timeout = item.get("timeout_s", timeout_padrao_s)
        try:
            timeout_val = float(timeout)
        except (TypeError, ValueError):
            timeout_val = timeout_padrao_s
        resultados.append(
            _executar_contrato_sensor(
                nome=nome,
                script=script,
                modo=modo,
                projeto=projeto,
                ciclo=ciclo,
                diff_texto=diff_texto,
                evidencias_arg=evidencias_arg,
                timeout_s=timeout_val,
                estrito=estrito,
            )
        )
    return tuple(resultados)


def _executar_comando_guard_custom(
    tokens: Sequence[str],
    *,
    projeto: Path,
    ciclo: Union[int, str],
    diff_texto: str,
    evidencias_arg: str,
    timeout_s: float,
) -> tuple[Any, Optional[str]]:
    args = [
        *tokens[1:],
        "--projeto",
        str(projeto),
        "--diff",
        diff_texto,
        "--evidencias",
        evidencias_arg,
        "--ciclo",
        _nome_ciclo(ciclo),
    ]
    resultado = executar_ferramenta_opcional(
        tokens[0], args, cwd=projeto, timeout=timeout_s
    )
    if resultado.status == STATUS_RUNNER_AUSENTE:
        return None, "AUSENTE"
    saida = (resultado.stdout or "").strip()
    if not saida:
        return None, "INVALIDO"
    try:
        return json.loads(saida), None
    except json.JSONDecodeError:
        return None, "INVALIDO"


def caminho_baseline_metricas(
    projeto: Union[str, Path], ciclo: Union[int, str]
) -> Path:
    return caminho_estado_protegido(projeto, ciclo, NOME_CADEIA_BASELINE)


def caminho_head_baseline_metricas(
    projeto: Union[str, Path], ciclo: Union[int, str]
) -> Path:
    return caminho_estado_protegido(projeto, ciclo, NOME_HEAD_BASELINE)


def caminho_lock_baseline_metricas(
    projeto: Union[str, Path], ciclo: Union[int, str]
) -> Path:
    return caminho_estado_protegido(projeto, ciclo, NOME_LOCK_BASELINE)


def _hash_registro_baseline(registro: Mapping[str, Any]) -> str:
    carga = {
        "hash_anterior": registro.get("hash_anterior"),
        "sensor": registro.get("sensor", ""),
        "metricas": registro.get("metricas", {}),
        "ciclo": registro.get("ciclo", ""),
    }
    return _sha256_texto(_json_canonico(carga))


def _ler_cadeia_baseline(
    caminho: Path, caminho_head: Path
) -> tuple[Optional[list[dict[str, Any]]], Optional[str]]:
    if not caminho.exists():
        if caminho_head.exists():
            return None, "head órfão sem cadeia de baseline"
        return None, None
    try:
        texto = caminho.read_text(encoding="utf-8")
    except OSError as exc:
        return None, f"falha ao ler baseline: {type(exc).__name__}"
    registros: list[dict[str, Any]] = []
    hash_anterior = HASH_GENESIS
    for numero, bruta in enumerate(texto.splitlines(), start=1):
        if not bruta.strip():
            continue
        try:
            registro = json.loads(bruta)
        except json.JSONDecodeError:
            return None, f"baseline corrompida na linha {numero}"
        if not isinstance(registro, dict):
            return None, f"registro inválido na linha {numero}"
        for campo in (
            "schema_version",
            "origem",
            "hash_referencia",
            "timestamp_iso_local",
            "status",
            "sensor",
            "metricas",
            "hash_anterior",
            "hash_conteudo",
        ):
            if campo not in registro:
                return None, f"campo {campo} ausente na linha {numero}"
        if registro["schema_version"] != SCHEMA_VERSION:
            return None, f"schema_version inválido na linha {numero}"
        if registro["hash_anterior"] != hash_anterior:
            return None, f"encadeamento rompido na linha {numero}"
        ok_metricas, motivo = _validar_metricas(registro["metricas"])
        if not ok_metricas:
            return None, f"métricas inválidas na linha {numero}: {motivo}"
        esperado = _hash_registro_baseline(registro)
        if registro["hash_conteudo"] != esperado:
            return None, f"hash_conteudo corrupto na linha {numero}"
        if registro["hash_referencia"] != registro["hash_conteudo"]:
            return None, f"hash_referencia diverge na linha {numero}"
        hash_anterior = str(registro["hash_conteudo"])
        registros.append(registro)
    if not registros:
        return None, "cadeia de baseline vazia"
    if not caminho_head.exists():
        return None, "head da baseline ausente"
    try:
        head = caminho_head.read_text(encoding="utf-8").strip().lower()
    except OSError:
        return None, "head da baseline ilegível"
    if not _RE_HASH.fullmatch(head):
        return None, "head da baseline inválido"
    if head != hash_anterior:
        return None, "head da baseline diverge da cadeia"
    return registros, None


def verificar_omissao_componente(
    metricas_atuais: Mapping[str, float],
    metricas_baseline: Mapping[str, float],
) -> tuple[str, ...]:
    """Retorna métricas que sumiram ou caíram frente à baseline."""
    omissoes: list[str] = []
    for chave, valor_baseline in sorted(metricas_baseline.items()):
        if chave not in metricas_atuais:
            omissoes.append(chave)
            continue
        valor_atual = metricas_atuais.get(chave)
        try:
            if float(valor_atual) < float(valor_baseline):
                omissoes.append(chave)
        except (TypeError, ValueError):
            omissoes.append(chave)
    return tuple(omissoes)


def _ultima_metrica_por_sensor(
    registros: Sequence[Mapping[str, Any]],
) -> dict[str, dict[str, float]]:
    ultimas: dict[str, dict[str, float]] = {}
    for registro in registros:
        sensor = str(registro.get("sensor", "__global__"))
        ultimas[sensor] = {
            str(chave): valor
            for chave, valor in dict(registro.get("metricas", {})).items()
        }
    return ultimas


def baseline_metricas_protegida(
    projeto: Union[str, Path] = ".",
    ciclo: Union[int, str] = "01",
    metricas: Optional[Mapping[str, float]] = None,
    sensor: str = "",
    atualizar: bool = True,
) -> ResultadoBaseline:
    """Lê/atualiza baseline append-only encadeada fora da árvore (fail-closed)."""
    raiz = Path(projeto).resolve()
    caminho = caminho_baseline_metricas(raiz, ciclo)
    caminho_head = caminho_head_baseline_metricas(raiz, ciclo)
    caminho_lock = caminho_lock_baseline_metricas(raiz, ciclo)
    chave_sensor = str(sensor or "__global__")
    with travar_arquivo_exclusivo(caminho_lock, bloquear=True):
        registros, erro = _ler_cadeia_baseline(caminho, caminho_head)
        if erro is not None:
            fis = (_fis_id(f"baseline-corrompida:{erro}"),)
            return ResultadoBaseline(
                ok=False,
                status=STATUS_BLOQUEADO,
                bloqueado=True,
                fis=fis,
                caminho=caminho,
                erro=erro,
                envelope={"timestamp_iso_local": timestamp_iso_local()},
            )
        if metricas is None:
            if not registros:
                return ResultadoBaseline(
                    ok=False,
                    status=STATUS_BLOQUEADO,
                    bloqueado=True,
                    fis=(_fis_id("baseline-ausente"),),
                    caminho=caminho,
                    erro="baseline de métricas ausente",
                    envelope={"timestamp_iso_local": timestamp_iso_local()},
                )
            ultimas = _ultima_metrica_por_sensor(registros)
            atuais = ultimas.get(chave_sensor, {})
            return ResultadoBaseline(
                ok=True,
                status="VALIDO",
                metricas_atuais=atuais,
                metricas_baseline=atuais,
                registros=len(registros),
                hash_head=str(registros[-1]["hash_conteudo"]),
                caminho=caminho,
                envelope={
                    "timestamp_iso_local": timestamp_iso_local(),
                    "hash_referencia": str(registros[-1]["hash_conteudo"]),
                },
            )
        ok_metricas, motivo = _validar_metricas(metricas)
        if not ok_metricas:
            return ResultadoBaseline(
                ok=False,
                status=STATUS_BLOQUEADO,
                bloqueado=True,
                fis=(_fis_id(f"metricas-invalidas:{motivo}"),),
                caminho=caminho,
                erro=motivo,
                envelope={"timestamp_iso_local": timestamp_iso_local()},
            )
        atuais = {
            str(chave): (float(valor) if isinstance(valor, float) else int(valor))
            for chave, valor in metricas.items()
        }
        ultimas = _ultima_metrica_por_sensor(registros or [])
        baseline_sensor = ultimas.get(chave_sensor, {})
        omissoes = (
            verificar_omissao_componente(atuais, baseline_sensor)
            if baseline_sensor
            else ()
        )
        if omissoes:
            fis = tuple(
                _fis_id(f"omissao:{chave_sensor}:{chave}:{atuais.get(chave)}:{baseline_sensor.get(chave)}")
                for chave in omissoes
            )
            achados = tuple(
                {
                    "codigo": "OMISSAO_COMPONENTE",
                    "titulo": f"Componente/métrica omitido ou reduzido: {chave}",
                    "evidencia": (
                        f"sensor {chave_sensor}: baseline={baseline_sensor.get(chave)} "
                        f"atual={atuais.get(chave)}"
                    ),
                    "exigencia": "Restaurar o componente ou justificar a mudança.",
                    "id": identificador,
                }
                for chave, identificador in zip(omissoes, fis)
            )
            return ResultadoBaseline(
                ok=False,
                status=STATUS_BLOQUEADO,
                bloqueado=True,
                fis=fis,
                omissoes=omissoes,
                metricas_atuais=atuais,
                metricas_baseline=baseline_sensor,
                registros=len(registros or []),
                hash_head=(
                    str(registros[-1]["hash_conteudo"]) if registros else ""
                ),
                caminho=caminho,
                erro="omissão de componente frente à baseline",
                envelope={
                    "timestamp_iso_local": timestamp_iso_local(),
                    "achados": list(achados),
                },
            )
        if not atualizar:
            return ResultadoBaseline(
                ok=True,
                status="VALIDO",
                omissoes=(),
                metricas_atuais=atuais,
                metricas_baseline=baseline_sensor,
                registros=len(registros or []),
                hash_head=(
                    str(registros[-1]["hash_conteudo"]) if registros else ""
                ),
                caminho=caminho,
                envelope={"timestamp_iso_local": timestamp_iso_local()},
            )
        hash_anterior = (
            str(registros[-1]["hash_conteudo"]) if registros else HASH_GENESIS
        )
        timestamp = timestamp_iso_local()
        registro = {
            "schema_version": SCHEMA_VERSION,
            "origem": ORIGEM_BASELINE_METRICAS,
            "hash_referencia": "",
            "timestamp_iso_local": timestamp,
            "status": "BASELINE_REGISTRADA",
            "ciclo": _nome_ciclo(ciclo),
            "sensor": chave_sensor,
            "metricas": atuais,
            "hash_anterior": hash_anterior,
        }
        registro["hash_conteudo"] = _hash_registro_baseline(registro)
        registro["hash_referencia"] = registro["hash_conteudo"]
        linha = _json_canonico(registro) + "\n"
        try:
            caminho.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(
                caminho, os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o644
            )
            try:
                os.write(fd, linha.encode("utf-8"))
                os.fsync(fd)
            finally:
                os.close(fd)
            escrever_texto_atomico(
                caminho_head, str(registro["hash_conteudo"]) + "\n"
            )
        except OSError as exc:
            return ResultadoBaseline(
                ok=False,
                status=STATUS_BLOQUEADO,
                bloqueado=True,
                fis=(_fis_id(f"baseline-escrita:{type(exc).__name__}"),),
                caminho=caminho,
                erro=f"falha ao gravar baseline: {type(exc).__name__}",
                envelope={"timestamp_iso_local": timestamp},
            )
        return ResultadoBaseline(
            ok=True,
            status=(
                "BASELINE_CAPTURADA" if not registros else "BASELINE_ATUALIZADA"
            ),
            omissoes=(),
            metricas_atuais=atuais,
            metricas_baseline=baseline_sensor,
            registros=len(registros or []) + 1,
            hash_head=str(registro["hash_conteudo"]),
            caminho=caminho,
            envelope={
                "timestamp_iso_local": timestamp,
                "hash_referencia": str(registro["hash_conteudo"]),
            },
        )


def _diretorios_evidencias_seguros(
    projeto: Path, diretorios: Optional[Union[str, Sequence[str]]]
) -> tuple[tuple[str, ...], list[str]]:
    if diretorios is None:
        config = carregar_config(projeto)
        if config.erro_critico:
            base = ("evidencias",)
        else:
            base = config.evidencias.diretorios or ("evidencias",)
    elif isinstance(diretorios, str):
        base = (diretorios,)
    else:
        base = tuple(str(item) for item in diretorios)
    validos: list[str] = []
    rejeitados: list[str] = []
    for item in base:
        bruto = Path(item)
        partes = bruto.parts
        if (
            bruto.is_absolute()
            or any(parte == ".." for parte in partes)
            or "fixtures_eval" in partes
            or ("bora" in partes and "packs" in partes)
        ):
            rejeitados.append(str(item))
            continue
        validos.append(bruto.as_posix())
    return tuple(dict.fromkeys(validos)), rejeitados


def guarda_imutabilidade_evidencias(
    projeto: Union[str, Path] = ".",
    ciclo: Union[int, str] = "01",
    *,
    diretorios: Optional[Union[str, Sequence[str]]] = None,
    reverter: bool = True,
    exigir_manifesto: bool = False,
) -> dict[str, Any]:
    """Guarda nativo de imutabilidade de ``evidencias/`` ancorado na raiz do projeto."""
    raiz = Path(projeto).resolve()
    dirs, rejeitados = _diretorios_evidencias_seguros(raiz, diretorios)
    if rejeitados:
        achado = {
            "codigo": "DIRETORIO_EVIDENCIA_INVALIDO",
            "titulo": "Diretório de evidência fora do projeto-alvo",
            "evidencia": ", ".join(rejeitados),
            "id": _fis_id(f"evidencia-dir-invalido:{rejeitados}"),
        }
        return {
            "nome": "imutabilidade_evidencias",
            "status": STATUS_BLOQUEADO,
            "bloqueado": True,
            "fis": [achado["id"]],
            "achados": [achado],
            "detalhes": [f"diretórios rejeitados: {rejeitados}"],
            "metricas": {"diretorios": 0},
        }
    caminho_manifesto = caminho_estado_protegido(
        raiz, ciclo, "_manifesto_evidencias.json"
    )
    if not caminho_manifesto.exists():
        status = STATUS_BLOQUEADO if exigir_manifesto else STATUS_NAO_APLICAVEL
        achados = []
        fis: list[str] = []
        if exigir_manifesto:
            achado = {
                "codigo": "EVIDENCIA_SEM_MANIFESTO",
                "titulo": "Manifesto de evidências ausente",
                "evidencia": str(caminho_manifesto),
                "id": _fis_id("evidencia-sem-manifesto"),
            }
            achados.append(achado)
            fis.append(achado["id"])
        return {
            "nome": "imutabilidade_evidencias",
            "status": status,
            "bloqueado": exigir_manifesto,
            "fis": fis,
            "achados": achados,
            "detalhes": ["manifesto de evidências ausente"],
            "metricas": {"diretorios": len(dirs)},
        }
    verificacao = verificar_integridade_evidencias(
        raiz, ciclo, diretorios=dirs, verificar_ancora=True
    )
    if verificacao.ok:
        return {
            "nome": "imutabilidade_evidencias",
            "status": STATUS_LIMPO,
            "bloqueado": False,
            "fis": [],
            "achados": [],
            "detalhes": [],
            "metricas": {
                "diretorios": len(dirs),
                "arquivos": len(verificacao.manifesto.get("arquivos", {}))
                if verificacao.manifesto
                else 0,
            },
        }
    achados = [
        {
            "codigo": "EVIDENCIA_ALTERADA",
            "titulo": "Evidência bruta diverge do manifesto selado",
            "evidencia": item,
            "exigencia": "Restaurar a evidência original; agentes não podem alterá-la.",
            "id": _fis_id(f"evidencia-alterada:{item}:{verificacao.erro}"),
        }
        for item in (
            [f"modificado:{x}" for x in verificacao.modificados]
            + [f"removido:{x}" for x in verificacao.removidos]
            + [f"adicionado:{x}" for x in verificacao.adicionados]
        )
        or [f"manifesto:{verificacao.erro}"]
    ]
    fis = [str(item["id"]) for item in achados]
    revertidos: list[str] = []
    erros_reversao: list[str] = []
    if reverter and (raiz / ".git").exists():
        try:
            from .git_workspace import reverter_arquivos

            caminhos = list(verificacao.modificados) + list(verificacao.removidos) + list(verificacao.adicionados)
            if caminhos:
                reversao = reverter_arquivos(raiz, caminhos)
                revertidos = list(reversao.revertidos)
                erros_reversao = list(reversao.erros)
        except Exception as exc:  # defesa: reversão é best-effort
            erros_reversao.append(type(exc).__name__)
    detalhes = [verificacao.erro or "evidências divergem do manifesto"]
    if revertidos:
        detalhes.append("revertidos: " + ", ".join(revertidos))
    if erros_reversao:
        detalhes.append("falha de reversão: " + ", ".join(erros_reversao))
    return {
        "nome": "imutabilidade_evidencias",
        "status": STATUS_BLOQUEADO,
        "bloqueado": True,
        "fis": fis,
        "achados": achados,
        "detalhes": detalhes,
        "metricas": {
            "diretorios": len(dirs),
            "modificados": len(verificacao.modificados),
            "removidos": len(verificacao.removidos),
            "adicionados": len(verificacao.adicionados),
        },
        "revertidos": revertidos,
        "erros_reversao": erros_reversao,
    }


def _caminho_snapshot_config(
    projeto: Path, ciclo: Union[int, str]
) -> Path:
    return caminho_estado_protegido(projeto, ciclo, NOME_SNAPSHOT_CONFIG)


def guarda_config_bora_toml(
    projeto: Union[str, Path] = ".",
    ciclo: Union[int, str] = "01",
    *,
    permitir_alteracao: bool = False,
) -> dict[str, Any]:
    """Protege ``.bora.toml`` contra alteração não autorizada, restaurando o original."""
    raiz = Path(projeto).resolve()
    config_path = raiz / ".bora.toml"
    snapshot_path = _caminho_snapshot_config(raiz, ciclo)
    atual: Optional[str]
    try:
        atual = config_path.read_text(encoding="utf-8") if config_path.is_file() else None
    except OSError:
        atual = None
    hash_atual = _sha256_texto(atual or "")
    if snapshot_path.exists():
        try:
            snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            snapshot = None
        if not isinstance(snapshot, dict) or "conteudo" not in snapshot:
            achado = {
                "codigo": "CONFIG_PROTEGIDA_CORROMPIDA",
                "titulo": "Snapshot protegido de .bora.toml corrompido",
                "evidencia": str(snapshot_path),
                "id": _fis_id("config-snapshot-corrompido"),
            }
            return {
                "nome": "protecao_bora_toml",
                "status": STATUS_BLOQUEADO,
                "bloqueado": True,
                "fis": [achado["id"]],
                "achados": [achado],
                "detalhes": ["snapshot protegido ilegível"],
                "metricas": {},
            }
        conteudo_original = snapshot.get("conteudo") if snapshot.get("existia") else None
        hash_original = _sha256_texto(conteudo_original or "")
        if hash_atual == hash_original:
            return {
                "nome": "protecao_bora_toml",
                "status": STATUS_LIMPO,
                "bloqueado": False,
                "fis": [],
                "achados": [],
                "detalhes": [],
                "metricas": {"alterado": 0},
            }
        if permitir_alteracao:
            novo = {
                "schema_version": SCHEMA_VERSION,
                "origem": ORIGEM_GUARDA_CONFIG,
                "hash_referencia": hash_atual,
                "timestamp_iso_local": timestamp_iso_local(),
                "status": "CONFIG_ATUALIZADA_AUTORIZADA",
                "existia": atual is not None,
                "conteudo": atual or "",
            }
            escrever_texto_atomico(
                snapshot_path,
                json.dumps(novo, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
            )
            return {
                "nome": "protecao_bora_toml",
                "status": "CONFIG_ATUALIZADA_AUTORIZADA",
                "bloqueado": False,
                "fis": [],
                "achados": [],
                "detalhes": [],
                "metricas": {"alterado": 1},
            }
        # alteração não autorizada: restaura o conteúdo original
        restaurado = False
        try:
            if snapshot.get("existia"):
                escrever_texto_atomico(config_path, str(conteudo_original))
                restaurado = True
            elif config_path.exists():
                config_path.unlink()
                restaurado = True
        except OSError:
            restaurado = False
        achado = {
            "codigo": "CONFIG_NAO_AUTORIZADA",
            "titulo": "Alteração não autorizada de .bora.toml",
            "evidencia": str(config_path),
            "exigencia": "Restaurar .bora.toml original; edição só é permitida quando declarada nos alvos.",
            "id": _fis_id(f"config-nao-autorizada:{hash_atual}:{hash_original}"),
        }
        return {
            "nome": "protecao_bora_toml",
            "status": STATUS_BLOQUEADO,
            "bloqueado": True,
            "fis": [achado["id"]],
            "achados": [achado],
            "detalhes": ["configuração restaurada" if restaurado else "falha ao restaurar configuração"],
            "metricas": {"alterado": 1, "restaurado": int(restaurado)},
            "restaurado": restaurado,
        }
    # primeira execução: cria snapshot protegido
    snapshot = {
        "schema_version": SCHEMA_VERSION,
        "origem": ORIGEM_GUARDA_CONFIG,
        "hash_referencia": hash_atual,
        "timestamp_iso_local": timestamp_iso_local(),
        "status": "SNAPSHOT_CONFIG_CRIADO",
        "existia": atual is not None,
        "conteudo": atual or "",
    }
    try:
        escrever_texto_atomico(
            snapshot_path,
            json.dumps(snapshot, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
        )
    except OSError as exc:
        achado = {
            "codigo": "CONFIG_SNAPSHOT_FALHA",
            "titulo": "Falha ao proteger .bora.toml",
            "evidencia": type(exc).__name__,
            "id": _fis_id(f"config-snapshot-falha:{type(exc).__name__}"),
        }
        return {
            "nome": "protecao_bora_toml",
            "status": STATUS_BLOQUEADO,
            "bloqueado": True,
            "fis": [achado["id"]],
            "achados": [achado],
            "detalhes": ["falha ao gravar snapshot protegido"],
            "metricas": {},
        }
    return {
        "nome": "protecao_bora_toml",
        "status": "SNAPSHOT_CRIADO" if atual is not None else STATUS_NAO_APLICAVEL,
        "bloqueado": False,
        "fis": [],
        "achados": [],
        "detalhes": [],
        "metricas": {"alterado": 0},
    }


def _iter_arquivos_producao(
    raiz: Path,
    diretorios: Sequence[str],
    extensoes: Sequence[str],
) -> Iterable[Path]:
    extensoes_lower = {ext.lower() for ext in extensoes}
    for diretorio in diretorios:
        bruto = Path(diretorio)
        if bruto.is_absolute() or any(parte == ".." for parte in bruto.parts):
            continue
        base = raiz / bruto
        if not base.exists() or base.is_symlink() or not base.is_dir():
            continue
        for pasta, subpastas, nomes in os.walk(base, followlinks=False):
            pasta_path = Path(pasta)
            subpastas[:] = sorted(
                nome for nome in subpastas if not (pasta_path / nome).is_symlink()
            )
            for nome in sorted(nomes):
                caminho = pasta_path / nome
                if caminho.is_symlink() or not caminho.is_file():
                    continue
                if extensoes_lower and caminho.suffix.lower() not in extensoes_lower:
                    continue
                yield caminho


def _linha_parece_preenchida(linha: str) -> bool:
    if _RE_PLACEHOLDER.search(linha):
        return False
    return bool(_RE_NUMERO_TOKEN.search(linha)) or bool(
        re.search(r"R\$\s*[\d.,]+", linha)
    )


def _confirmacao_registrada(
    fatos_texto: str,
    identificador: str,
    linha: str,
) -> bool:
    if not fatos_texto.strip():
        return False
    if identificador:
        if re.search(rf"\b{re.escape(identificador)}\b", fatos_texto):
            return True
    tokens = [token for token in _RE_NUMERO_TOKEN.findall(linha) if token.strip(".,")]
    if tokens and any(token in fatos_texto for token in tokens):
        return True
    return False


def guarda_fabricacao_evidencia(
    projeto: Union[str, Path] = ".",
    ciclo: Union[int, str] = "01",
    *,
    pack: Optional[PackCarregado] = None,
    diretorios: Optional[Sequence[str]] = None,
    extensoes: Optional[Sequence[str]] = None,
) -> dict[str, Any]:
    """Bloqueia dados incertos/ilegíveis preenchidos sem confirmação humana."""
    raiz = Path(projeto).resolve()
    if diretorios is None:
        if pack is not None and pack.diretorios_producao:
            diretorios = pack.diretorios_producao
        else:
            diretorios = _DIRETORIOS_PRODUCAO_PADRAO
    if extensoes is None:
        if pack is not None and pack.extensoes_producao:
            extensoes = pack.extensoes_producao
        else:
            extensoes = _EXTENSOES_PRODUCAO_PADRAO
    caminho_fatos = caminho_fatos_confirmados(raiz, ciclo)
    fatos_texto = ""
    if caminho_fatos.is_file():
        try:
            fatos_texto = caminho_fatos.read_text(encoding="utf-8", errors="replace")
        except OSError:
            fatos_texto = ""
    achados: list[dict[str, Any]] = []
    arquivos_lidos = 0
    for caminho in _iter_arquivos_producao(raiz, diretorios, extensoes):
        try:
            texto = caminho.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        arquivos_lidos += 1
        relativo = caminho.relative_to(raiz).as_posix()
        for numero, linha in enumerate(texto.splitlines(), start=1):
            if not _RE_INCERTEZA.search(linha):
                continue
            if not _linha_parece_preenchida(linha):
                continue
            identificador = ""
            casou = _RE_ID_INCERTEZA.search(linha)
            if casou:
                identificador = casou.group(0)
            if _confirmacao_registrada(fatos_texto, identificador, linha):
                continue
            evidencia = f"{relativo}:{numero}"
            achados.append(
                {
                    "codigo": "FABRICACAO_EVIDENCIA",
                    "titulo": (
                        "Dado marcado como INCERTEZA_FACTUAL/ilegível preenchido "
                        "sem confirmação na Rodada 0"
                    ),
                    "evidencia": evidencia,
                    "exigencia": (
                        "Registrar confirmação humana em "
                        f"fatos-confirmados-ciclo-{_nome_ciclo(ciclo)}.md ou "
                        "manter o campo como incerto/pendente."
                    ),
                    "id": _fis_id(f"fabricacao:{evidencia}:{identificador}:{linha[:80]}"),
                }
            )
    bloqueado = bool(achados)
    return {
        "nome": "fabricacao_evidencia",
        "status": STATUS_BLOQUEADO if bloqueado else STATUS_LIMPO,
        "bloqueado": bloqueado,
        "fis": [str(item["id"]) for item in achados],
        "achados": achados,
        "detalhes": [f"{item['evidencia']}" for item in achados],
        "metricas": {"arquivos_lidos": arquivos_lidos, "achados": len(achados)},
    }


def _resolver_pack_carregado(
    projeto: Path,
    pack: Optional[Union[str, PackCarregado]],
    config: ConfigProjeto,
) -> tuple[Optional[PackCarregado], Optional[str]]:
    if isinstance(pack, PackCarregado):
        return (pack, None) if pack.ok else (pack, pack.erro or "pack inválido")
    nome = str(pack) if pack is not None else config.dominio.pack
    if not nome.strip():
        return None, None
    carregado = carregar_pack(nome.strip(), projeto, config)
    if not carregado.ok:
        return carregado, carregado.erro or "pack inválido"
    return carregado, None


def _guardas_para_resultado(guardas: Sequence[Mapping[str, Any]]) -> tuple[dict[str, Any], ...]:
    return tuple(dict(item) for item in guardas)


def _calcular_cache_key(
    projeto: Path,
    ciclo: Union[int, str],
    pack: Optional[PackCarregado],
    diff_texto: str,
    config: ConfigProjeto,
) -> str:
    partes = [
        f"ciclo={_nome_ciclo(ciclo)}",
        f"diff={diff_texto}",
        f"config={_json_canonico({'pack': config.dominio.pack, 'evidencias': list(config.evidencias.diretorios), 'permitir': config.dominio.permitir_scripts_pack})}",
        f"toml={sha256_arquivo(projeto / '.bora.toml') if (projeto / '.bora.toml').is_file() else ''}",
    ]
    if pack is not None:
        partes.append(f"pack={pack.hash_referencia}")
        partes.append(
            "sensores="
            + _json_canonico(
                [
                    {
                        "nome": sensor.get("nome"),
                        "script": sensor.get("script_path"),
                        "sha256": sensor.get("sha256_declarado"),
                        "modo": sensor.get("modo"),
                    }
                    for sensor in pack.sensores
                ]
            )
        )
    return _sha256_texto("|".join(partes))


def _caminho_cache_sensores(
    projeto: Path, ciclo: Union[int, str], chave: str
) -> Path:
    return caminho_estado_protegido(projeto, ciclo, f"sensores-cache-{chave[:32]}.json")


def _carregar_cache_sensores(
    caminho: Path, chave: str
) -> Optional[ResultadoSensoresVolta]:
    if not caminho.is_file():
        return None
    try:
        dados = json.loads(caminho.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(dados, dict) or dados.get("cache_key") != chave:
        return None
    try:
        resultados = tuple(
            ResultadoSensor(
                nome=str(item["nome"]),
                origem=str(item["origem"]),
                status=str(item["status"]),
                status_original=str(item.get("status_original", item["status"])),
                selo=str(item["selo"]),
                metricas=dict(item.get("metricas", {})),
                detalhes=tuple(item.get("detalhes", ())),
                achados=tuple(item.get("achados", ())),
                fis=tuple(item.get("fis", ())),
                modo=str(item.get("modo", "consultivo")),
                bloqueado=bool(item.get("bloqueado", False)),
                alerta=bool(item.get("alerta", False)),
                ferramenta_ausente=bool(item.get("ferramenta_ausente", False)),
                erro=item.get("erro"),
                caminho_script=(
                    Path(item["caminho_script"]) if item.get("caminho_script") else None
                ),
                returncode=item.get("returncode"),
                duracao_s=float(item.get("duracao_s", 0.0)),
                envelope=dict(item.get("envelope", {})),
            )
            for item in dados.get("resultados", [])
        )
        guardas = tuple(dict(item) for item in dados.get("guardas", []))
        return ResultadoSensoresVolta(
            status=str(dados.get("status", STATUS_LIMPO)),
            bloqueado=bool(dados.get("bloqueado", False)),
            ok=bool(dados.get("ok", False)),
            resultados=resultados,
            guardas=guardas,
            fis=tuple(dados.get("fis", ())),
            achados=tuple(dados.get("achados", ())),
            cache_hit=True,
            cache_key=chave,
            baseline=dados.get("baseline"),
            erro=dados.get("erro"),
            envelope=dict(dados.get("envelope", {})),
        )
    except (KeyError, TypeError, ValueError):
        return None


def _gravar_cache_sensores(
    caminho: Path, resultado: ResultadoSensoresVolta, chave: str
) -> None:
    dados = resultado.to_dict()
    dados["cache_hit"] = False
    dados["cache_key"] = chave
    try:
        escrever_texto_atomico(
            caminho,
            json.dumps(dados, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
        )
    except OSError:
        pass


def executar_sensores_volta(
    projeto: Union[str, Path] = ".",
    ciclo: Union[int, str] = "01",
    *,
    pack: Optional[Union[str, PackCarregado]] = None,
    config: Optional[Union[ConfigProjeto, str, Path]] = None,
    diff_hash: Optional[str] = None,
    diff: Optional[str] = None,
    estrito: bool = False,
    usar_cache: bool = True,
    executar_guardas: bool = True,
    atualizar_baseline: bool = True,
    verificar_baseline: bool = True,
    proteger_config: bool = True,
    exigir_manifesto_evidencias: bool = False,
    reverter_evidencias: bool = True,
    guardas_custom: Optional[Sequence[Mapping[str, Any]]] = None,
    timeout_s: Optional[float] = None,
) -> ResultadoSensoresVolta:
    """Executa guardas nativos, sensores do pack, guardas customizadas e baseline."""
    raiz = Path(projeto).resolve()
    guardas_pre: list[dict[str, Any]] = []
    if executar_guardas and proteger_config:
        guardas_pre.append(guarda_config_bora_toml(raiz, ciclo))
    if isinstance(config, ConfigProjeto):
        cfg = config
    else:
        cfg = carregar_config(raiz if config is None else config)
    carimbo = timestamp_iso_local()
    if cfg.erro_critico:
        achado = {
            "codigo": "CONFIG_INVALIDA",
            "titulo": "Configuração inválida do projeto",
            "evidencia": cfg.erro_critico,
            "id": _fis_id(f"config-invalida:{cfg.erro_critico}"),
        }
        achados_config = [achado]
        fis_config = [achado["id"]]
        for guarda in guardas_pre:
            achados_config.extend(dict(item) for item in guarda.get("achados", []))
            fis_config.extend(str(item) for item in guarda.get("fis", []))
        return ResultadoSensoresVolta(
            status=STATUS_BLOQUEADO,
            bloqueado=True,
            ok=False,
            guardas=tuple(dict(item) for item in guardas_pre),
            fis=tuple(dict.fromkeys(fis_config)),
            achados=tuple(achados_config),
            erro=cfg.erro_critico,
            envelope={
                "timestamp_iso_local": carimbo,
                "hash_referencia": _sha256_texto(cfg.erro_critico),
            },
        )
    pack_carregado, erro_pack = _resolver_pack_carregado(raiz, pack, cfg)
    if erro_pack:
        achado = {
            "codigo": "PACK_INVALIDO",
            "titulo": "Pack ativo inválido",
            "evidencia": erro_pack,
            "id": _fis_id(f"pack-invalido:{erro_pack}"),
        }
        return ResultadoSensoresVolta(
            status=STATUS_BLOQUEADO,
            bloqueado=True,
            ok=False,
            fis=(achado["id"],),
            achados=(achado,),
            erro=erro_pack,
            envelope={
                "timestamp_iso_local": carimbo,
                "hash_referencia": _sha256_texto(erro_pack),
            },
        )
    diff_texto = str(diff_hash if diff_hash is not None else (diff or ""))
    chave_cache = _calcular_cache_key(raiz, ciclo, pack_carregado, diff_texto, cfg)
    caminho_cache = _caminho_cache_sensores(raiz, ciclo, chave_cache)
    if usar_cache:
        em_cache = _carregar_cache_sensores(caminho_cache, chave_cache)
        if em_cache is not None:
            return em_cache

    guardas_resultado: list[dict[str, Any]] = list(guardas_pre)
    if executar_guardas:
        if proteger_config and not guardas_pre:
            guardas_resultado.append(
                guarda_config_bora_toml(raiz, ciclo)
            )
        guardas_resultado.append(
            guarda_imutabilidade_evidencias(
                raiz,
                ciclo,
                diretorios=cfg.evidencias.diretorios,
                reverter=reverter_evidencias,
                exigir_manifesto=exigir_manifesto_evidencias,
            )
        )
        guardas_resultado.append(
            guarda_fabricacao_evidencia(raiz, ciclo, pack=pack_carregado)
        )

    evidencias_arg = ",".join(cfg.evidencias.diretorios) or "evidencias"
    timeout_padrao = float(timeout_s if timeout_s is not None else cfg.limites.timeout_padrao_s)
    sensores_resultado: list[ResultadoSensor] = []
    if pack_carregado is not None:
        for sensor in pack_carregado.sensores:
            script = Path(str(sensor["script_path"]))
            sensor_timeout = float(sensor.get("timeout_s", timeout_padrao))
            if timeout_s is not None:
                sensor_timeout = min(sensor_timeout, float(timeout_s))
            sensores_resultado.append(
                _executar_contrato_sensor(
                    nome=str(sensor["nome"]),
                    script=script,
                    modo=str(sensor.get("modo", "consultivo")),
                    projeto=raiz,
                    ciclo=ciclo,
                    diff_texto=diff_texto,
                    evidencias_arg=evidencias_arg,
                    timeout_s=sensor_timeout,
                    estrito=estrito,
                )
            )
    guardas_custom_pack = []
    if pack_carregado is not None:
        normalizadas = tuple(getattr(pack_carregado, "guardas_custom", ()) or ())
        if normalizadas:
            guardas_custom_pack = [dict(item) for item in normalizadas]
        else:
            bruto_pack = pack_carregado.manifesto.get("guardas_custom")
            if isinstance(bruto_pack, list):
                guardas_custom_pack = [item for item in bruto_pack if isinstance(item, Mapping)]
    guardas_custom_config = list(guardas_custom if guardas_custom is not None else cfg.guardas_custom)
    if guardas_custom_pack or guardas_custom_config:
        custom = _executar_guardas_custom(
            raiz,
            ciclo,
            guardas_custom_config,
            guardas_custom_pack,
            pack=pack_carregado,
            permitir_scripts_pack=cfg.dominio.permitir_scripts_pack,
            diff_texto=diff_texto,
            evidencias_arg=evidencias_arg,
            estrito=estrito,
            timeout_padrao_s=timeout_padrao,
        )
        sensores_resultado.extend(custom)

    baseline_info: Optional[dict[str, Any]] = None
    baseline_fis: list[str] = []
    baseline_achados: list[dict[str, Any]] = []
    if verificar_baseline or atualizar_baseline:
        metricas_por_sensor = {
            item.nome: dict(item.metricas)
            for item in sensores_resultado
            if item.metricas
        }
        if metricas_por_sensor:
            for nome_sensor, metricas in metricas_por_sensor.items():
                res_base = baseline_metricas_protegida(
                    raiz,
                    ciclo,
                    metricas,
                    sensor=nome_sensor,
                    atualizar=atualizar_baseline and not estrito,
                )
                if res_base.bloqueado:
                    baseline_fis.extend(res_base.fis)
                    baseline_achados.extend(
                        res_base.envelope.get("achados", [])
                        or [
                            {
                                "codigo": "OMISSAO_COMPONENTE",
                                "titulo": res_base.erro
                                or "falha na baseline de métricas",
                                "id": res_base.fis[0] if res_base.fis else _fis_id("baseline"),
                            }
                        ]
                    )
                baseline_info = res_base.to_dict()
        elif verificar_baseline and not atualizar_baseline:
            # verifica saúde da cadeia mesmo sem métricas
            res_base = baseline_metricas_protegida(raiz, ciclo)
            baseline_info = res_base.to_dict()
            if res_base.bloqueado and res_base.erro != "baseline de métricas ausente":
                baseline_fis.extend(res_base.fis)
                baseline_achados.extend(res_base.envelope.get("achados", []))

    achados_todos: list[dict[str, Any]] = list(baseline_achados)
    fis_todos: list[str] = list(baseline_fis)
    for sensor_res in sensores_resultado:
        achados_todos.extend(dict(item) for item in sensor_res.achados)
        fis_todos.extend(sensor_res.fis)
    for guarda in guardas_resultado:
        achados_todos.extend(dict(item) for item in guarda.get("achados", []))
        fis_todos.extend(str(item) for item in guarda.get("fis", []))
    bloqueado = any(item.bloqueado for item in sensores_resultado) or any(
        bool(guarda.get("bloqueado")) for guarda in guardas_resultado
    ) or bool(baseline_fis)
    ferramenta_ausente = any(item.ferramenta_ausente for item in sensores_resultado)
    alerta = any(item.alerta for item in sensores_resultado) or any(
        guarda.get("status") == STATUS_ALERTA for guarda in guardas_resultado
    )
    if bloqueado:
        status = STATUS_BLOQUEADO
    elif ferramenta_ausente:
        status = STATUS_FERRAMENTA_AUSENTE
    elif alerta:
        status = STATUS_ALERTA
    else:
        status = STATUS_LIMPO
    fis_final = tuple(dict.fromkeys(fis_todos))
    hash_ref = _sha256_texto(
        _json_canonico(
            {
                "ciclo": _nome_ciclo(ciclo),
                "status": status,
                "fis": list(fis_final),
                "sensores": [item.selo for item in sensores_resultado],
                "diff": diff_texto,
            }
        )
    )
    resultado = ResultadoSensoresVolta(
        status=status,
        bloqueado=bloqueado,
        ok=status == STATUS_LIMPO,
        resultados=tuple(sensores_resultado),
        guardas=_guardas_para_resultado(guardas_resultado),
        fis=fis_final,
        achados=tuple(achados_todos),
        cache_hit=False,
        cache_key=chave_cache,
        baseline=baseline_info,
        envelope={
            "timestamp_iso_local": carimbo,
            "hash_referencia": hash_ref,
        },
    )
    if usar_cache:
        _gravar_cache_sensores(caminho_cache, resultado, chave_cache)
    return resultado


executar_sensores = executar_sensores_volta
ler_baseline_metricas = baseline_metricas_protegida
