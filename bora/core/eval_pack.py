"""Bancada determinística de avaliação de packs sobre golden fixtures (0 tokens)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence, Union

from .caminhos import timestamp_iso_local
from .config import ConfigProjeto, carregar_config
from .evidencias import sha256_arquivo
from . import packs as _mod_packs

PackCarregado = _mod_packs.PackCarregado
carregar_pack = _mod_packs.carregar_pack
validar_pack = _mod_packs.validar_pack
from .sensores import (
    STATUS_ALERTA,
    STATUS_APROVADO,
    STATUS_BLOQUEADO,
    STATUS_FERRAMENTA_AUSENTE,
    STATUS_LIMPO,
    executar_sensores_volta,
)
from .visual import (
    STATUS_FERRAMENTA_AUSENTE as STATUS_VISUAL_AUSENTE,
    STATUS_LIMPO as STATUS_VISUAL_LIMPO,
    inspecionar_visual,
)

SCHEMA_VERSION = 1
ORIGEM_AVALIAR_PACK = "bora.core.eval_pack:avaliar_pack_deterministico"

CODIGO_SUCESSO = 0
CODIGO_FALHA = 2

NOME_ESPERADO = "esperado.toml"

_RE_PLACEHOLDER_RESIDUAL = re.compile(
    r"(?i)(\bTBD\b|\bTODO\b|\bFIXME\b|\?\?\?|\{SIGLA_[A-Z0-9_]+\})"
)
_EXTENSOES_TEXTO_FIXTURE = {
    ".md",
    ".typ",
    ".txt",
    ".json",
    ".csv",
    ".yaml",
    ".yml",
    ".html",
    ".xml",
    ".svg",
}
_EXTENSOES_IGNORADAS = {
    ".py",
    ".pdf",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".zip",
    ".tar",
    ".gz",
}


def _fis_id(rotulo: str) -> str:
    return f"FIS-{int(hashlib.sha256(rotulo.encode('utf-8')).hexdigest()[:8], 16) % 1000:03d}"


@dataclass(frozen=True)
class ResultadoFixture:
    nome: str
    tipo: str
    caminho: Path
    status: str
    bloqueado: bool
    alerta: bool
    corresponde: bool
    selos: tuple[str, ...] = ()
    sinais: tuple[str, ...] = ()
    fis: tuple[str, ...] = ()
    achados: tuple[Mapping[str, Any], ...] = ()
    esperado: Mapping[str, Any] = field(default_factory=dict)
    motivos: tuple[str, ...] = ()
    problemas_visuais: tuple[Mapping[str, Any], ...] = ()
    sensores: Mapping[str, Any] = field(default_factory=dict)

    @property
    def codigo(self) -> int:
        return CODIGO_SUCESSO if self.corresponde else CODIGO_FALHA

    def __bool__(self) -> bool:
        return self.corresponde

    def __getitem__(self, chave: str) -> Any:
        return self.to_dict()[chave]

    def get(self, chave: str, padrao: Any = None) -> Any:
        return self.to_dict().get(chave, padrao)

    def to_dict(self) -> dict[str, Any]:
        return {
            "nome": self.nome,
            "tipo": self.tipo,
            "caminho": str(self.caminho),
            "status": self.status,
            "bloqueado": self.bloqueado,
            "alerta": self.alerta,
            "corresponde": self.corresponde,
            "selos": list(self.selos),
            "sinais": list(self.sinais),
            "fis": list(self.fis),
            "achados": [dict(item) for item in self.achados],
            "esperado": dict(self.esperado),
            "motivos": list(self.motivos),
            "problemas_visuais": [dict(item) for item in self.problemas_visuais],
            "sensores": dict(self.sensores),
        }


@dataclass(frozen=True)
class ResultadoAvaliacao:
    ok: bool
    codigo: int
    status: str
    pack_nome: str
    validacao: Mapping[str, Any]
    limpa: Optional[ResultadoFixture] = None
    defeitos: tuple[ResultadoFixture, ...] = ()
    falsos_negativos: tuple[str, ...] = ()
    falsos_positivos: tuple[str, ...] = ()
    erro: Optional[str] = None
    envelope: Mapping[str, Any] = field(default_factory=dict)

    def __bool__(self) -> bool:
        return self.ok

    def __int__(self) -> int:
        return self.codigo

    def __eq__(self, outro: object) -> bool:
        if isinstance(outro, int) and not isinstance(outro, bool):
            return self.codigo == outro
        if isinstance(outro, ResultadoAvaliacao):
            return self.to_dict() == outro.to_dict()
        return NotImplemented

    def __hash__(self) -> int:
        return hash((self.codigo, self.ok, self.pack_nome))

    def __getitem__(self, chave: str) -> Any:
        return self.to_dict()[chave]

    def get(self, chave: str, padrao: Any = None) -> Any:
        return self.to_dict().get(chave, padrao)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "origem": ORIGEM_AVALIAR_PACK,
            "hash_referencia": self.envelope.get("hash_referencia", ""),
            "timestamp_iso_local": self.envelope.get(
                "timestamp_iso_local", timestamp_iso_local()
            ),
            "status": self.status,
            "ok": self.ok,
            "codigo": self.codigo,
            "pack_nome": self.pack_nome,
            "validacao": dict(self.validacao),
            "limpa": self.limpa.to_dict() if self.limpa is not None else None,
            "defeitos": [item.to_dict() for item in self.defeitos],
            "falsos_negativos": list(self.falsos_negativos),
            "falsos_positivos": list(self.falsos_positivos),
            "erro": self.erro,
        }


def _ler_esperado(caminho: Path) -> tuple[Optional[dict[str, Any]], Optional[str]]:
    if not caminho.is_file():
        return None, None
    try:
        dados = tomllib.loads(caminho.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        return None, f"esperado.toml inválido: {exc}"
    if not isinstance(dados, dict):
        return None, "esperado.toml deve conter tabela"
    resultado = dict(dados)
    for chave in ("esperado", "resultado", "fixture"):
        interno = resultado.get(chave)
        if isinstance(interno, Mapping):
            for sub_chave, valor in interno.items():
                resultado.setdefault(sub_chave, valor)
    return resultado, None


def _verificar_manifesto_local_fixture(fixture_dir: Path) -> list[dict[str, Any]]:
    candidatos = [
        fixture_dir / "_manifesto_evidencias.json",
        fixture_dir / "manifesto_evidencias.json",
        fixture_dir / "evidencias" / "_manifesto_evidencias.json",
    ]
    achados: list[dict[str, Any]] = []
    for candidato in candidatos:
        if not candidato.is_file():
            continue
        try:
            dados = json.loads(candidato.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            achados.append(
                {
                    "codigo": "MANIFESTO_EVIDENCIAS_CORROMPIDO",
                    "titulo": "Manifesto de evidências da fixture corrompido",
                    "evidencia": candidato.name,
                    "id": _fis_id(f"fixture-manifesto-corrompido:{candidato.name}"),
                }
            )
            continue
        arquivos = dados.get("arquivos") if isinstance(dados, dict) else None
        if not isinstance(arquivos, dict):
            continue
        base_evidencias = fixture_dir / "evidencias"
        registrados_rel = {str(chave): valor for chave, valor in arquivos.items()}
        atuais: dict[str, str] = {}
        if base_evidencias.is_dir():
            for pasta, subpastas, nomes in os.walk(base_evidencias, followlinks=False):
                pasta_path = Path(pasta)
                subpastas[:] = sorted(
                    nome for nome in subpastas if not (pasta_path / nome).is_symlink()
                )
                for nome in sorted(nomes):
                    arquivo = pasta_path / nome
                    if arquivo.is_symlink() or not arquivo.is_file():
                        continue
                    if arquivo.name == "_manifesto_evidencias.json":
                        continue
                    rel = arquivo.relative_to(fixture_dir).as_posix()
                    atuais[rel] = sha256_arquivo(arquivo)
        for chave, entrada in registrados_rel.items():
            esperado_hash = (
                entrada.get("sha256") if isinstance(entrada, Mapping) else str(entrada)
            )
            if chave not in atuais:
                achados.append(
                    {
                        "codigo": "EVIDENCIA_ALTERADA",
                        "titulo": "Evidência bruta removida da fixture",
                        "evidencia": f"removido:{chave}",
                        "id": _fis_id(f"fixture-evidencia-removida:{chave}"),
                    }
                )
            elif atuais[chave] != esperado_hash:
                achados.append(
                    {
                        "codigo": "EVIDENCIA_ALTERADA",
                        "titulo": "Evidência bruta alterada frente ao manifesto da fixture",
                        "evidencia": f"modificado:{chave}",
                        "id": _fis_id(f"fixture-evidencia-modificada:{chave}"),
                    }
                )
        for chave in sorted(set(atuais) - set(registrados_rel)):
            achados.append(
                {
                    "codigo": "EVIDENCIA_ALTERADA",
                    "titulo": "Evidência bruta adicionada sem registro no manifesto",
                    "evidencia": f"adicionado:{chave}",
                    "id": _fis_id(f"fixture-evidencia-adicionada:{chave}"),
                }
            )
    return achados


def _arquivos_fixture(fixture_dir: Path) -> list[Path]:
    arquivos: list[Path] = []
    for pasta, subpastas, nomes in os.walk(fixture_dir, followlinks=False):
        pasta_path = Path(pasta)
        subpastas[:] = sorted(
            nome
            for nome in subpastas
            if nome not in {".git", "__pycache__", ".bora"}
            and not (pasta_path / nome).is_symlink()
        )
        for nome in sorted(nomes):
            caminho = pasta_path / nome
            if caminho.is_symlink() or not caminho.is_file():
                continue
            arquivos.append(caminho)
    return arquivos


def _pre_gate_placeholders(fixture_dir: Path) -> list[dict[str, Any]]:
    achados: list[dict[str, Any]] = []
    for arquivo in _arquivos_fixture(fixture_dir):
        if arquivo.name == NOME_ESPERADO:
            continue
        if arquivo.suffix.lower() not in _EXTENSOES_TEXTO_FIXTURE:
            continue
        rel = arquivo.relative_to(fixture_dir).as_posix()
        if rel.startswith("evidencias/"):
            continue
        try:
            texto = arquivo.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for numero, linha in enumerate(texto.splitlines(), start=1):
            casou = _RE_PLACEHOLDER_RESIDUAL.search(linha)
            if not casou:
                continue
            achados.append(
                {
                    "codigo": "PLACEHOLDER_RESIDUAL",
                    "titulo": f"Placeholder residual detectado: {casou.group(0)}",
                    "evidencia": f"{rel}:{numero}",
                    "id": _fis_id(f"placeholder:{rel}:{numero}:{casou.group(0)}"),
                }
            )
    return achados


def _pre_gate_visual(fixture_dir: Path) -> tuple[list[dict[str, Any]], list[str], list[str], list[str]]:
    problemas: list[dict[str, Any]] = []
    selos: list[str] = []
    fis: list[str] = []
    achados_dicts: list[dict[str, Any]] = []
    for arquivo in _arquivos_fixture(fixture_dir):
        if arquivo.suffix.lower() not in {".svg", ".pdf"}:
            continue
        resultado = inspecionar_visual(arquivo)
        selos.append(str(resultado.selo))
        if resultado.status == STATUS_VISUAL_AUSENTE:
            # ferramenta opcional ausente não gera falso positivo na fixture limpa
            continue
        rel = arquivo.relative_to(fixture_dir).as_posix()
        for problema in resultado.problemas:
            codigo = str(problema.get("codigo", "PROBLEMA_VISUAL"))
            item = {
                "codigo": codigo,
                "titulo": f"Problema visual {codigo} em {rel}",
                "evidencia": f"{rel}:{problema.get('detalhes', '')}",
                "id": _fis_id(f"visual:{rel}:{codigo}:{problema.get('elemento', '')}"),
            }
            achados_dicts.append(item)
            problemas.append(dict(problema))
            fis.append(str(item["id"]))
    return achados_dicts, selos, fis, [str(item.get("codigo")) for item in problemas]


def _tokens_esperados(valor: Any) -> tuple[str, ...]:
    if valor is None:
        return ()
    if isinstance(valor, str):
        return (valor.strip(),) if valor.strip() else ()
    if isinstance(valor, (list, tuple)):
        itens: list[str] = []
        for item in valor:
            if isinstance(item, str) and item.strip():
                itens.append(item.strip())
        return tuple(itens)
    return ()


def _normalizar_status_esperado(valor: str) -> str:
    texto = valor.strip().upper()
    if texto in ("APROVADO", "LIMPO", "OK", "SUCESSO", "SEM_BLOQUEIOS"):
        return STATUS_LIMPO
    if texto in ("BLOQUEIO", "BLOQUEAR"):
        return STATUS_BLOQUEADO
    return texto


def _correspondencia_sinal(
    esperado: str, sinais: Sequence[str], detalhes: Sequence[str]
) -> bool:
    alvo = esperado.strip().upper()
    if not alvo:
        return True
    for sinal in sinais:
        if alvo == sinal.upper() or alvo in sinal.upper():
            return True
    for texto in detalhes:
        if alvo in texto.upper():
            return True
    return False


def _avaliar_fixture(
    fixture_dir: Path,
    tipo: str,
    pack: PackCarregado,
    ciclo: Union[int, str],
    *,
    nome: Optional[str] = None,
) -> ResultadoFixture:
    nome_fixture = nome or fixture_dir.name
    esperado, erro_esperado = _ler_esperado(fixture_dir / NOME_ESPERADO)
    if erro_esperado is not None:
        return ResultadoFixture(
            nome=nome_fixture,
            tipo=tipo,
            caminho=fixture_dir,
            status="ERRO",
            bloqueado=True,
            alerta=False,
            corresponde=False,
            motivos=(erro_esperado,),
        )
    esperado = esperado or {}
    config_fixture = carregar_config(fixture_dir)
    sensores = executar_sensores_volta(
        fixture_dir,
        ciclo,
        pack=pack,
        config=config_fixture,
        usar_cache=False,
        executar_guardas=True,
        atualizar_baseline=False,
        verificar_baseline=False,
        proteger_config=False,
        exigir_manifesto_evidencias=False,
        reverter_evidencias=False,
    )
    achados: list[dict[str, Any]] = [dict(item) for item in sensores.achados]
    selos: list[str] = [
        item.selo for item in sensores.resultados if item.selo
    ]
    fis: list[str] = list(sensores.fis)
    achados.extend(_verificar_manifesto_local_fixture(fixture_dir))
    achados.extend(_pre_gate_placeholders(fixture_dir))
    achados_visuais, selos_visuais, fis_visuais, codigos_visuais = _pre_gate_visual(
        fixture_dir
    )
    achados.extend(achados_visuais)
    selos.extend(selos_visuais)
    fis.extend(fis_visuais)
    bloqueado = bool(sensores.bloqueado) or bool(achados_visuais) or any(
        item.get("codigo")
        in {
            "EVIDENCIA_ALTERADA",
            "MANIFESTO_EVIDENCIAS_CORROMPIDO",
            "PLACEHOLDER_RESIDUAL",
        }
        for item in achados
    ) or any(item.get("codigo") == "FABRICACAO_EVIDENCIA" for item in achados)
    alerta = bool(sensores.status == STATUS_ALERTA) or any(
        item.status == STATUS_ALERTA for item in sensores.resultados
    )
    if bloqueado:
        status = STATUS_BLOQUEADO
    elif alerta:
        status = STATUS_ALERTA
    elif sensores.status == STATUS_FERRAMENTA_AUSENTE:
        status = STATUS_FERRAMENTA_AUSENTE
    else:
        status = STATUS_LIMPO
    sinais: list[str] = []
    detalhes: list[str] = []
    for sensor_res in sensores.resultados:
        sinais.extend(
            [
                sensor_res.nome,
                sensor_res.status,
                sensor_res.status_original,
                sensor_res.selo,
                sensor_res.origem,
            ]
        )
        detalhes.extend(sensor_res.detalhes)
        for achado in sensor_res.achados:
            for chave in ("id", "codigo", "regra", "selo", "titulo", "evidencia"):
                valor = achado.get(chave)
                if valor:
                    sinais.append(str(valor))
                    detalhes.append(str(valor))
    for achado in achados:
        for chave in ("id", "codigo", "regra", "selo", "titulo", "evidencia"):
            valor = achado.get(chave)
            if valor:
                sinais.append(str(valor))
                detalhes.append(str(valor))
    for selo in selos:
        sinais.append(selo)
    sinais.extend(codigos_visuais)
    sinais.append(status)
    sinais.extend(fis)
    sinais_unico = tuple(dict.fromkeys(item for item in sinais if item))
    detalhes_unico = tuple(dict.fromkeys(item for item in detalhes if item))

    motivos: list[str] = []
    if tipo == "limpa":
        esperado_status = _tokens_esperados(
            esperado.get(
                "status",
                esperado.get(
                    "resultado",
                    esperado.get(
                        "resultado_esperado",
                        esperado.get("se_status", esperado.get("deve_retornar")),
                    ),
                ),
            )
        )
        if esperado_status:
            if all(_normalizar_status_esperado(item) == status for item in esperado_status):
                pass
            else:
                motivos.append(
                    f"status esperado {esperado_status} diverge do observado {status}"
                )
        if bloqueado:
            motivos.append("falso positivo: fixture limpa apresentou bloqueio")
        if alerta:
            motivos.append("falso positivo: fixture limpa apresentou alerta")
        if esperado.get("bloqueios") not in (None, 0):
            motivos.append("esperado.toml da limpa declara bloqueios > 0")
        if esperado.get("bloqueado") is True:
            motivos.append("esperado.toml da limpa declara bloqueado=true")
        corresponde = not motivos
    else:
        status_esperados = _tokens_esperados(
            esperado.get(
                "status",
                esperado.get(
                    "resultado",
                    esperado.get(
                        "resultado_esperado",
                        esperado.get("se_status", esperado.get("deve_retornar")),
                    ),
                ),
            )
        )
        if not status_esperados:
            status_esperados = ("BLOQUEADO", "ALERTA")
        status_norm = {_normalizar_status_esperado(item) for item in status_esperados}
        if status_norm and status not in status_norm:
            motivos.append(
                f"status observado {status} não atende esperado {sorted(status_norm)}"
            )
        for chave in ("selo", "selos", "selo_esperado", "selos_esperados"):
            for alvo in _tokens_esperados(esperado.get(chave)):
                if not _correspondencia_sinal(alvo, sinais_unico, detalhes_unico):
                    motivos.append(f"selo esperado não observado: {alvo}")
        for chave in (
            "regra",
            "regras",
            "regra_esperada",
            "codigo",
            "codigos",
            "motivo",
            "motivos",
        ):
            for alvo in _tokens_esperados(esperado.get(chave)):
                if not _correspondencia_sinal(alvo, sinais_unico, detalhes_unico):
                    motivos.append(f"regra esperada não observada: {alvo}")
        if esperado.get("fis") is True and not fis:
            motivos.append("esperado FIS-xxx não foi gerado")
        if esperado.get("fis") is False and fis:
            motivos.append("FIS-xxx inesperado foi gerado")
        corresponde = not motivos

    return ResultadoFixture(
        nome=nome_fixture,
        tipo=tipo,
        caminho=fixture_dir,
        status=status,
        bloqueado=bloqueado,
        alerta=alerta,
        corresponde=corresponde,
        selos=tuple(dict.fromkeys(item for item in selos if item)),
        sinais=sinais_unico,
        fis=tuple(dict.fromkeys(item for item in fis if item)),
        achados=tuple(achados),
        esperado=esperado,
        motivos=tuple(motivos),
        problemas_visuais=tuple(achados_visuais),
        sensores=sensores.to_dict(),
    )


def _validacao_resumo(pack: PackCarregado) -> dict[str, Any]:
    return {
        "ok": pack.ok,
        "status": pack.status,
        "nome": pack.nome,
        "versao": pack.versao,
        "origem": pack.origem,
        "embutido": pack.embutido,
        "erros": list(pack.erros),
        "avisos": list(pack.avisos),
        "sensores": [
            {
                "nome": item.get("nome"),
                "script": item.get("script"),
                "modo": item.get("modo"),
                "hash_verificado": item.get("hash_verificado"),
            }
            for item in pack.sensores
        ],
        "skills": [skill.to_dict() for skill in pack.skills],
    }


def avaliar_pack_deterministico(
    pack: Union[str, PackCarregado],
    fixtures_dir: Optional[Union[str, Path]] = None,
    *,
    projeto: Union[str, Path] = ".",
    config: Optional[Union[ConfigProjeto, str, Path]] = None,
    ciclo: Union[int, str] = "01",
    home: Optional[Union[str, Path]] = None,
) -> ResultadoAvaliacao:
    """Avalia um pack sobre ``limpa/`` e ``defeitos/*/`` a zero tokens."""
    carregado = validar_pack(pack, projeto, config, home=home)
    validacao = _validacao_resumo(carregado)
    carimbo = timestamp_iso_local()
    if not carregado.ok:
        erro = carregado.erro or "pack inválido"
        return ResultadoAvaliacao(
            ok=False,
            codigo=CODIGO_FALHA,
            status=STATUS_BLOQUEADO,
            pack_nome=carregado.nome,
            validacao=validacao,
            erro=erro,
            envelope={
                "timestamp_iso_local": carimbo,
                "hash_referencia": carregado.hash_referencia,
            },
        )
    raiz_fixtures = (
        Path(fixtures_dir)
        if fixtures_dir is not None
        else (carregado.diretorio / "fixtures_eval" if carregado.diretorio else None)
    )
    if raiz_fixtures is None or not raiz_fixtures.is_dir():
        erro = "diretório de fixtures_eval ausente"
        return ResultadoAvaliacao(
            ok=False,
            codigo=CODIGO_FALHA,
            status=STATUS_BLOQUEADO,
            pack_nome=carregado.nome,
            validacao=validacao,
            erro=erro,
            envelope={
                "timestamp_iso_local": carimbo,
                "hash_referencia": carregado.hash_referencia,
            },
        )
    limpa_dir = raiz_fixtures / "limpa"
    if not limpa_dir.is_dir():
        erro = "fixture limpa/ ausente"
        return ResultadoAvaliacao(
            ok=False,
            codigo=CODIGO_FALHA,
            status=STATUS_BLOQUEADO,
            pack_nome=carregado.nome,
            validacao=validacao,
            erro=erro,
            envelope={
                "timestamp_iso_local": carimbo,
                "hash_referencia": carregado.hash_referencia,
            },
        )
    limpa = _avaliar_fixture(limpa_dir, "limpa", carregado, ciclo)
    defeitos: list[ResultadoFixture] = []
    defeitos_dir = raiz_fixtures / "defeitos"
    if defeitos_dir.is_dir():
        for subdir in sorted(defeitos_dir.iterdir(), key=lambda item: item.name):
            if not subdir.is_dir() or subdir.is_symlink() or subdir.name.startswith("."):
                continue
            defeitos.append(
                _avaliar_fixture(subdir, "defeito", carregado, ciclo, nome=subdir.name)
            )
    falsos_positivos: list[str] = []
    if not limpa.corresponde:
        falsos_positivos.append(
            "limpa: " + "; ".join(limpa.motivos or ("falso positivo",))
        )
    falsos_negativos: list[str] = []
    for defeito in defeitos:
        if not defeito.corresponde:
            falsos_negativos.append(
                f"{defeito.nome}: "
                + "; ".join(defeito.motivos or ("defeito não detectado",))
            )
    ok = not falsos_positivos and not falsos_negativos
    codigo = CODIGO_SUCESSO if ok else CODIGO_FALHA
    hash_ref = hashlib.sha256(
        json.dumps(
            {
                "pack": carregado.hash_referencia,
                "limpa": limpa.corresponde,
                "defeitos": [item.corresponde for item in defeitos],
            },
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()
    return ResultadoAvaliacao(
        ok=ok,
        codigo=codigo,
        status=STATUS_LIMPO if ok else STATUS_BLOQUEADO,
        pack_nome=carregado.nome,
        validacao=validacao,
        limpa=limpa,
        defeitos=tuple(defeitos),
        falsos_negativos=tuple(falsos_negativos),
        falsos_positivos=tuple(falsos_positivos),
        envelope={"timestamp_iso_local": carimbo, "hash_referencia": hash_ref},
    )


avaliar_pack = avaliar_pack_deterministico
