"""Núcleo durável do ciclo em docs/ciclos/ciclo-XX/ e âncora de evidências."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence, Union

from .airlock import sanitizar_texto_airlock, verificar_residual_airlock
from .caminhos import (
    CICLOS_DIR,
    escrever_texto_atomico,
    timestamp_iso_local,
)
from .evidencias import (
    MARCADOR_ANCORA,
    caminho_manifesto_evidencias,
    estampar_ancora_manifesto_evidencias,
    ler_ancora_manifesto_evidencias,
    verificar_integridade_evidencias,
)

SCHEMA_VERSION = 1
ORIGEM_MANIFESTO = "bora.core.ciclos_manifesto:preservar_ciclo"
MARCADOR_ANCORA_EVIDENCIAS = MARCADOR_ANCORA

NOME_PLANO = "plano.md"
NOME_DELIBERACAO = "deliberacao.md"
NOME_RISCOS = "riscos-residuais.md"
NOME_GATE = "gate.md"
NOME_MANIFESTO = "manifesto.md"
NOME_CADERNO = "caderno-revisao-ciclo-{ciclo}.html"

_ARTEFATOS_DURAVEIS = (
    NOME_PLANO,
    NOME_DELIBERACAO,
    NOME_RISCOS,
    NOME_GATE,
    NOME_MANIFESTO,
)

_RE_LINHA_ETAPA = re.compile(
    r"^\|\s*(?P<etapa>[A-Z]{3}-\d{3})\s*\|\s*(?P<titulo>[^|]*?)\s*\|"
    r"\s*(?P<commit>[^|]*?)\s*\|\s*(?P<status>[^|]*?)\s*\|\s*$",
    re.MULTILINE,
)
_RE_ANCORA_LINHA = re.compile(
    r"^\s*-\s*" + re.escape(MARCADOR_ANCORA_EVIDENCIAS) + r"\s*:\s*[0-9a-fA-F]{64}\s*$",
    re.MULTILINE,
)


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
        return caminho.read_text(encoding="utf-8") if caminho.is_file() else ""
    except OSError:
        return ""


@dataclass(frozen=True)
class ResultadoCiclo:
    """Resultado da preservação/geração do núcleo durável do ciclo."""

    ok: bool
    status: str
    ciclo: str
    diretorio: Optional[Path] = None
    arquivos: tuple[Path, ...] = ()
    hashes: Mapping[str, str] = field(default_factory=dict)
    anchors: Mapping[str, str] = field(default_factory=dict)
    fis: tuple[str, ...] = ()
    erros: tuple[str, ...] = ()
    avisos: tuple[str, ...] = ()
    timestamp_iso_local: str = ""

    @property
    def codigo(self) -> int:
        return 0 if self.ok else 2

    def __bool__(self) -> bool:
        return self.ok

    def __int__(self) -> int:
        return self.codigo

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "origem": ORIGEM_MANIFESTO,
            "ok": self.ok,
            "status": self.status,
            "ciclo": self.ciclo,
            "diretorio": str(self.diretorio) if self.diretorio else None,
            "arquivos": [str(item) for item in self.arquivos],
            "hashes": dict(self.hashes),
            "anchors": dict(self.anchors),
            "fis": list(self.fis),
            "erros": list(self.erros),
            "avisos": list(self.avisos),
            "timestamp_iso_local": self.timestamp_iso_local,
        }


def caminho_diretorio_ciclo(
    projeto: Union[str, Path], ciclo: Union[int, str]
) -> Path:
    return Path(projeto) / CICLOS_DIR / f"ciclo-{_nome_ciclo(ciclo)}"


def caminho_manifesto_duravel(
    projeto: Union[str, Path], ciclo: Union[int, str]
) -> Path:
    return caminho_diretorio_ciclo(projeto, ciclo) / NOME_MANIFESTO


def caminho_caderno_html(
    projeto: Union[str, Path], ciclo: Union[int, str]
) -> Path:
    nome = NOME_CADERNO.format(ciclo=_nome_ciclo(ciclo))
    return caminho_diretorio_ciclo(projeto, ciclo) / nome


def fontes_padrao_ciclo(
    projeto: Union[str, Path], ciclo: Union[int, str]
) -> dict[str, Optional[Path]]:
    raiz = Path(projeto)
    nome = _nome_ciclo(ciclo)
    dir_duravel = caminho_diretorio_ciclo(raiz, ciclo)
    base_auditoria = raiz / "docs" / "auditoria" / "consolidado"
    return {
        NOME_PLANO: (
            base_auditoria / f"plano-implementacao-ciclo-{nome}.md"
            if (base_auditoria / f"plano-implementacao-ciclo-{nome}.md").is_file()
            else (dir_duravel / NOME_PLANO)
        ),
        NOME_DELIBERACAO: (
            base_auditoria / f"deliberacao-ciclo-{nome}.md"
            if (base_auditoria / f"deliberacao-ciclo-{nome}.md").is_file()
            else (dir_duravel / NOME_DELIBERACAO)
        ),
        NOME_RISCOS: (
            base_auditoria / f"riscos-residuais-ciclo-{nome}.md"
            if (base_auditoria / f"riscos-residuais-ciclo-{nome}.md").is_file()
            else (dir_duravel / NOME_RISCOS)
        ),
        NOME_GATE: dir_duravel / NOME_GATE,
    }


def parse_manifesto(texto: str) -> dict[str, dict[str, str]]:
    """Extrai mapeamento ``ETP-xxx -> {titulo, commit, status}`` das linhas."""
    etapas: dict[str, dict[str, str]] = {}
    for casou in _RE_LINHA_ETAPA.finditer(texto or ""):
        etapa = casou.group("etapa").strip()
        commit = casou.group("commit").strip().strip("`").strip()
        if commit.lower() in ("pendente", "-", ""):
            commit = ""
        etapas[etapa] = {
            "etapa": etapa,
            "titulo": casou.group("titulo").strip(),
            "commit": commit,
            "status": casou.group("status").strip().strip("`").strip(),
        }
    return etapas


def _extrair_ancoras(texto: str) -> list[str]:
    return _RE_ANCORA_LINHA.findall(texto or "")


def _conteudo_sem_ancoras(texto: str) -> str:
    return _RE_ANCORA_LINHA.sub("", texto or "").rstrip() + "\n"


def _montar_manifesto(
    ciclo_txt: str,
    etapas: Sequence[Mapping[str, str]],
    commits: Sequence[str] = (),
    *,
    status_ciclo: str = "em execução",
    commit_base: str = "",
    commit_final: str = "",
    plano_sha: str = "",
    deliberacao_sha: str = "",
    texto_anterior: str = "",
) -> str:
    linhas = [
        f"# Manifesto do Ciclo {ciclo_txt}",
        "",
        f"- **Ciclo:** {ciclo_txt}",
        f"- **Status:** {status_ciclo}",
        f"- **Atualizado em:** {timestamp_iso_local()}",
    ]
    if commit_base:
        linhas.append(f"- **Commit base:** {commit_base}")
    if commit_final:
        linhas.append(f"- **Commit final:** {commit_final}")
    if plano_sha:
        linhas.append(f"- **Plano durável:** `plano.md` (sha256: {plano_sha})")
    if deliberacao_sha:
        linhas.append(
            f"- **Deliberação durável:** `deliberacao.md` (sha256: {deliberacao_sha})"
        )
    linhas.extend(
        [
            "",
            "## Rastreabilidade das Etapas",
            "",
            "| Etapa | Título técnico | Commit | Status |",
            "| --- | --- | --- | --- |",
        ]
    )
    for etapa in etapas:
        identificador = str(etapa.get("etapa", ""))
        titulo = sanitizar_texto_airlock(
            str(etapa.get("titulo", "")).replace("|", "/")
        )
        commit = str(etapa.get("commit", "")).strip()
        status = str(etapa.get("status", "pendente")).strip() or "pendente"
        celula_commit = f"`{commit}`" if commit else "`pendente`"
        linhas.append(f"| {identificador} | {titulo} | {celula_commit} | {status} |")
    linhas.extend(["", "## Commits do Ciclo", ""])
    if commits:
        for item in commits:
            linhas.append(f"- {item}")
    else:
        linhas.append("- (sem commits registrados)")
    linhas.extend(
        [
            "",
            "## Artefatos",
            "",
            "- `plano.md` e `deliberacao.md` são o núcleo decisório durável.",
            "- `riscos-residuais.md` e `gate.md` são preservados quando existem.",
            "- Artefatos brutos de execução são descartáveis e não integram este histórico.",
            "- `plano.md` é registro histórico; instruções de execução já superadas não valem para ciclos futuros. A rastreabilidade corrente é este manifesto.",
            "",
        ]
    )
    manifesto = "\n".join(linhas)
    ancoras = _extrair_ancoras(texto_anterior)
    if ancoras:
        manifesto = manifesto.rstrip() + "\n\n" + "\n".join(dict.fromkeys(ancoras)) + "\n"
    return manifesto


def _ler_etapas_plano_durável(projeto: Path, ciclo: Union[int, str]) -> list[dict[str, str]]:
    fontes = fontes_padrao_ciclo(projeto, ciclo)
    plano = fontes.get(NOME_PLANO)
    texto = _ler_texto(plano) if plano is not None else ""
    etapas: list[dict[str, str]] = []
    for casou in re.finditer(
        r"^###\s+([A-Z]{3}-\d{3})\s*[—\-–]\s*(.+)$", texto, re.MULTILINE
    ):
        etapas.append(
            {
                "etapa": casou.group(1).strip(),
                "titulo": casou.group(2).strip(),
                "commit": "",
                "status": "pendente",
            }
        )
    return etapas


def atualizar_manifesto(
    projeto: Union[str, Path],
    ciclo: Union[int, str],
    *,
    etapa: Optional[str] = None,
    titulo: Optional[str] = None,
    commit: Optional[str] = None,
    status_etapa: Optional[str] = None,
    etapas: Optional[Sequence[Mapping[str, str]]] = None,
    commits: Optional[Sequence[str]] = None,
    status_ciclo: Optional[str] = None,
    commit_base: Optional[str] = None,
    commit_final: Optional[str] = None,
) -> ResultadoCiclo:
    """Gera/atualiza ``manifesto.md`` preservando a âncora de evidências."""
    raiz = Path(projeto)
    ciclo_txt = _nome_ciclo(ciclo)
    diretorio = caminho_diretorio_ciclo(raiz, ciclo)
    caminho = diretorio / NOME_MANIFESTO
    anterior = _ler_texto(caminho)
    existentes = parse_manifesto(anterior)
    if etapas is None:
        base = _ler_etapas_plano_durável(raiz, ciclo)
        if not base and existentes:
            base = [
                {
                    "etapa": item["etapa"],
                    "titulo": item["titulo"],
                    "commit": item["commit"],
                    "status": item["status"],
                }
                for item in existentes.values()
            ]
        etapas_lista: list[dict[str, str]] = []
        for item in base:
            identificador = item["etapa"]
            registro = dict(existentes.get(identificador, item))
            registro.update(
                {
                    "etapa": identificador,
                    "titulo": registro.get("titulo") or item["titulo"],
                    "commit": registro.get("commit", ""),
                    "status": registro.get("status", "pendente"),
                }
            )
            etapas_lista.append(registro)
        for identificador, registro in existentes.items():
            if not any(item["etapa"] == identificador for item in etapas_lista):
                etapas_lista.append(dict(registro))
        if etapa and not any(item["etapa"] == etapa for item in etapas_lista):
            etapas_lista.append(
                {
                    "etapa": etapa,
                    "titulo": titulo or "",
                    "commit": commit or "",
                    "status": status_etapa or ("concluida" if commit else "pendente"),
                }
            )
    else:
        etapas_lista = [dict(item) for item in etapas]

    if etapa:
        for item in etapas_lista:
            if item.get("etapa") != etapa:
                continue
            if titulo:
                item["titulo"] = titulo
            if commit:
                item["commit"] = commit
            if status_etapa:
                item["status"] = status_etapa
            elif commit:
                item["status"] = "concluida"
            if item.get("commit") and not item.get("status"):
                item["status"] = "concluida"

    commits_anteriores: list[str] = []
    for linha in anterior.splitlines():
        casou = re.match(r"^-\s+`?([0-9a-f]{7,40})`?\s+(.+)$", linha.strip())
        if casou and "feat" in casou.group(2):
            commits_anteriores.append(f"`{casou.group(1)}` {casou.group(2).strip()}")
    for item in etapas_lista:
        if item.get("commit"):
            titulo_item = sanitizar_texto_airlock(str(item.get("titulo", "")))
            registro_commit = f"`{item['commit']}` {titulo_item}".strip()
            if not any(
                registro_commit.split()[0] == existente.split()[0]
                for existente in commits_anteriores
                if existente.split()
            ):
                commits_anteriores.append(registro_commit.strip())
    if commits is not None:
        commits_anteriores = [str(item) for item in commits]

    plano_sha = ""
    deliberacao_sha = ""
    fontes = fontes_padrao_ciclo(raiz, ciclo)
    if fontes.get(NOME_PLANO) and fontes[NOME_PLANO].is_file():
        plano_sha = _sha256_texto(_ler_texto(fontes[NOME_PLANO]))
    if fontes.get(NOME_DELIBERACAO) and fontes[NOME_DELIBERACAO].is_file():
        deliberacao_sha = _sha256_texto(_ler_texto(fontes[NOME_DELIBERACAO]))
    # preserva metadados anteriores quando não recalculados
    for chave, alvo in (
        ("plano_sha", plano_sha),
        ("deliberacao_sha", deliberacao_sha),
    ):
        if not alvo:
            casou = re.search(
                r"(?:Plano durável|Deliberação durável).*?sha256:\s*([0-9a-f]{64})",
                anterior,
            )
            if casou and chave == "plano_sha" and "Plano durável" in casou.group(0):
                plano_sha = casou.group(1)
            elif casou and chave == "deliberacao_sha" and "Deliberação" in casou.group(0):
                deliberacao_sha = casou.group(1)
    if not plano_sha:
        casou = re.search(r"Plano durável.*?sha256:\s*([0-9a-f]{64})", anterior)
        plano_sha = casou.group(1) if casou else ""
    if not deliberacao_sha:
        casou = re.search(
            r"Deliberação durável.*?sha256:\s*([0-9a-f]{64})", anterior
        )
        deliberacao_sha = casou.group(1) if casou else ""
    if commit_base is None:
        casou = re.search(r"Commit base:\**\s*([0-9a-f]{7,40})", anterior)
        commit_base = casou.group(1) if casou else ""
    if commit_final is None:
        casou = re.search(r"Commit final:\**\s*([0-9a-f]{7,40})", anterior)
        commit_final = casou.group(1) if casou else ""
    if status_ciclo is None:
        casou = re.search(r"\*\*Status:\*\*\s*(.+)", anterior)
        status_ciclo = casou.group(1).strip() if casou else "em execução"

    conteudo = _montar_manifesto(
        ciclo_txt,
        etapas_lista,
        commits_anteriores,
        status_ciclo=status_ciclo,
        commit_base=commit_base or "",
        commit_final=commit_final or "",
        plano_sha=plano_sha,
        deliberacao_sha=deliberacao_sha,
        texto_anterior=anterior,
    )
    conteudo = sanitizar_texto_airlock(conteudo)
    verificar_residual_airlock(conteudo, arquivo=caminho.name)
    escrever_texto_atomico(caminho, conteudo)
    return ResultadoCiclo(
        ok=True,
        status="MANIFESTO_ATUALIZADO",
        ciclo=ciclo_txt,
        diretorio=diretorio,
        arquivos=(caminho,),
        hashes={NOME_MANIFESTO: _sha256_texto(conteudo)},
        anchors={"manifesto": conteudo and _sha256_texto(conteudo)},
        timestamp_iso_local=timestamp_iso_local(),
    )


def registrar_commit_etapa(
    projeto: Union[str, Path],
    ciclo: Union[int, str],
    etapa: str,
    titulo: str,
    commit: str,
    *,
    status_etapa: str = "concluida",
    caminho_manifesto: Optional[Union[str, Path]] = None,
) -> ResultadoCiclo:
    """Registra o commit real da etapa no manifesto durável."""
    if caminho_manifesto is None:
        return atualizar_manifesto(
            projeto,
            ciclo,
            etapa=etapa,
            titulo=titulo,
            commit=commit,
            status_etapa=status_etapa,
        )
    raiz = Path(projeto)
    caminho = Path(caminho_manifesto)
    anterior = _ler_texto(caminho)
    existentes = parse_manifesto(anterior)
    if etapa not in existentes:
        existentes[etapa] = {
            "etapa": etapa,
            "titulo": titulo,
            "commit": commit,
            "status": status_etapa,
        }
    else:
        existentes[etapa].update(
            {
                "titulo": existentes[etapa].get("titulo") or titulo,
                "commit": commit,
                "status": status_etapa,
            }
        )
    lista = list(existentes.values())
    commits = []
    for linha in anterior.splitlines():
        casou = re.match(r"^-\s+`?([0-9a-f]{7,40})`?\s+(.+)$", linha.strip())
        if casou and "feat" in casou.group(2):
            commits.append(f"`{casou.group(1)}` {casou.group(2).strip()}")
    novo_commit = f"`{commit}` {sanitizar_texto_airlock(titulo)}"
    if not any(item.split()[0] == novo_commit.split()[0] for item in commits):
        commits.append(novo_commit)
    conteudo = _montar_manifesto(
        _nome_ciclo(ciclo),
        lista,
        commits,
        texto_anterior=anterior,
    )
    conteudo = sanitizar_texto_airlock(conteudo)
    verificar_residual_airlock(conteudo, arquivo=caminho.name)
    escrever_texto_atomico(caminho, conteudo)
    return ResultadoCiclo(
        ok=True,
        status="COMMIT_REGISTRADO",
        ciclo=_nome_ciclo(ciclo),
        diretorio=caminho.parent,
        arquivos=(caminho,),
        hashes={NOME_MANIFESTO: _sha256_texto(conteudo)},
        timestamp_iso_local=timestamp_iso_local(),
    )


def preservar_ciclo(
    projeto: Union[str, Path],
    ciclo: Union[int, str],
    *,
    origens: Optional[Mapping[str, Union[str, Path, None]]] = None,
    etapas: Optional[Sequence[Mapping[str, str]]] = None,
    estampar_ancora: bool = True,
) -> ResultadoCiclo:
    """Preserva plano, deliberação, riscos, gate e manifesto em docs/ciclos/ciclo-XX/."""
    raiz = Path(projeto)
    ciclo_txt = _nome_ciclo(ciclo)
    diretorio = caminho_diretorio_ciclo(raiz, ciclo)
    diretorio.mkdir(parents=True, exist_ok=True)
    fontes = fontes_padrao_ciclo(raiz, ciclo)
    if origens:
        for nome, valor in origens.items():
            if valor is not None:
                fontes[nome] = Path(valor)
    escritos: list[Path] = []
    hashes: dict[str, str] = {}
    avisos: list[str] = []
    for nome in (NOME_PLANO, NOME_DELIBERACAO, NOME_RISCOS, NOME_GATE):
        origem = fontes.get(nome)
        destino = diretorio / nome
        if origem is None or not Path(origem).is_file():
            continue
        if Path(origem).resolve() == destino.resolve():
            hashes[nome] = _sha256_texto(_ler_texto(destino))
            escritos.append(destino)
            continue
        conteudo = Path(origem).read_text(encoding="utf-8", errors="replace")
        limpo = sanitizar_texto_airlock(conteudo)
        if limpo != conteudo:
            avisos.append(f"conteúdo sanitizado ao preservar {nome}")
        escrever_texto_atomico(destino, limpo)
        hashes[nome] = _sha256_texto(limpo)
        escritos.append(destino)
    resultado_manifesto = atualizar_manifesto(
        raiz,
        ciclo,
        etapas=etapas,
        status_ciclo="em execução",
    )
    escritos.extend(resultado_manifesto.arquivos)
    hashes.update(dict(resultado_manifesto.hashes))
    caminho_manifesto = diretorio / NOME_MANIFESTO
    anchors: dict[str, str] = {}
    if estampar_ancora:
        caminho_evidencias = caminho_manifesto_evidencias(raiz, ciclo)
        if caminho_evidencias.is_file():
            try:
                caminho_manifesto = estampar_ancora_manifesto_evidencias(
                    raiz, ciclo
                )
            except ValueError as exc:
                if "diverge" in str(exc):
                    return ResultadoCiclo(
                        ok=False,
                        status="BLOQUEADO_ANCORA",
                        ciclo=ciclo_txt,
                        diretorio=diretorio,
                        arquivos=tuple(escritos),
                        hashes=hashes,
                        fis=(_fis_id(f"ancora-divergente:{ciclo_txt}"),),
                        erros=(str(exc),),
                        avisos=tuple(avisos),
                        timestamp_iso_local=timestamp_iso_local(),
                    )
                avisos.append(str(exc))
            else:
                if caminho_manifesto not in escritos:
                    escritos.append(caminho_manifesto)
        ancora = ler_ancora_manifesto_evidencias(raiz, ciclo)
        if ancora:
            anchors["manifesto_evidencias"] = ancora
    hashes[NOME_MANIFESTO] = _sha256_texto(_ler_texto(caminho_manifesto))
    return ResultadoCiclo(
        ok=True,
        status="CICLO_PRESERVADO",
        ciclo=ciclo_txt,
        diretorio=diretorio,
        arquivos=tuple(dict.fromkeys(escritos)),
        hashes=hashes,
        anchors=anchors,
        avisos=tuple(avisos),
        timestamp_iso_local=timestamp_iso_local(),
    )


def verificar_ancora_evidencias(
    projeto: Union[str, Path], ciclo: Union[int, str]
) -> dict[str, Any]:
    """Confronta a âncora durável com o manifesto vivo (FIS bloqueante)."""
    raiz = Path(projeto)
    ancora = ler_ancora_manifesto_evidencias(raiz, ciclo)
    caminho_vivo = caminho_manifesto_evidencias(raiz, ciclo)
    if ainda_ausente(caminho_vivo):
        if ancora is None:
            return {
                "ok": True,
                "status": "SEM_ANCORA",
                "ancora": None,
                "hash_vivo": None,
                "fis": (),
            }
        fis = _fis_id(f"ancora-sem-manifesto:{ancora}")
        return {
            "ok": False,
            "status": "BLOQUEADO",
            "ancora": ancora,
            "hash_vivo": None,
            "fis": (fis,),
            "erro": "manifesto de evidências ausente com âncora durável estampada",
        }
    verificacao = verificar_integridade_evidencias(raiz, ciclo, verificar_ancora=True)
    if not verificacao.ok:
        return {
            "ok": False,
            "status": "BLOQUEADO",
            "ancora": ancora,
            "hash_vivo": verificacao.hash_conteudo,
            "fis": tuple(verificacao.fis),
            "erro": verificacao.erro or "divergência entre âncora e manifesto vivo",
        }
    return {
        "ok": True,
        "status": "INTEGRO",
        "ancora": ancora,
        "hash_vivo": verificacao.hash_conteudo,
        "fis": (),
    }


def ainda_ausente(caminho: Path) -> bool:
    return not Path(caminho).is_file()


preservar_artefatos_ciclo = preservar_ciclo
gerar_manifesto = atualizar_manifesto
atualizar_manifesto_ciclo = atualizar_manifesto
confrontar_ancora_manifesto = verificar_ancora_evidencias
verificar_integridade_ancora = verificar_ancora_evidencias
