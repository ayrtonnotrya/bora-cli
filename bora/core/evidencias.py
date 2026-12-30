"""Manifesto SHA-256 imutável de evidências e cópia sanitizada para egresso."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional, Sequence, Union

from .caminhos import (
    caminho_estado_protegido,
    escrever_texto_atomico,
    timestamp_iso_local,
)

NOME_MANIFESTO_EVIDENCIAS = "_manifesto_evidencias.json"
SCHEMA_VERSION = 1
ORIGEM_MANIFESTO = "bora.core.evidencias:gerar_manifesto_evidencias"
HASH_GENESIS = "0" * 64
MARCADOR_ANCORA = "ANCORA_MANIFESTO_EVIDENCIAS"
TIMEOUT_FERRAMENTA_PADRAO_S = 10

_EXTENSOES_METADADOS = {
    ".jpg",
    ".jpeg",
    ".png",
    ".tif",
    ".tiff",
    ".webp",
    ".heic",
    ".pdf",
}
_EXTENSOES_EXIFTOOL_EGRESSO = {
    ".jpg",
    ".jpeg",
    ".png",
    ".tif",
    ".tiff",
    ".webp",
    ".heic",
    ".pdf",
}
_RE_HASH = re.compile(r"^[0-9a-f]{64}$")
_RE_ANCORA = re.compile(
    r"(?:ANCORA_MANIFESTO_EVIDENCIAS|Âncora do manifesto de evidências)"
    r"[^\n0-9a-fA-F]*([0-9a-fA-F]{64})",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ResultadoEvidencias:
    """Resultado serializável de geração ou verificação do manifesto."""

    ok: bool
    status: str
    caminho: Optional[Path] = None
    hash_conteudo: Optional[str] = None
    fis: tuple[str, ...] = ()
    modificados: tuple[str, ...] = ()
    removidos: tuple[str, ...] = ()
    adicionados: tuple[str, ...] = ()
    avisos: tuple[str, ...] = ()
    erro: Optional[str] = None
    manifesto: Optional[Mapping[str, Any]] = None
    ferramentas_metadados: Optional[Mapping[str, str]] = None

    def __bool__(self) -> bool:
        return self.ok

    def to_dict(self) -> dict[str, Any]:
        base = {
            "ok": self.ok,
            "status": self.status,
            "caminho": str(self.caminho) if self.caminho is not None else None,
            "hash_conteudo": self.hash_conteudo,
            "fis": list(self.fis),
            "modificados": list(self.modificados),
            "removidos": list(self.removidos),
            "adicionados": list(self.adicionados),
            "avisos": list(self.avisos),
            "erro": self.erro,
            "manifesto": dict(self.manifesto) if self.manifesto else None,
            "ferramentas_metadados": (
                dict(self.ferramentas_metadados)
                if self.ferramentas_metadados
                else None
            ),
        }
        if self.manifesto:
            base["arquivos"] = dict(self.manifesto.get("arquivos", {}))
            base["hash_anterior"] = self.manifesto.get("hash_anterior")
        return base

    def __getitem__(self, chave: str) -> Any:
        return self.to_dict()[chave]

    def get(self, chave: str, padrao: Any = None) -> Any:
        return self.to_dict().get(chave, padrao)


@dataclass(frozen=True)
class ResultadoCopiaSanitizada:
    ok: bool
    status: str
    origem: Optional[Path]
    destino: Optional[Path]
    avisos: tuple[str, ...] = ()
    ferramentas_ausentes: tuple[str, ...] = ()
    erro: Optional[str] = None

    def __bool__(self) -> bool:
        return self.ok

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "origem": str(self.origem) if self.origem is not None else None,
            "destino": str(self.destino) if self.destino is not None else None,
            "avisos": list(self.avisos),
            "ferramentas_ausentes": list(self.ferramentas_ausentes),
            "erro": self.erro,
        }

    def __getitem__(self, chave: str) -> Any:
        return self.to_dict()[chave]

    def get(self, chave: str, padrao: Any = None) -> Any:
        return self.to_dict().get(chave, padrao)


def _nome_ciclo(ciclo: Union[int, str]) -> str:
    if isinstance(ciclo, int):
        return f"{ciclo:02d}"
    return str(ciclo)


def _json_canonico(dados: Any) -> str:
    return json.dumps(
        dados,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )


def _sha256_texto(texto: str) -> str:
    return hashlib.sha256(texto.encode("utf-8")).hexdigest()


def sha256_arquivo(caminho: Union[str, Path]) -> str:
    """Calcula SHA-256 de um arquivo em blocos."""
    digest = hashlib.sha256()
    with Path(caminho).open("rb") as arquivo:
        for bloco in iter(lambda: arquivo.read(1024 * 1024), b""):
            digest.update(bloco)
    return digest.hexdigest()


def _fis_id(rotulo: str) -> str:
    numero = int(_sha256_texto(rotulo)[:8], 16) % 1000
    return f"FIS-{numero:03d}"


def caminho_manifesto_evidencias(
    projeto: Union[str, Path], ciclo: Union[int, str]
) -> Path:
    """Caminho do manifesto protegido fora da árvore de trabalho."""
    return caminho_estado_protegido(
        projeto, ciclo, NOME_MANIFESTO_EVIDENCIAS
    )


def caminho_manifesto_ciclo(
    projeto: Union[str, Path], ciclo: Union[int, str]
) -> Path:
    """Caminho do manifesto durável do ciclo que guarda a âncora."""
    return (
        Path(projeto)
        / "docs"
        / "ciclos"
        / f"ciclo-{_nome_ciclo(ciclo)}"
        / "manifesto.md"
    )


def _normalizar_diretorios(
    diretorios: Optional[Union[str, Sequence[str]]]
) -> tuple[str, ...]:
    if diretorios is None:
        return ("evidencias",)
    if isinstance(diretorios, str):
        return (diretorios,)
    return tuple(str(item) for item in diretorios)


def _coletar_arquivos(
    projeto: Union[str, Path], diretorios: Iterable[str]
) -> tuple[dict[str, dict[str, Any]], list[str]]:
    raiz = Path(projeto).resolve()
    arquivos: dict[str, dict[str, Any]] = {}
    avisos: list[str] = []
    for diretorio_relativo in sorted(set(diretorios)):
        base_rel = Path(diretorio_relativo)
        if base_rel.is_absolute():
            avisos.append(
                f"diretório de evidência absoluto ignorado: {diretorio_relativo}"
            )
            continue
        base_bruto = raiz / base_rel
        if base_bruto.is_symlink():
            avisos.append(
                f"diretório de evidência symlink ignorado: {diretorio_relativo}"
            )
            continue
        base = base_bruto.resolve()
        if not base.is_relative_to(raiz):
            avisos.append(
                f"diretório de evidência fora do projeto ignorado: {diretorio_relativo}"
            )
            continue
        if not base.exists():
            avisos.append(f"diretório de evidência ausente: {diretorio_relativo}")
            continue
        if not base.is_dir():
            avisos.append(f"caminho de evidência não é diretório: {diretorio_relativo}")
            continue
        for pasta, subpastas, nomes in os.walk(base, followlinks=False):
            pasta_path = Path(pasta)
            subpastas[:] = sorted(
                nome
                for nome in subpastas
                if not (pasta_path / nome).is_symlink()
            )
            for nome in sorted(nomes):
                caminho = pasta_path / nome
                if caminho.is_symlink():
                    avisos.append(
                        "symlink ignorado em evidências: "
                        + caminho.relative_to(raiz).as_posix()
                    )
                    continue
                if not caminho.is_file():
                    continue
                relativo = caminho.relative_to(raiz).as_posix()
                arquivos[relativo] = {
                    "sha256": sha256_arquivo(caminho),
                    "tamanho": caminho.stat().st_size,
                }
    return dict(sorted(arquivos.items())), sorted(set(avisos))


def _ferramenta(nome: str) -> Optional[str]:
    return shutil.which(nome)


def detectar_metadados(
    caminho: Union[str, Path],
    timeout_s: int = TIMEOUT_FERRAMENTA_PADRAO_S,
) -> dict[str, Any]:
    """Detecta metadados EXIF/GPS/PDF via ferramentas opcionais seguras."""
    destino = Path(caminho)
    resultado: dict[str, Any] = {
        "exif": False,
        "gps": False,
        "pdf_metadados": (),
        "avisos": [],
        "ferramentas": {},
    }
    if not destino.is_file():
        return resultado
    exiftool = _ferramenta("exiftool")
    if exiftool:
        resultado["ferramentas"]["exiftool"] = "PRESENTE"
        try:
            processo = subprocess.run(
                [exiftool, "-json", "-n", str(destino)],
                capture_output=True,
                text=True,
                timeout=timeout_s,
                shell=False,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            resultado["avisos"].append(
                f"exiftool indisponível na execução: {type(exc).__name__}"
            )
        else:
            if processo.returncode == 0 and processo.stdout.strip():
                try:
                    dados = json.loads(processo.stdout)
                except json.JSONDecodeError:
                    resultado["avisos"].append(
                        f"saída inválida de exiftool em {destino.name}"
                    )
                else:
                    registro = dados[0] if isinstance(dados, list) and dados else {}
                    if isinstance(registro, dict):
                        chaves = {str(chave) for chave in registro}
                        gps = any("gps" in chave.lower() for chave in chaves)
                        exif = any(
                            "exif" in chave.lower()
                            or chave.lower()
                            in {
                                "make",
                                "model",
                                "orientation",
                                "datetimeoriginal",
                                "software",
                                "artist",
                            }
                            for chave in chaves
                        )
                        resultado["gps"] = gps
                        resultado["exif"] = exif or gps
                        if gps:
                            resultado["avisos"].append(
                                f"metadado GPS detectado em {destino.name}"
                            )
                        elif exif:
                            resultado["avisos"].append(
                                f"metadado EXIF detectado em {destino.name}"
                            )
            elif processo.returncode != 0:
                resultado["avisos"].append(
                    f"exiftool retornou código {processo.returncode} em {destino.name}"
                )
    else:
        resultado["ferramentas"]["exiftool"] = "AUSENTE"
    if destino.suffix.lower() == ".pdf":
        pdfinfo = _ferramenta("pdfinfo")
        if pdfinfo:
            resultado["ferramentas"]["pdfinfo"] = "PRESENTE"
            try:
                processo = subprocess.run(
                    [pdfinfo, str(destino)],
                    capture_output=True,
                    text=True,
                    timeout=timeout_s,
                    shell=False,
                    check=False,
                )
            except (OSError, subprocess.SubprocessError) as exc:
                resultado["avisos"].append(
                    f"pdfinfo indisponível na execução: {type(exc).__name__}"
                )
            else:
                campos = []
                if processo.returncode == 0:
                    for linha in processo.stdout.splitlines():
                        if ":" not in linha:
                            continue
                        chave, valor = linha.split(":", 1)
                        chave_limpa = chave.strip()
                        if chave_limpa in {
                            "Author",
                            "Creator",
                            "Producer",
                            "CreationDate",
                            "ModDate",
                            "Title",
                            "Subject",
                            "Keywords",
                        } and valor.strip():
                            campos.append(chave_limpa)
                if campos:
                    resultado["pdf_metadados"] = tuple(sorted(campos))
                    resultado["avisos"].append(
                        "metadados PDF detectados em "
                        f"{destino.name}: {', '.join(sorted(campos))}"
                    )
        else:
            resultado["ferramentas"]["pdfinfo"] = "AUSENTE"
    return resultado


def _detectar_metadados_arvore(
    projeto: Path,
    arquivos: Mapping[str, Mapping[str, Any]],
    timeout_s: int,
) -> tuple[list[str], dict[str, str]]:
    avisos: list[str] = []
    ferramentas: dict[str, str] = {}
    for relativo in arquivos:
        if Path(relativo).suffix.lower() not in _EXTENSOES_METADADOS:
            continue
        detectado = detectar_metadados(projeto / relativo, timeout_s)
        avisos.extend(detectado["avisos"])
        for nome, estado in detectado["ferramentas"].items():
            if estado == "AUSENTE":
                ferramentas[nome] = "AUSENTE"
            else:
                ferramentas.setdefault(nome, estado)
    return sorted(set(avisos)), ferramentas


def _hash_conteudo_manifesto(
    arquivos: Mapping[str, Any],
    diretorios: Sequence[str],
    hash_anterior: str,
) -> str:
    carga = {
        "arquivos": arquivos,
        "diretorios": sorted(diretorios),
        "hash_anterior": hash_anterior,
    }
    return _sha256_texto(_json_canonico(carga))


def _validar_estrutura_manifesto(
    dados: Any,
) -> tuple[Optional[dict[str, Any]], Optional[str]]:
    if not isinstance(dados, dict):
        return None, "manifesto não é um objeto JSON"
    obrigatorios = (
        "schema_version",
        "origem",
        "hash_referencia",
        "timestamp_iso_local",
        "status",
        "hash_anterior",
        "hash_conteudo",
        "arquivos",
        "diretorios",
    )
    for campo in obrigatorios:
        if campo not in dados:
            return None, f"campo obrigatório ausente no manifesto: {campo}"
    if dados.get("schema_version") != SCHEMA_VERSION:
        return None, "schema_version inválido no manifesto"
    if not isinstance(dados.get("arquivos"), dict):
        return None, "arquivos inválidos no manifesto"
    if not isinstance(dados.get("diretorios"), list):
        return None, "diretorios inválidos no manifesto"
    arquivos = dados["arquivos"]
    for relativo, entrada in arquivos.items():
        if not isinstance(relativo, str) or not isinstance(entrada, dict):
            return None, "entrada de arquivo inválida no manifesto"
        if not _RE_HASH.fullmatch(str(entrada.get("sha256", ""))):
            return None, f"hash inválido no manifesto para {relativo}"
    hash_anterior = str(dados.get("hash_anterior", ""))
    hash_conteudo = str(dados.get("hash_conteudo", ""))
    if not _RE_HASH.fullmatch(hash_anterior) or not _RE_HASH.fullmatch(hash_conteudo):
        return None, "hash encadeado inválido no manifesto"
    if dados.get("hash_referencia") != hash_conteudo:
        return None, "hash_referencia diverge de hash_conteudo"
    recomputado = _hash_conteudo_manifesto(
        arquivos, dados["diretorios"], hash_anterior
    )
    if recomputado != hash_conteudo:
        return None, "hash_conteudo corrupto no manifesto"
    return dados, None


def _ler_manifesto(
    caminho: Path,
) -> tuple[Optional[dict[str, Any]], Optional[str]]:
    try:
        texto = caminho.read_text(encoding="utf-8")
    except OSError as exc:
        return None, f"falha ao ler manifesto: {type(exc).__name__}"
    try:
        dados = json.loads(texto)
    except json.JSONDecodeError:
        return None, "manifesto corrompido (JSON inválido)"
    return _validar_estrutura_manifesto(dados)


def gerar_manifesto_evidencias(
    projeto: Union[str, Path] = ".",
    ciclo: Union[int, str] = "01",
    diretorios: Optional[Union[str, Sequence[str]]] = None,
    detectar_metadados: bool = True,
    timeout_s: int = TIMEOUT_FERRAMENTA_PADRAO_S,
    **opcoes: Any,
) -> ResultadoEvidencias:
    """Sela pela primeira vez os diretórios de evidências; nunca regenera."""
    if "detectar_metadata" in opcoes:
        detectar_metadados = bool(opcoes.pop("detectar_metadata"))
    if opcoes:
        chave = next(iter(opcoes))
        raise TypeError(f"argumento inesperado: {chave}")
    raiz = Path(projeto).resolve()
    dirs = _normalizar_diretorios(diretorios)
    caminho = caminho_manifesto_evidencias(raiz, ciclo)
    ancora = ler_ancora_manifesto_evidencias(raiz, ciclo)
    if caminho.exists():
        dados, erro = _ler_manifesto(caminho)
        if erro is not None or dados is None:
            return ResultadoEvidencias(
                ok=False,
                status="BLOQUEADO",
                caminho=caminho,
                fis=(_fis_id(f"corrompido:{erro}"),),
                erro=erro,
            )
        if ancora is not None and ancora != dados["hash_conteudo"]:
            return ResultadoEvidencias(
                ok=False,
                status="BLOQUEADO",
                caminho=caminho,
                hash_conteudo=str(dados["hash_conteudo"]),
                fis=(_fis_id(f"ancora_divergente:{ancora}:{dados['hash_conteudo']}"),),
                erro="âncora durável diverge do manifesto vivo",
                manifesto=dados,
            )
        return ResultadoEvidencias(
            ok=True,
            status="JA_EXISTE",
            caminho=caminho,
            hash_conteudo=str(dados["hash_conteudo"]),
            manifesto=dados,
        )
    if ancora is not None:
        return ResultadoEvidencias(
            ok=False,
            status="BLOQUEADO",
            caminho=caminho,
            fis=(_fis_id(f"manifesto_ausente_com_ancora:{ancora}"),),
            erro=(
                "manifesto de evidências ausente com âncora durável "
                "estampada; regeneração bloqueada"
            ),
        )
    arquivos, avisos = _coletar_arquivos(raiz, dirs)
    ferramentas: dict[str, str] = {}
    if detectar_metadados:
        avisos_meta, ferramentas = _detectar_metadados_arvore(
            raiz, arquivos, timeout_s
        )
        avisos.extend(avisos_meta)
        avisos = sorted(set(avisos))
    hash_anterior = HASH_GENESIS
    hash_conteudo = _hash_conteudo_manifesto(arquivos, dirs, hash_anterior)
    manifesto = {
        "schema_version": SCHEMA_VERSION,
        "origem": ORIGEM_MANIFESTO,
        "hash_referencia": hash_conteudo,
        "timestamp_iso_local": timestamp_iso_local(),
        "status": "SELADO",
        "hash_anterior": hash_anterior,
        "hash_conteudo": hash_conteudo,
        "diretorios": sorted(dirs),
        "arquivos": arquivos,
        "avisos": avisos,
        "ferramentas_metadados": ferramentas,
    }
    try:
        escrever_texto_atomico(
            caminho,
            json.dumps(manifesto, ensure_ascii=False, indent=2, sort_keys=True)
            + "\n",
        )
    except OSError as exc:
        return ResultadoEvidencias(
            ok=False,
            status="BLOQUEADO",
            caminho=caminho,
            fis=(_fis_id("escrita_manifesto"),),
            erro=f"falha ao gravar manifesto: {type(exc).__name__}",
        )
    return ResultadoEvidencias(
        ok=True,
        status="SELADO",
        caminho=caminho,
        hash_conteudo=hash_conteudo,
        avisos=tuple(avisos),
        manifesto=manifesto,
        ferramentas_metadados=ferramentas,
    )


def ler_ancora_manifesto_evidencias(
    projeto: Union[str, Path], ciclo: Union[int, str]
) -> Optional[str]:
    """Lê a âncora imutável do manifesto no ``manifesto.md`` durável."""
    caminho = caminho_manifesto_ciclo(projeto, ciclo)
    if not caminho.is_file():
        return None
    try:
        texto = caminho.read_text(encoding="utf-8")
    except OSError:
        return None
    match = _RE_ANCORA.search(texto)
    if match:
        return match.group(1).lower()
    return None


def estampar_ancora_manifesto_evidencias(
    projeto: Union[str, Path],
    ciclo: Union[int, str],
    hash_conteudo: Optional[str] = None,
) -> Path:
    """Estampa a âncora inicial no manifesto durável, sem permitir troca."""
    raiz = Path(projeto).resolve()
    if hash_conteudo is None:
        caminho = caminho_manifesto_evidencias(raiz, ciclo)
        dados, erro = _ler_manifesto(caminho)
        if erro is not None or dados is None:
            raise ValueError(f"manifesto de evidências inválido: {erro}")
        hash_conteudo = str(dados["hash_conteudo"])
    if not _RE_HASH.fullmatch(hash_conteudo):
        raise ValueError("hash de âncora inválido")
    caminho_md = caminho_manifesto_ciclo(raiz, ciclo)
    existente = ler_ancora_manifesto_evidencias(raiz, ciclo)
    if existente is not None:
        if existente != hash_conteudo:
            raise ValueError("âncora do manifesto já estampada diverge")
        return caminho_md
    linha = f"- {MARCADOR_ANCORA}: {hash_conteudo}\n"
    if caminho_md.exists():
        texto = caminho_md.read_text(encoding="utf-8")
        if texto and not texto.endswith("\n"):
            texto += "\n"
        texto += linha
    else:
        texto = linha
    escrever_texto_atomico(caminho_md, texto)
    return caminho_md


def verificar_integridade_evidencias(
    projeto: Union[str, Path] = ".",
    ciclo: Union[int, str] = "01",
    diretorios: Optional[Union[str, Sequence[str]]] = None,
    verificar_ancora: bool = True,
) -> ResultadoEvidencias:
    """Verifica fail-closed o manifesto contra a árvore atual e a âncora."""
    raiz = Path(projeto).resolve()
    caminho = caminho_manifesto_evidencias(raiz, ciclo)
    ancora = (
        ler_ancora_manifesto_evidencias(raiz, ciclo)
        if verificar_ancora
        else None
    )
    if not caminho.exists():
        fis = _fis_id("manifesto_ausente")
        return ResultadoEvidencias(
            ok=False,
            status="BLOQUEADO",
            caminho=caminho,
            fis=(fis,),
            erro="manifesto de evidências ausente",
        )
    dados, erro = _ler_manifesto(caminho)
    if erro is not None or dados is None:
        return ResultadoEvidencias(
            ok=False,
            status="BLOQUEADO",
            caminho=caminho,
            fis=(_fis_id(f"corrompido:{erro}"),),
            erro=erro,
        )
    hash_conteudo = str(dados["hash_conteudo"])
    if verificar_ancora and ancora is not None and ancora != hash_conteudo:
        return ResultadoEvidencias(
            ok=False,
            status="BLOQUEADO",
            caminho=caminho,
            hash_conteudo=hash_conteudo,
            fis=(_fis_id(f"ancora_divergente:{ancora}:{hash_conteudo}"),),
            erro="âncora durável diverge do manifesto vivo",
            manifesto=dados,
        )
    dirs_manifesto = tuple(str(item) for item in dados["diretorios"])
    dirs_efetivos = (
        _normalizar_diretorios(diretorios)
        if diretorios is not None
        else dirs_manifesto
    )
    atuais, avisos = _coletar_arquivos(raiz, dirs_efetivos)
    registrados = dados["arquivos"]
    removidos = sorted(set(registrados) - set(atuais))
    adicionados = sorted(set(atuais) - set(registrados))
    modificados = sorted(
        relativo
        for relativo in set(registrados) & set(atuais)
        if registrados[relativo].get("sha256") != atuais[relativo].get("sha256")
        or registrados[relativo].get("tamanho") != atuais[relativo].get("tamanho")
    )
    if removidos or adicionados or modificados:
        fis: list[str] = []
        for rotulo in (
            [f"modificado:{item}" for item in modificados]
            + [f"removido:{item}" for item in removidos]
            + [f"adicionado:{item}" for item in adicionados]
        ):
            fis.append(_fis_id(rotulo))
        return ResultadoEvidencias(
            ok=False,
            status="BLOQUEADO",
            caminho=caminho,
            hash_conteudo=hash_conteudo,
            fis=tuple(sorted(set(fis))),
            modificados=tuple(modificados),
            removidos=tuple(removidos),
            adicionados=tuple(adicionados),
            avisos=tuple(avisos),
            erro="evidências divergem do manifesto selado",
            manifesto=dados,
        )
    return ResultadoEvidencias(
        ok=True,
        status="INTEGRO",
        caminho=caminho,
        hash_conteudo=hash_conteudo,
        avisos=tuple(avisos),
        manifesto=dados,
    )


def copiar_evidencia_sanitizada(
    origem: Union[str, Path],
    destino: Union[str, Path],
    remover_metadados: bool = True,
    timeout_s: int = 15,
) -> ResultadoCopiaSanitizada:
    """Copia evidência para egresso removendo metadados somente na cópia."""
    caminho_origem = Path(origem)
    caminho_destino = Path(destino)
    if not caminho_origem.exists() or not caminho_origem.is_file():
        return ResultadoCopiaSanitizada(
            ok=False,
            status="BLOQUEADO",
            origem=caminho_origem,
            destino=caminho_destino,
            erro="arquivo de origem inexistente ou não regular",
        )
    if caminho_origem.is_symlink():
        return ResultadoCopiaSanitizada(
            ok=False,
            status="BLOQUEADO",
            origem=caminho_origem,
            destino=caminho_destino,
            erro="symlink não é aceito como evidência",
        )
    if caminho_origem.resolve() == caminho_destino.resolve():
        return ResultadoCopiaSanitizada(
            ok=False,
            status="BLOQUEADO",
            origem=caminho_origem,
            destino=caminho_destino,
            erro="destino não pode sobrescrever a evidência original",
        )
    try:
        caminho_destino.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(caminho_origem, caminho_destino)
    except OSError as exc:
        return ResultadoCopiaSanitizada(
            ok=False,
            status="BLOQUEADO",
            origem=caminho_origem,
            destino=caminho_destino,
            erro=f"falha ao copiar evidência: {type(exc).__name__}",
        )
    avisos: list[str] = []
    ausentes: list[str] = []
    if remover_metadados and caminho_destino.suffix.lower() in _EXTENSOES_EXIFTOOL_EGRESSO:
        exiftool = _ferramenta("exiftool")
        if not exiftool:
            ausentes.append("exiftool")
            avisos.append(
                "exiftool ausente; metadados permanecem na cópia de egresso"
            )
        else:
            try:
                processo = subprocess.run(
                    [
                        exiftool,
                        "-all=",
                        "-overwrite_original",
                        str(caminho_destino),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=timeout_s,
                    shell=False,
                    check=False,
                )
            except (OSError, subprocess.SubprocessError) as exc:
                avisos.append(
                    f"exiftool falhou na cópia: {type(exc).__name__}"
                )
            else:
                if processo.returncode != 0:
                    avisos.append(
                        f"exiftool retornou código {processo.returncode}"
                    )
    status = "COPIADO_COM_AVISO" if avisos else "COPIADO"
    return ResultadoCopiaSanitizada(
        ok=True,
        status=status,
        origem=caminho_origem,
        destino=caminho_destino,
        avisos=tuple(avisos),
        ferramentas_ausentes=tuple(ausentes),
    )


copiar_evidencia_para_egresso = copiar_evidencia_sanitizada
copiar_copia_sanitizada = copiar_evidencia_sanitizada
copia_sanitizada_para_egresso = copiar_evidencia_sanitizada
copiar_sanitizada = copiar_evidencia_sanitizada
