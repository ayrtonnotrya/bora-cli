"""Inspeção visual determinística para SVG (stdlib) e PDF (poppler/diff-pdf opcionais)."""

from __future__ import annotations

import hashlib
import json
import re
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Optional, Union

from .airlock import sanitizar_texto_airlock, verificar_residual_airlock
from .caminhos import (
    CICLOS_DIR,
    escrever_texto_atomico,
    timestamp_iso_local,
)
from .runner import STATUS_FERRAMENTA_AUSENTE, STATUS_OK, executar_ferramenta_opcional

SCHEMA_VERSION = 1
ORIGEM_INSPECIONAR_SVG = "bora.core.visual:inspecionar_svg"
ORIGEM_INSPECIONAR_PDF = "bora.core.visual:inspecionar_pdf"
ORIGEM_BASELINE_VISUAL = "bora.core.visual:atualizar_baseline_visual"

MARCADOR_ENVELOPE = "ENVELOPE_DTC_011"
NOME_BASELINE_VISUAL = "radiografia-baseline-ciclo-{ciclo}.md"

STATUS_LIMPO = "LIMPO"
STATUS_QUEBRA = "QUEBRA_GEOMETRICA_CONFIRMADA"
STATUS_FERRAMENTA_AUSENTE = "FERRAMENTA_AUSENTE"
STATUS_ERRO = "ERRO"

FONTE_MINIMA_PX = 8.0
TOLERANCIA_GEOMETRICA = 0.5
TIMEOUT_FERRAMENTA_S = 30.0

_RE_NUMERO = re.compile(r"[-+]?\d*\.?\d+(?:[eE][-+]?\d+)?")
_RE_FONT_SIZE_STYLE = re.compile(r"font-size\s*:\s*([0-9.]+)", re.IGNORECASE)
_RE_TRANSLATE = re.compile(
    r"translate\(\s*([-+0-9.eE]+)(?:[\s,]+([-+0-9.eE]+))?\s*\)"
)
_RE_SCALE = re.compile(
    r"scale\(\s*([-+0-9.eE]+)(?:[\s,]+([-+0-9.eE]+))?\s*\)"
)


@dataclass(frozen=True)
class ResultadoVisual:
    """Resultado serializável de inspeção visual com envelope DTC-001."""

    ok: bool
    status: str
    selo: str
    tipo: str
    caminho: Optional[Path]
    problemas: tuple[Mapping[str, Any], ...] = ()
    metricas: Mapping[str, Any] = field(default_factory=dict)
    fis: tuple[str, ...] = ()
    ferramentas: Mapping[str, str] = field(default_factory=dict)
    detalhes: tuple[str, ...] = ()
    envelope: Mapping[str, Any] = field(default_factory=dict)
    baseline: Optional[Mapping[str, Any]] = None

    @property
    def bloqueado(self) -> bool:
        return bool(self.problemas)

    @property
    def codigo(self) -> int:
        return 2 if self.bloqueado else 0

    def __bool__(self) -> bool:
        return self.ok

    def __int__(self) -> int:
        return self.codigo

    def __getitem__(self, chave: str) -> Any:
        return self.to_dict()[chave]

    def get(self, chave: str, padrao: Any = None) -> Any:
        return self.to_dict().get(chave, padrao)

    def to_dict(self) -> dict[str, Any]:
        dados = dict(self.envelope)
        dados.update(
            {
                "schema_version": SCHEMA_VERSION,
                "origem": self.envelope.get(
                    "origem",
                    ORIGEM_INSPECIONAR_SVG if self.tipo == "svg" else ORIGEM_INSPECIONAR_PDF,
                ),
                "hash_referencia": self.envelope.get("hash_referencia", ""),
                "timestamp_iso_local": self.envelope.get(
                    "timestamp_iso_local", timestamp_iso_local()
                ),
                "status": self.status,
                "ok": self.ok,
                "selo": self.selo,
                "tipo": self.tipo,
                "caminho": str(self.caminho) if self.caminho is not None else None,
                "problemas": [dict(item) for item in self.problemas],
                "metricas": dict(self.metricas),
                "fis": list(self.fis),
                "ferramentas": dict(self.ferramentas),
                "detalhes": list(self.detalhes),
                "baseline": dict(self.baseline) if self.baseline else None,
            }
        )
        return dados


def _sha256_bytes(dados: bytes) -> str:
    return hashlib.sha256(dados).hexdigest()


def _fis_id(rotulo: str) -> str:
    return f"FIS-{int(hashlib.sha256(rotulo.encode('utf-8')).hexdigest()[:8], 16) % 1000:03d}"


def _nome_ciclo(ciclo: Union[int, str]) -> str:
    return f"{ciclo:02d}" if isinstance(ciclo, int) else str(ciclo)


def _ler_entrada_svg(
    entrada: Union[str, Path]
) -> tuple[str, Optional[Path], bytes]:
    candidato = Path(entrada) if isinstance(entrada, (str, Path)) else None
    if isinstance(entrada, Path):
        dados = entrada.read_bytes()
        return dados.decode("utf-8", errors="replace"), entrada, dados
    texto = str(entrada)
    candidato = Path(texto)
    try:
        existe = candidato.is_file()
    except OSError:
        existe = False
    if existe:
        dados = candidato.read_bytes()
        return dados.decode("utf-8", errors="replace"), candidato, dados
    return texto, None, texto.encode("utf-8")


def _tag_local(elemento: ET.Element) -> str:
    tag = str(elemento.tag)
    return tag.split("}", 1)[-1] if "}" in tag else tag


def _numero_atributo(
    valor: Optional[str], padrao: Optional[float] = None
) -> Optional[float]:
    if valor is None:
        return padrao
    casou = _RE_NUMERO.search(valor.replace(",", "."))
    if not casou:
        return padrao
    try:
        return float(casou.group(0))
    except ValueError:
        return padrao


def _viewbox_svg(raiz: ET.Element) -> Optional[tuple[float, float, float, float]]:
    bruto = raiz.attrib.get("viewBox") or raiz.attrib.get("viewbox")
    if bruto:
        numeros = [float(item) for item in _RE_NUMERO.findall(bruto.replace(",", " "))]
        if len(numeros) == 4 and numeros[2] > 0 and numeros[3] > 0:
            return numeros[0], numeros[1], numeros[2], numeros[3]
    largura = _numero_atributo(raiz.attrib.get("width"))
    altura = _numero_atributo(raiz.attrib.get("height"))
    if largura and altura and largura > 0 and altura > 0:
        return 0.0, 0.0, largura, altura
    return None


def _aplicar_transform(
    elemento: ET.Element,
    dx: float,
    dy: float,
    escala: float,
) -> tuple[float, float, float]:
    transform = elemento.attrib.get("transform", "")
    novo_dx, novo_dy, nova_escala = dx, dy, escala
    for casou in _RE_TRANSLATE.finditer(transform):
        try:
            novo_dx += float(casou.group(1)) * escala
            if casou.group(2):
                novo_dy += float(casou.group(2)) * escala
        except ValueError:
            continue
    for casou in _RE_SCALE.finditer(transform):
        try:
            sx = float(casou.group(1))
            sy = float(casou.group(2)) if casou.group(2) else sx
            # usa escala uniforme conservadora para caixas aproximadas
            nova_escala *= min(abs(sx), abs(sy)) or 1.0
        except ValueError:
            continue
    return novo_dx, novo_dy, nova_escala


def _font_size(elemento: ET.Element, herdado: float) -> float:
    direto = elemento.attrib.get("font-size")
    if direto:
        valor = _numero_atributo(direto)
        if valor and valor > 0:
            return valor
    estilo = elemento.attrib.get("style", "")
    casou = _RE_FONT_SIZE_STYLE.search(estilo)
    if casou:
        try:
            valor = float(casou.group(1))
            if valor > 0:
                return valor
        except ValueError:
            pass
    return herdado


def _pontos_polyline(bruto: str) -> list[tuple[float, float]]:
    numeros = [float(item) for item in _RE_NUMERO.findall(bruto.replace(",", " "))]
    return [
        (numeros[indice], numeros[indice + 1])
        for indice in range(0, len(numeros) - 1, 2)
    ]


def _caixas_svg(
    raiz: ET.Element,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    caixas: list[dict[str, Any]] = []
    textos: list[dict[str, Any]] = []

    def _visitar(
        elemento: ET.Element,
        dx: float,
        dy: float,
        escala: float,
        fonte_herdada: float,
    ) -> None:
        dx_elemento, dy_elemento, escala_elemento = _aplicar_transform(
            elemento, dx, dy, escala
        )
        tag = _tag_local(elemento)
        fonte = _font_size(elemento, fonte_herdada) * escala_elemento
        caixa: Optional[tuple[float, float, float, float]] = None
        if tag == "rect":
            x = _numero_atributo(elemento.attrib.get("x"), 0.0) or 0.0
            y = _numero_atributo(elemento.attrib.get("y"), 0.0) or 0.0
            w = _numero_atributo(elemento.attrib.get("width"), 0.0) or 0.0
            h = _numero_atributo(elemento.attrib.get("height"), 0.0) or 0.0
            if w > 0 and h > 0:
                caixa = (x * escala_elemento, y * escala_elemento, x * escala_elemento + w * escala_elemento, y * escala_elemento + h * escala_elemento)
        elif tag == "circle":
            cx = _numero_atributo(elemento.attrib.get("cx"), 0.0) or 0.0
            cy = _numero_atributo(elemento.attrib.get("cy"), 0.0) or 0.0
            r = _numero_atributo(elemento.attrib.get("r"), 0.0) or 0.0
            if r > 0:
                caixa = ((cx - r) * escala_elemento, (cy - r) * escala_elemento, (cx + r) * escala_elemento, (cy + r) * escala_elemento)
        elif tag == "ellipse":
            cx = _numero_atributo(elemento.attrib.get("cx"), 0.0) or 0.0
            cy = _numero_atributo(elemento.attrib.get("cy"), 0.0) or 0.0
            rx = _numero_atributo(elemento.attrib.get("rx"), 0.0) or 0.0
            ry = _numero_atributo(elemento.attrib.get("ry"), 0.0) or 0.0
            if rx > 0 and ry > 0:
                caixa = ((cx - rx) * escala_elemento, (cy - ry) * escala_elemento, (cx + rx) * escala_elemento, (cy + ry) * escala_elemento)
        elif tag == "line":
            x1 = _numero_atributo(elemento.attrib.get("x1"), 0.0) or 0.0
            y1 = _numero_atributo(elemento.attrib.get("y1"), 0.0) or 0.0
            x2 = _numero_atributo(elemento.attrib.get("x2"), 0.0) or 0.0
            y2 = _numero_atributo(elemento.attrib.get("y2"), 0.0) or 0.0
            caixa = (
                min(x1, x2) * escala_elemento,
                min(y1, y2) * escala_elemento,
                max(x1, x2) * escala_elemento,
                max(y1, y2) * escala_elemento,
            )
        elif tag in ("polyline", "polygon"):
            pontos = _pontos_polyline(elemento.attrib.get("points", ""))
            if pontos:
                xs = [ponto[0] * escala_elemento for ponto in pontos]
                ys = [ponto[1] * escala_elemento for ponto in pontos]
                caixa = (min(xs), min(ys), max(xs), max(ys))
        elif tag == "text":
            x = _numero_atributo(elemento.attrib.get("x"), 0.0) or 0.0
            y = _numero_atributo(elemento.attrib.get("y"), 0.0) or 0.0
            conteudo = "".join(elemento.itertext()).strip()
            largura = max(fonte, len(conteudo) * fonte * 0.6) if conteudo else 0.0
            x0 = x * escala_elemento
            y0 = y * escala_elemento
            caixa = (
                x0,
                y0 - fonte * 0.8,
                x0 + largura,
                y0 + fonte * 0.2,
            )
            textos.append(
                {
                    "elemento": tag,
                    "id": elemento.attrib.get("id", ""),
                    "texto": conteudo,
                    "font_size": fonte,
                    "caixa": caixa,
                }
            )
        if caixa is not None:
            caixa_deslocada = (
                caixa[0] + dx_elemento,
                caixa[1] + dy_elemento,
                caixa[2] + dx_elemento,
                caixa[3] + dy_elemento,
            )
            caixas.append(
                {
                    "elemento": tag,
                    "id": elemento.attrib.get("id", ""),
                    "caixa": caixa_deslocada,
                }
            )
        for filho in list(elemento):
            _visitar(filho, dx_elemento, dy_elemento, escala_elemento, fonte)

    _visitar(raiz, 0.0, 0.0, 1.0, 16.0)
    return caixas, textos


def _descrever_elemento(item: Mapping[str, Any]) -> str:
    identificador = item.get("id")
    base = str(item.get("elemento", "elemento"))
    return f"{base}#{identificador}" if identificador else base


def _overlap(a: tuple[float, float, float, float], b: tuple[float, float, float, float]) -> bool:
    largura = min(a[2], b[2]) - max(a[0], b[0])
    altura = min(a[3], b[3]) - max(a[1], b[1])
    return largura > TOLERANCIA_GEOMETRICA and altura > TOLERANCIA_GEOMETRICA


def _envelope_base(
    tipo: str,
    origem: str,
    hash_referencia: str,
    status: str,
    selo: str,
    metricas: Mapping[str, Any],
    problemas: list[dict[str, Any]],
) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "origem": origem,
        "hash_referencia": hash_referencia,
        "timestamp_iso_local": timestamp_iso_local(),
        "status": status,
        "selo": selo,
        "metricas": dict(metricas),
        "problemas": problemas,
        "envelope": MARCADOR_ENVELOPE,
        "tipo": tipo,
    }


def _resultado_svg(
    caminho: Optional[Path],
    dados: bytes,
    problemas: list[dict[str, Any]],
    metricas: Mapping[str, Any],
    ferramentas: Mapping[str, str],
    detalhes: list[str],
) -> ResultadoVisual:
    hash_ref = _sha256_bytes(dados)
    if problemas:
        status = STATUS_QUEBRA
        selo = "STATUS_VISUAL_QUEBRA_GEOMETRICA_CONFIRMADA"
    else:
        status = STATUS_LIMPO
        selo = "STATUS_VISUAL_SVG_DETERMINISTICO_LIMPO"
    fis = tuple(
        _fis_id(f"{tipo}:{indice}:{problema.get('codigo')}")
        for indice, problema in enumerate(problemas)
        for tipo in ("svg",)
    )
    envelope = _envelope_base(
        "svg",
        ORIGEM_INSPECIONAR_SVG,
        hash_ref,
        status,
        selo,
        metricas,
        problemas,
    )
    return ResultadoVisual(
        ok=not problemas,
        status=status,
        selo=selo,
        tipo="svg",
        caminho=caminho,
        problemas=tuple(problemas),
        metricas=dict(metricas),
        fis=fis,
        ferramentas=dict(ferramentas),
        detalhes=tuple(detalhes),
        envelope=envelope,
    )


def inspecionar_svg(
    entrada: Union[str, Path],
    *,
    renderizar_png: bool = False,
    timeout_s: float = TIMEOUT_FERRAMENTA_S,
    projeto: Optional[Union[str, Path]] = None,
    ciclo: Optional[Union[int, str]] = None,
    comparar_baseline: bool = False,
) -> ResultadoVisual:
    """Inspeciona SVG detectando CANVAS_OVERFLOW, TEXT_COLLISION e MICRO_FONT."""
    texto, caminho, dados = _ler_entrada_svg(entrada)
    ferramentas: dict[str, str] = {}
    problemas: list[dict[str, Any]] = []
    detalhes: list[str] = []
    try:
        raiz = ET.fromstring(texto)
    except ET.ParseError as exc:
        problemas.append(
            {
                "codigo": "ERRO_PARSE_SVG",
                "elemento": "",
                "detalhes": f"XML inválido: {exc}",
            }
        )
        return _resultado_svg(
            caminho, dados, problemas, {"elementos": 0, "textos": 0}, ferramentas, detalhes
        )
    viewbox = _viewbox_svg(raiz)
    caixas, textos = _caixas_svg(raiz)
    if viewbox is not None:
        minx, miny, largura, altura = viewbox
        maxx = minx + largura
        maxy = miny + altura
        for item in caixas:
            x0, y0, x1, y1 = item["caixa"]
            if (
                x0 < minx - TOLERANCIA_GEOMETRICA
                or y0 < miny - TOLERANCIA_GEOMETRICA
                or x1 > maxx + TOLERANCIA_GEOMETRICA
                or y1 > maxy + TOLERANCIA_GEOMETRICA
            ):
                problemas.append(
                    {
                        "codigo": "CANVAS_OVERFLOW",
                        "elemento": _descrever_elemento(item),
                        "detalhes": (
                            f"caixa ({x0:.1f},{y0:.1f},{x1:.1f},{y1:.1f}) "
                            f"fora do viewBox ({minx},{miny},{largura},{altura})"
                        ),
                    }
                )
    else:
        detalhes.append("viewBox ausente; checagem de overflow não aplicável")
    for indice_a, item_a in enumerate(textos):
        if item_a["font_size"] < FONTE_MINIMA_PX and item_a["texto"]:
            problemas.append(
                {
                    "codigo": "MICRO_FONT",
                    "elemento": _descrever_elemento(item_a),
                    "detalhes": (
                        f"font-size {item_a['font_size']:.1f}px abaixo de "
                        f"{FONTE_MINIMA_PX:.1f}px"
                    ),
                }
            )
        for item_b in textos[indice_a + 1 :]:
            if not item_a["texto"] or not item_b["texto"]:
                continue
            if _overlap(item_a["caixa"], item_b["caixa"]):
                problemas.append(
                    {
                        "codigo": "TEXT_COLLISION",
                        "elemento": f"{_descrever_elemento(item_a)} x {_descrever_elemento(item_b)}",
                        "detalhes": (
                            f"caixas aproximadas sobrepostas: "
                            f"{item_a['texto']!r} x {item_b['texto']!r}"
                        ),
                    }
                )
    if renderizar_png:
        if caminho is not None:
            with tempfile.TemporaryDirectory(prefix="bora-resvg-") as tmp:
                destino = Path(tmp) / (caminho.stem + ".png")
                res = executar_ferramenta_opcional(
                    "resvg",
                    [str(caminho), str(destino)],
                    timeout=timeout_s,
                )
                ferramentas["resvg"] = (
                    "AUSENTE"
                    if res.status == STATUS_FERRAMENTA_AUSENTE
                    else ("PRESENTE" if res.ok else "ERRO")
                )
                if not res.ok and res.status != STATUS_FERRAMENTA_AUSENTE:
                    detalhes.append(f"resvg falhou: {res.status}")
        else:
            ferramentas["resvg"] = "AUSENTE"
    metricas = {
        "elementos": len(caixas),
        "textos": len(textos),
        "problemas": len(problemas),
        "viewbox": list(viewbox) if viewbox else None,
    }
    resultado = _resultado_svg(caminho, dados, problemas, metricas, ferramentas, detalhes)
    if comparar_baseline and projeto is not None and ciclo is not None and caminho is not None:
        resultado = _comparar_e_finalizar_baseline(resultado, projeto, ciclo, caminho)
    return resultado


def _ferramenta_presente(nome: str) -> bool:
    resultado = executar_ferramenta_opcional(nome, ["--version"], timeout=5.0)
    return resultado.status != STATUS_FERRAMENTA_AUSENTE


def _pdfinfo(caminho: Path, timeout_s: float) -> tuple[dict[str, Any], str]:
    resultado = executar_ferramenta_opcional(
        "pdfinfo", [str(caminho)], timeout=timeout_s
    )
    if resultado.status == STATUS_FERRAMENTA_AUSENTE:
        return {"ferramenta": "AUSENTE"}, resultado.status
    if not resultado.ok:
        return {"ferramenta": "ERRO", "returncode": resultado.returncode}, resultado.status
    paginas = None
    largura = altura = None
    for linha in resultado.stdout.splitlines():
        if linha.startswith("Pages:"):
            casou = re.search(r"(\d+)", linha)
            if casou:
                paginas = int(casou.group(1))
        elif linha.startswith("Page size:"):
            numeros = _RE_NUMERO.findall(linha)
            if len(numeros) >= 2:
                largura, altura = float(numeros[0]), float(numeros[1])
    return {
        "ferramenta": "PRESENTE",
        "paginas": paginas,
        "largura": largura,
        "altura": altura,
    }, STATUS_OK


def _pdftotext(caminho: Path, timeout_s: float) -> tuple[Optional[str], str, dict[str, Any]]:
    resultado = executar_ferramenta_opcional(
        "pdftotext", ["-layout", str(caminho), "-"], timeout=timeout_s
    )
    if resultado.status == STATUS_FERRAMENTA_AUSENTE:
        return None, STATUS_FERRAMENTA_AUSENTE, {"ferramenta": "AUSENTE"}
    if not resultado.ok:
        return (
            resultado.stdout,
            "ERRO",
            {"ferramenta": "ERRO", "returncode": resultado.returncode},
        )
    return resultado.stdout, STATUS_OK, {"ferramenta": "PRESENTE"}


def _verificar_bbox_corte(
    caminho: Path, timeout_s: float
) -> tuple[bool, list[dict[str, Any]]]:
    resultado = executar_ferramenta_opcional(
        "pdftotext", ["-bbox", str(caminho), "-"], timeout=timeout_s
    )
    if resultado.status == STATUS_FERRAMENTA_AUSENTE or not resultado.ok:
        return False, []
    saida = resultado.stdout
    if "<page" not in saida:
        return False, []
    problemas: list[dict[str, Any]] = []
    try:
        raiz = ET.fromstring(saida)
    except ET.ParseError:
        return False, []
    for pagina in raiz.iter():
        if _tag_local(pagina) != "page":
            continue
        largura = _numero_atributo(pagina.attrib.get("width"), 0.0) or 0.0
        altura = _numero_atributo(pagina.attrib.get("height"), 0.0) or 0.0
        if largura <= 0 or altura <= 0:
            continue
        for palavra in pagina.iter():
            if _tag_local(palavra) != "word":
                continue
            xmin = _numero_atributo(palavra.attrib.get("xMin"), 0.0) or 0.0
            ymin = _numero_atributo(palavra.attrib.get("yMin"), 0.0) or 0.0
            xmax = _numero_atributo(palavra.attrib.get("xMax"), 0.0) or 0.0
            ymax = _numero_atributo(palavra.attrib.get("yMax"), 0.0) or 0.0
            if (
                xmin < -1.0
                or ymin < -1.0
                or xmax > largura + 1.0
                or ymax > altura + 1.0
            ):
                problemas.append(
                    {
                        "codigo": "CORTE_ERRO",
                        "elemento": f"pagina@{pagina.attrib.get('number', '?')}",
                        "detalhes": (
                            f"palavra em ({xmin:.1f},{ymin:.1f},{xmax:.1f},{ymax:.1f}) "
                            f"excede pagina {largura:.1f}x{altura:.1f}"
                        ),
                    }
                )
                break
    return True, problemas


def inspecionar_pdf(
    caminho: Union[str, Path],
    *,
    timeout_s: float = TIMEOUT_FERRAMENTA_S,
    projeto: Optional[Union[str, Path]] = None,
    ciclo: Optional[Union[int, str]] = None,
    comparar_baseline: bool = True,
    renderizar_png: bool = False,
    pdf_baseline: Optional[Union[str, Path]] = None,
) -> ResultadoVisual:
    """Inspeciona PDF via poppler-utils e diff-pdf opcionais."""
    destino = Path(caminho)
    try:
        dados = destino.read_bytes()
    except OSError as exc:
        problemas = [
            {
                "codigo": "CORTE_ERRO",
                "elemento": str(destino),
                "detalhes": f"falha ao ler PDF: {type(exc).__name__}",
            }
        ]
        metricas = {"paginas": 0, "problemas": 1}
        hash_ref = ""
        status = STATUS_QUEBRA
        selo = "STATUS_VISUAL_QUEBRA_GEOMETRICA_CONFIRMADA"
        envelope = _envelope_base(
            "pdf", ORIGEM_INSPECIONAR_PDF, hash_ref, status, selo, metricas, problemas
        )
        return ResultadoVisual(
            ok=False,
            status=status,
            selo=selo,
            tipo="pdf",
            caminho=destino,
            problemas=tuple(problemas),
            metricas=metricas,
            fis=(_fis_id(f"pdf:{destino.name}:leitura"),),
            envelope=envelope,
        )
    hash_ref = _sha256_bytes(dados)
    ferramentas: dict[str, str] = {}
    detalhes: list[str] = []
    problemas: list[dict[str, Any]] = []
    info, estado_info = _pdfinfo(destino, timeout_s)
    ferramentas["pdfinfo"] = str(info.get("ferramenta", "AUSENTE"))
    if estado_info == STATUS_FERRAMENTA_AUSENTE:
        status = STATUS_FERRAMENTA_AUSENTE
        selo = "STATUS_VISUAL_PDF_FERRAMENTA_AUSENTE"
        metricas = {"paginas": 0, "problemas": 0}
        envelope = _envelope_base(
            "pdf", ORIGEM_INSPECIONAR_PDF, hash_ref, status, selo, metricas, problemas
        )
        return ResultadoVisual(
            ok=False,
            status=status,
            selo=selo,
            tipo="pdf",
            caminho=destino,
            metricas=metricas,
            ferramentas=ferramentas,
            detalhes=("pdfinfo ausente; inspeção PDF indisponível",),
            envelope=envelope,
        )
    if estado_info != STATUS_OK:
        problemas.append(
            {
                "codigo": "CORTE_ERRO",
                "elemento": destino.name,
                "detalhes": (
                    f"pdfinfo retornou código {info.get('returncode')}"
                ),
            }
        )
    paginas_info = info.get("paginas")
    texto_pdf, estado_texto, info_texto = _pdftotext(destino, timeout_s)
    ferramentas["pdftotext"] = str(info_texto.get("ferramenta", "AUSENTE"))
    if estado_texto == STATUS_FERRAMENTA_AUSENTE:
        status = STATUS_FERRAMENTA_AUSENTE
        selo = "STATUS_VISUAL_PDF_FERRAMENTA_AUSENTE"
        metricas = {"paginas": paginas_info or 0, "problemas": len(problemas)}
        envelope = _envelope_base(
            "pdf", ORIGEM_INSPECIONAR_PDF, hash_ref, status, selo, metricas, problemas
        )
        return ResultadoVisual(
            ok=False,
            status=status,
            selo=selo,
            tipo="pdf",
            caminho=destino,
            problemas=tuple(problemas),
            metricas=metricas,
            fis=tuple(
                _fis_id(f"pdf:{indice}:{problema.get('codigo')}")
                for indice, problema in enumerate(problemas)
            ),
            ferramentas=ferramentas,
            detalhes=("pdftotext ausente; inspeção PDF indisponível",),
            envelope=envelope,
        )
    elif estado_texto != STATUS_OK:
        problemas.append(
            {
                "codigo": "CORTE_ERRO",
                "elemento": destino.name,
                "detalhes": (
                    f"pdftotext retornou código {info_texto.get('returncode')}"
                ),
            }
        )
    paginas_texto: list[str] = []
    if texto_pdf is not None:
        partes = texto_pdf.split("\f")
        if partes and not partes[-1].strip():
            partes = partes[:-1]
        paginas_texto = partes
        total_paginas = paginas_info or len(paginas_texto)
        if total_paginas and len(paginas_texto) < total_paginas:
            while len(paginas_texto) < total_paginas:
                paginas_texto.append("")
        for indice, conteudo in enumerate(paginas_texto, start=1):
            if not conteudo.strip():
                problemas.append(
                    {
                        "codigo": "PAGINA_VAZIA",
                        "elemento": f"pagina:{indice}",
                        "detalhes": f"página {indice} sem texto extraível",
                    }
                )
    verificou_bbox, problemas_bbox = _verificar_bbox_corte(destino, timeout_s)
    if verificou_bbox:
        problemas.extend(problemas_bbox)
        ferramentas["pdftotext-bbox"] = "PRESENTE"
    if renderizar_png:
        with tempfile.TemporaryDirectory(prefix="bora-pdftoppm-") as tmp:
            prefixo = str(Path(tmp) / "pagina")
            res = executar_ferramenta_opcional(
                "pdftoppm",
                ["-png", "-f", "1", "-l", "1", "-singlefile", str(destino), prefixo],
                timeout=timeout_s,
            )
            ferramentas["pdftoppm"] = (
                "AUSENTE"
                if res.status == STATUS_FERRAMENTA_AUSENTE
                else ("PRESENTE" if res.ok else "ERRO")
            )
            if not res.ok and res.status != STATUS_FERRAMENTA_AUSENTE:
                problemas.append(
                    {
                        "codigo": "CORTE_ERRO",
                        "elemento": destino.name,
                        "detalhes": "pdftoppm falhou ao renderizar a primeira página",
                    }
                )
    if pdf_baseline is not None:
        res_diff = executar_ferramenta_opcional(
            "diff-pdf",
            ["--output-diff=/dev/null", str(pdf_baseline), str(destino)],
            timeout=timeout_s,
        )
        ferramentas["diff-pdf"] = (
            "AUSENTE"
            if res_diff.status == STATUS_FERRAMENTA_AUSENTE
            else ("PRESENTE" if res_diff.ok else "ERRO")
        )
        if res_diff.status != STATUS_FERRAMENTA_AUSENTE:
            if res_diff.returncode == 1:
                problemas.append(
                    {
                        "codigo": "REGRESSAO_VISUAL",
                        "elemento": destino.name,
                        "detalhes": "diff-pdf detectou diferença visual contra baseline",
                    }
                )
            elif not res_diff.ok:
                detalhes.append("diff-pdf não pôde comparar os PDFs")
    hash_texto = _sha256_bytes("\f".join(paginas_texto).encode("utf-8"))
    metricas = {
        "paginas": paginas_info or len(paginas_texto),
        "problemas": len(problemas),
        "hash_texto": hash_texto,
        "largura": info.get("largura"),
        "altura": info.get("altura"),
    }
    if problemas:
        status = STATUS_QUEBRA
        selo = "STATUS_VISUAL_PDF_QUEBRA_CONFIRMADA"
    else:
        status = STATUS_LIMPO
        selo = "STATUS_VISUAL_PDF_DETERMINISTICO_LIMPO"
    fis = tuple(
        _fis_id(f"pdf:{indice}:{problema.get('codigo')}")
        for indice, problema in enumerate(problemas)
    )
    envelope = _envelope_base(
        "pdf", ORIGEM_INSPECIONAR_PDF, hash_ref, status, selo, metricas, problemas
    )
    resultado = ResultadoVisual(
        ok=not problemas,
        status=status,
        selo=selo,
        tipo="pdf",
        caminho=destino,
        problemas=tuple(problemas),
        metricas=metricas,
        fis=fis,
        ferramentas=ferramentas,
        detalhes=tuple(detalhes),
        envelope=envelope,
    )
    if comparar_baseline and projeto is not None and ciclo is not None:
        resultado = _comparar_e_finalizar_baseline(resultado, projeto, ciclo, destino)
    return resultado


def renderizar_svg_png(
    origem: Union[str, Path],
    destino: Union[str, Path],
    *,
    timeout_s: float = TIMEOUT_FERRAMENTA_S,
) -> ResultadoVisual:
    """Renderização opcional de SVG para PNG via ``resvg``."""
    caminho_origem = Path(origem)
    caminho_destino = Path(destino)
    res = executar_ferramenta_opcional(
        "resvg", [str(caminho_origem), str(caminho_destino)], timeout=timeout_s
    )
    ferramentas = {
        "resvg": "AUSENTE" if res.status == STATUS_FERRAMENTA_AUSENTE else (
            "PRESENTE" if res.ok else "ERRO"
        )
    }
    if res.status == STATUS_FERRAMENTA_AUSENTE:
        status = STATUS_FERRAMENTA_AUSENTE
        selo = "STATUS_VISUAL_RESVG_AUSENTE"
        ok = False
    elif res.ok:
        status = STATUS_LIMPO
        selo = "STATUS_VISUAL_PNG_RENDERIZADO"
        ok = True
    else:
        status = STATUS_QUEBRA
        selo = "STATUS_VISUAL_PNG_ERRO"
        ok = False
    metricas = {"renderizado": bool(ok)}
    envelope = _envelope_base(
        "png", "bora.core.visual:renderizar_svg_png", "", status, selo, metricas, []
    )
    return ResultadoVisual(
        ok=ok,
        status=status,
        selo=selo,
        tipo="png",
        caminho=caminho_destino,
        metricas=metricas,
        ferramentas=ferramentas,
        envelope=envelope,
    )


def inspecionar_visual(
    caminho: Union[str, Path],
    **opcoes: Any,
) -> ResultadoVisual:
    """Despacha inspeção por extensão/conteúdo."""
    destino = Path(caminho)
    if destino.suffix.lower() == ".svg":
        return inspecionar_svg(destino, **opcoes)
    if destino.suffix.lower() == ".pdf":
        return inspecionar_pdf(destino, **opcoes)
    if destino.is_file():
        try:
            inicio = destino.read_bytes()[:512].lstrip()
        except OSError:
            inicio = b""
        if inicio.startswith(b"<svg") or b"<svg" in inicio:
            return inspecionar_svg(destino, **opcoes)
        if inicio.startswith(b"%PDF") or b"%PDF-" in inicio:
            return inspecionar_pdf(destino, **opcoes)
    problemas = [
        {
            "codigo": "FORMATO_NAO_SUPORTADO",
            "elemento": destino.name,
            "detalhes": "extensão não reconhecida como SVG ou PDF",
        }
    ]
    metricas = {"problemas": 1}
    envelope = _envelope_base(
        "desconhecido",
        "bora.core.visual:inspecionar_visual",
        "",
        STATUS_ERRO,
        "STATUS_VISUAL_FORMATO_NAO_SUPORTADO",
        metricas,
        problemas,
    )
    return ResultadoVisual(
        ok=False,
        status=STATUS_ERRO,
        selo="STATUS_VISUAL_FORMATO_NAO_SUPORTADO",
        tipo="desconhecido",
        caminho=destino,
        problemas=tuple(problemas),
        metricas=metricas,
        fis=(_fis_id(f"formato:{destino.name}"),),
        envelope=envelope,
    )


def caminho_baseline_visual(
    projeto: Union[str, Path], ciclo: Union[int, str]
) -> Path:
    ciclo_txt = _nome_ciclo(ciclo)
    return (
        Path(projeto)
        / CICLOS_DIR
        / f"ciclo-{ciclo_txt}"
        / NOME_BASELINE_VISUAL.format(ciclo=ciclo_txt)
    )


def _escapar_celula(valor: Any) -> str:
    texto = str(valor if valor is not None else "").replace("|", "/")
    return texto.replace("\r", " ").replace("\n", " ").strip()


def _ler_baseline_md(caminho: Path) -> dict[str, Any]:
    if not caminho.is_file():
        return {"entradas": {}, "hash_referencia": "", "status": "AUSENTE"}
    texto = caminho.read_text(encoding="utf-8", errors="replace")
    hash_ref = ""
    for linha in texto.splitlines():
        if linha.startswith("- **hash_referencia:**") or linha.startswith("- **hash_referencia**: "):
            hash_ref = linha.split(":", 1)[1].strip()
            break
    entradas: dict[str, dict[str, str]] = {}
    colunas: list[str] | None = None
    for bruta in texto.splitlines():
        linha = bruta.strip()
        if not linha.startswith("|"):
            continue
        celulas = [celula.strip() for celula in linha.strip("|").split("|")]
        if not celulas:
            continue
        if celulas[0].lower() == "caminho":
            colunas = celulas
            continue
        if all(set(celula) <= {"-", ":", " "} for celula in celulas):
            continue
        if colunas and len(celulas) >= 2:
            registro = {
                colunas[indice] if indice < len(colunas) else f"col_{indice}": valor
                for indice, valor in enumerate(celulas)
            }
            entradas[celulas[0]] = registro
    return {
        "entradas": entradas,
        "hash_referencia": hash_ref,
        "status": "VALIDO" if colunas else "CORROMPIDO",
        "texto": texto,
    }


def ler_baseline_visual(
    projeto: Union[str, Path], ciclo: Union[int, str]
) -> dict[str, Any]:
    return _ler_baseline_md(caminho_baseline_visual(projeto, ciclo))


def _ciclo_do_nome_baseline(nome: str) -> Optional[int]:
    casou = re.search(r"radiografia-baseline-ciclo-(\d+)\.md$", nome)
    return int(casou.group(1)) if casou else None


def reter_baselines_visuais(
    projeto: Union[str, Path], ciclo_atual: Union[int, str]
) -> tuple[Path, ...]:
    """Remove baselines visuais de ciclos anteriores ao ciclo imediatamente anterior."""
    try:
        atual = int(str(ciclo_atual))
    except ValueError:
        return ()
    base = Path(projeto) / CICLOS_DIR
    if not base.is_dir():
        return ()
    removidos: list[Path] = []
    for caminho in sorted(base.glob(f"ciclo-*/{NOME_BASELINE_VISUAL.format(ciclo='*')}"), key=str):
        numero = _ciclo_do_nome_baseline(caminho.name)
        if numero is None:
            continue
        if numero < atual - 1:
            try:
                caminho.unlink()
                removidos.append(caminho)
            except OSError:
                continue
    return tuple(removidos)


def _relativo_projeto(caminho: Path, projeto: Path) -> str:
    try:
        return caminho.resolve().relative_to(projeto.resolve()).as_posix()
    except (OSError, ValueError):
        return caminho.name


def atualizar_baseline_visual(
    projeto: Union[str, Path],
    ciclo: Union[int, str],
    resultado: ResultadoVisual,
    *,
    caminho_arquivo: Optional[Union[str, Path]] = None,
) -> Path:
    """Grava/atualiza ``radiografia-baseline-ciclo-XX.md`` sanitizada pelo Airlock."""
    raiz = Path(projeto)
    caminho_baseline = caminho_baseline_visual(raiz, ciclo)
    existente = _ler_baseline_md(caminho_baseline)
    if existente.get("status") == "CORROMPIDO":
        raise ValueError("baseline visual existente corrompida")
    entradas: dict[str, dict[str, str]] = dict(existente.get("entradas", {}))
    arquivo = Path(caminho_arquivo) if caminho_arquivo is not None else resultado.caminho
    chave_bruta = _relativo_projeto(arquivo, raiz) if arquivo is not None else status_seguro(resultado)
    chave = sanitizar_texto_airlock(chave_bruta)
    dados_metricas = dict(resultado.metricas)
    entradas[chave] = {
        "caminho": chave,
        "sha256": str(resultado.envelope.get("hash_referencia", "")),
        "status": resultado.status,
        "tipo": resultado.tipo,
        "paginas": str(dados_metricas.get("paginas", "")),
        "hash_texto": str(dados_metricas.get("hash_texto", "")),
        "problemas": ",".join(
            str(problema.get("codigo", "")) for problema in resultado.problemas
        ),
    }
    timestamp = timestamp_iso_local()
    linhas = [
        f"# Radiografia Visual — CICLO {_nome_ciclo(ciclo)}",
        "",
        f"<!-- {MARCADOR_ENVELOPE} schema_version={SCHEMA_VERSION}; "
        f"origem={ORIGEM_BASELINE_VISUAL}; status=BASELINE_VISUAL_ATUALIZADA -->",
        f"- **schema_version:** {SCHEMA_VERSION}",
        f"- **origem:** {ORIGEM_BASELINE_VISUAL}",
        f"- **timestamp_iso_local:** {timestamp}",
        "- **status:** BASELINE_VISUAL_ATUALIZADA",
        "- **envelope:** " + MARCADOR_ENVELOPE,
        "",
        "| caminho | sha256 | status | tipo | paginas | hash_texto | problemas |",
        "|---|---|---|---|---|---|---|",
    ]
    for nome in sorted(entradas):
        item = entradas[nome]
        linhas.append(
            "| "
            + " | ".join(
                _escapar_celula(item.get(coluna, ""))
                for coluna in (
                    "caminho",
                    "sha256",
                    "status",
                    "tipo",
                    "paginas",
                    "hash_texto",
                    "problemas",
                )
            )
            + " |"
        )
    conteudo = "\n".join(linhas) + "\n"
    conteudo = sanitizar_texto_airlock(conteudo)
    verificar_residual_airlock(conteudo, arquivo=str(caminho_baseline))
    # hash de referência do próprio arquivo (excluindo a linha de hash)
    hash_arquivo = hashlib.sha256(conteudo.encode("utf-8")).hexdigest()
    conteudo = conteudo.replace(
        "- **envelope:** " + MARCADOR_ENVELOPE,
        "- **hash_referencia:** " + hash_arquivo + "\n- **envelope:** " + MARCADOR_ENVELOPE,
    )
    escrever_texto_atomico(caminho_baseline, conteudo)
    reter_baselines_visuais(raiz, ciclo)
    return caminho_baseline


def status_seguro(resultado: ResultadoVisual) -> str:
    return f"{resultado.tipo}-{resultado.envelope.get('hash_referencia', '')}"


def _comparar_e_finalizar_baseline(
    resultado: ResultadoVisual,
    projeto: Union[str, Path],
    ciclo: Union[int, str],
    caminho: Path,
) -> ResultadoVisual:
    raiz = Path(projeto)
    baseline = _ler_baseline_md(caminho_baseline_visual(raiz, ciclo))
    if baseline.get("status") != "VALIDO":
        return resultado
    chave = sanitizar_texto_airlock(_relativo_projeto(caminho, raiz))
    entrada = baseline.get("entradas", {}).get(chave)
    if not entrada:
        return resultado
    problemas = list(resultado.problemas)
    motivo = ""
    if (
        entrada.get("status") == STATUS_LIMPO
        and resultado.status != STATUS_LIMPO
    ):
        motivo = "status regrediu frente à baseline do ciclo"
    elif entrada.get("hash_texto") and resultado.metricas.get("hash_texto"):
        if str(resultado.metricas.get("hash_texto")) != entrada.get("hash_texto"):
            motivo = "hash de texto visual divergiu da baseline do ciclo"
    elif entrada.get("paginas") and resultado.metricas.get("paginas") is not None:
        try:
            if int(resultado.metricas["paginas"]) < int(entrada["paginas"]):
                motivo = "número de páginas reduziu frente à baseline do ciclo"
        except (TypeError, ValueError):
            pass
    elif entrada.get("sha256") and str(resultado.envelope.get("hash_referencia", "")) != entrada.get("sha256"):
        motivo = "hash do arquivo divergiu da baseline do ciclo"
    if not motivo:
        return resultado
    problemas.append(
        {
            "codigo": "REGRESSAO_VISUAL",
            "elemento": chave,
            "detalhes": motivo,
        }
    )
    status = STATUS_QUEBRA
    selo = "STATUS_VISUAL_REGRESSAO_CONFIRMADA"
    metricas = dict(resultado.metricas)
    metricas["problemas"] = len(problemas)
    envelope = dict(resultado.envelope)
    envelope.update(
        {
            "status": status,
            "selo": selo,
            "metricas": metricas,
            "problemas": problemas,
            "timestamp_iso_local": timestamp_iso_local(),
        }
    )
    fis = tuple(
        _fis_id(f"{resultado.tipo}:{indice}:{problema.get('codigo')}")
        for indice, problema in enumerate(problemas)
    )
    return ResultadoVisual(
        ok=False,
        status=status,
        selo=selo,
        tipo=resultado.tipo,
        caminho=resultado.caminho,
        problemas=tuple(problemas),
        metricas=metricas,
        fis=fis,
        ferramentas=resultado.ferramentas,
        detalhes=resultado.detalhes,
        envelope=envelope,
        baseline={"entrada": entrada, "hash_referencia": baseline.get("hash_referencia", "")},
    )


radiografia_baseline_visual = atualizar_baseline_visual
gerar_baseline_visual = atualizar_baseline_visual
inspecionar_svg_deterministico = inspecionar_svg
inspecionar_pdf_deterministico = inspecionar_pdf
