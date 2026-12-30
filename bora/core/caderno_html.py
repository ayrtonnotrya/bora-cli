"""Caderno de Revisão HTML estático, autocontido e sanitizado pelo Airlock."""

from __future__ import annotations

import hashlib
import html
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional, Sequence, Union

from .airlock import (
    ErroAirlockResidual,
    sanitizar_texto_airlock,
    verificar_residual_airlock,
)
from .caminhos import CICLOS_DIR, escrever_texto_atomico, timestamp_iso_local
from .config import ConfigProjeto, carregar_config
from .evidencias import ler_ancora_manifesto_evidencias
from .git_workspace import detectar_referencias_efemeras, sanear_referencias_duradouras

SCHEMA_VERSION = 1
ORIGEM_CADERNO = "bora.core.caderno_html:gerar_caderno_html"
NOME_CADERNO = "caderno-revisao-ciclo-{ciclo}.html"
_EXTENSOES_PREVIA = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg")
_EXTENSOES_RENDERIZADAS = (".svg", ".pdf", ".png", ".jpg", ".jpeg")


@dataclass(frozen=True)
class ResultadoCadernoHtml:
    ok: bool
    status: str
    caminho: Optional[Path] = None
    html: str = ""
    sha256: str = ""
    secoes: tuple[str, ...] = ()
    fis: tuple[str, ...] = ()
    erros: tuple[str, ...] = ()
    avisos: tuple[str, ...] = ()
    sanitizacao: Mapping[str, Any] = field(default_factory=dict)
    timestamp_iso_local: str = ""

    @property
    def codigo(self) -> int:
        return 0 if self.ok else 2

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
            "origem": ORIGEM_CADERNO,
            "ok": self.ok,
            "status": self.status,
            "codigo": self.codigo,
            "caminho": str(self.caminho) if self.caminho is not None else None,
            "sha256": self.sha256,
            "secoes": list(self.secoes),
            "fis": list(self.fis),
            "erros": list(self.erros),
            "avisos": list(self.avisos),
            "sanitizacao": dict(self.sanitizacao),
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


def _e_efemero(valor: str) -> bool:
    texto = str(valor or "")
    return bool(
        re.search(r"\.bora/(?:runtime|arquivo)(?:[/\\]|$)", texto)
        or re.search(r"(?:^|/)\.bora/(?:runtime|arquivo)(?:/|$)", texto)
    )


def _limpar_texto(valor: Any) -> str:
    texto = "" if valor is None else str(valor)
    if _e_efemero(texto):
        return ""
    return sanitizar_texto_airlock(texto)


def _relativo(origem: Path, alvo: Path) -> str:
    try:
        return Path(os.path.relpath(alvo, origem)).as_posix()
    except ValueError:
        return alvo.name


def _coletar_arquivos(
    raiz: Path,
    diretorios: Sequence[str],
    extensoes: Sequence[str],
) -> tuple[Path, ...]:
    extensoes_lower = {ext.lower() for ext in extensoes}
    encontrados: list[Path] = []
    for diretorio in diretorios:
        bruto = Path(str(diretorio))
        if bruto.is_absolute() or any(parte == ".." for parte in bruto.parts):
            continue
        base = raiz / bruto
        if not base.is_dir() or base.is_symlink():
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
                if caminho.is_symlink() or not caminho.is_file():
                    continue
                if extensoes_lower and caminho.suffix.lower() not in extensoes_lower:
                    continue
                encontrados.append(caminho)
    return tuple(encontrados)


def ler_dados_caderno(
    projeto: Union[str, Path],
    ciclo: Union[int, str],
    *,
    config: Optional[ConfigProjeto] = None,
    pack: Optional[Any] = None,
) -> dict[str, Any]:
    """Coleta dados duráveis do ciclo para o caderno (sem caminhos efêmeros)."""
    raiz = Path(projeto).resolve()
    ciclo_txt = _nome_ciclo(ciclo)
    cfg = config if config is not None else carregar_config(raiz)
    dir_ciclo = raiz / CICLOS_DIR / f"ciclo-{ciclo_txt}"
    manifesto = _ler_texto(dir_ciclo / "manifesto.md")
    etapas_total = len(re.findall(r"^\|\s*[A-Z]{3}-\d{3}\s*\|", manifesto, re.MULTILINE))
    etapas_concluidas = len(
        re.findall(
            r"^\|\s*[A-Z]{3}-\d{3}\s*\|[^|]*\|[^|]*\|\s*conclu[ií]da\s*\|\s*$",
            manifesto,
            re.MULTILINE | re.IGNORECASE,
        )
    )
    placar = {
        "etapas_concluidas": etapas_concluidas,
        "etapas_total": etapas_total,
        "status_ciclo": "concluido" if etapas_total and etapas_concluidas == etapas_total else "em andamento",
    }
    selos: list[str] = []
    riscos = [
        linha.strip().lstrip("-* ").strip()
        for linha in _ler_texto(dir_ciclo / "riscos-residuais.md").splitlines()
        if linha.strip() and not linha.strip().startswith("#")
    ]
    incertezas: list[str] = []
    caminho_fatos = raiz / "docs" / "ciclos" / f"ciclo-{ciclo_txt}" / f"fatos-confirmados-ciclo-{ciclo_txt}.md"
    if not caminho_fatos.is_file():
        caminho_fatos = raiz / "docs" / "auditoria" / "consolidado" / f"fatos-confirmados-ciclo-{ciclo_txt}.md"
    for linha in _ler_texto(caminho_fatos).splitlines():
        limpa = linha.strip().lstrip("-* ").strip()
        if limpa and not limpa.startswith("#"):
            incertezas.append(limpa)
    dirs_evidencias = cfg.evidencias.diretorios or ("evidencias",)
    evidencias = [
        _relativo(dir_ciclo, caminho)
        for caminho in _coletar_arquivos(raiz, dirs_evidencias, ())
    ]
    dirs_saida = tuple(getattr(pack, "diretorios_producao", ()) or ()) or ("saida", "modelo")
    extensoes_saida = tuple(getattr(pack, "extensoes_producao", ()) or ()) or _EXTENSOES_RENDERIZADAS
    saidas = [
        _relativo(dir_ciclo, caminho)
        for caminho in _coletar_arquivos(raiz, dirs_saida, extensoes_saida)
        if caminho.suffix.lower() in _EXTENSOES_RENDERIZADAS
    ]
    ancora = ler_ancora_manifesto_evidencias(raiz, ciclo)
    return {
        "ciclo": ciclo_txt,
        "placar": placar,
        "selos": selos,
        "matriz_prova": [],
        "incertezas_confirmadas": incertezas,
        "riscos_residuais": riscos,
        "evidencias": evidencias,
        "saidas_renderizadas": saidas,
        "ancora_manifesto": ancora or "",
    }


def _normalizar_lista(valor: Any) -> list[Any]:
    if valor is None:
        return []
    if isinstance(valor, (str, Path)):
        texto = _limpar_texto(str(valor))
        return [texto] if texto else []
    if isinstance(valor, Mapping):
        return [dict(valor)]
    if isinstance(valor, Iterable):
        return [item for item in valor if item is not None]
    return [valor]


def _fmt_valor(valor: Any) -> str:
    if isinstance(valor, Mapping):
        pares = ", ".join(
            f"{html.escape(_limpar_texto(chave))}: {html.escape(_limpar_texto(item))}"
            for chave, item in valor.items()
        )
        return pares
    if isinstance(valor, (list, tuple)):
        return "; ".join(_fmt_valor(item) for item in valor)
    return html.escape(_limpar_texto(valor))


def _render_lista(itens: Sequence[Any], *, classe: str = "") -> str:
    if not itens:
        return '<p class="vazio">Nenhum item registrado.</p>'
    linhas = [f'<ul class="{classe}">'] if classe else ["<ul>"]
    for item in itens:
        if isinstance(item, Mapping):
            celulas = []
            for chave, valor in item.items():
                if _e_efemero(str(valor)):
                    continue
                celulas.append(
                    f"<strong>{html.escape(_limpar_texto(chave))}:</strong> {_fmt_valor(valor)}"
                )
            linhas.append("<li>" + " | ".join(celulas) + "</li>")
        else:
            texto = _limpar_texto(item)
            if not texto:
                continue
            linhas.append(f"<li>{html.escape(texto)}</li>")
    linhas.append("</ul>")
    return "\n".join(linhas)


def _render_links(caminhos: Sequence[Any], *, preview: bool = False) -> str:
    validos = [
        sanitizar_texto_airlock(str(item))
        for item in caminhos
        if str(item).strip() and not _e_efemero(str(item))
    ]
    if not validos:
        return '<p class="vazio">Nenhum item registrado.</p>'
    linhas = ['<ul class="arquivos">']
    for bruto in validos:
        seguro = html.escape(bruto.replace("\\", "/"), quote=True)
        nome = html.escape(Path(bruto).name)
        linhas.append(f'<li><a href="{seguro}">{nome}</a> <code>{seguro}</code>')
        if preview and Path(bruto).suffix.lower() in _EXTENSOES_PREVIA:
            linhas.append(
                f'<br><img class="previa" src="{seguro}" alt="prévia de {nome}">'
            )
        linhas.append("</li>")
    linhas.append("</ul>")
    return "\n".join(linhas)


def _render_placar(placar: Any) -> str:
    if not placar:
        return '<p class="vazio">Placar não informado.</p>'
    if isinstance(placar, Mapping):
        itens = [
            f"<dt>{html.escape(_limpar_texto(chave))}</dt><dd>{_fmt_valor(valor)}</dd>"
            for chave, valor in placar.items()
        ]
        return "<dl>" + "".join(itens) + "</dl>"
    return f"<p>{_fmt_valor(placar)}</p>"


def montar_html_caderno(dados: Mapping[str, Any]) -> tuple[str, tuple[str, ...]]:
    """Monta HTML estático autocontido (CSS inline, zero JS externo)."""
    ciclo = _limpar_texto(dados.get("ciclo", "XX")) or "XX"
    placar = dados.get("placar", {})
    selos = _normalizar_lista(dados.get("selos"))
    matriz = _normalizar_lista(dados.get("matriz_prova"))
    incertezas = _normalizar_lista(dados.get("incertezas_confirmadas"))
    riscos = _normalizar_lista(dados.get("riscos_residuais"))
    evidencias = _normalizar_lista(dados.get("evidencias"))
    saidas = _normalizar_lista(dados.get("saidas_renderizadas"))
    ancora = _limpar_texto(dados.get("ancora_manifesto", ""))
    secoes = (
        "placar",
        "selos",
        "matriz-prova",
        "incertezas-confirmadas",
        "riscos-residuais",
        "evidencias",
        "saidas-renderizadas",
    )
    partes = [
        "<!DOCTYPE html>",
        '<html lang="pt-BR">',
        "<head>",
        '<meta charset="utf-8">',
        f"<title>Caderno de Revisão — Ciclo {html.escape(ciclo)}</title>",
        "<style>",
        "body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;"
        "max-width:960px;margin:2rem auto;padding:0 1.25rem;color:#1f2933;"
        "background:#ffffff;line-height:1.5}",
        "h1{font-size:1.6rem;border-bottom:2px solid #334e68;padding-bottom:.4rem}",
        "h2{font-size:1.15rem;margin-top:2rem;color:#243b53}",
        ".cartao{border:1px solid #d9e2ec;border-radius:6px;padding:1rem;"
        "margin:.75rem 0;background:#f8fafc}",
        "dl{display:grid;grid-template-columns:max-content 1fr;gap:.35rem 1rem}",
        "dt{font-weight:600}dd{margin:0}",
        "ul{margin:.3rem 0 .3rem 1.2rem}",
        ".vazio{color:#627d98;font-style:italic}",
        ".previa{max-width:100%;max-height:220px;border:1px solid #d9e2ec}"
        "code{background:#eef2f7;padding:.05rem .3rem;border-radius:3px}",
        "table{border-collapse:collapse;width:100%}",
        "td,th{border:1px solid #d9e2ec;padding:.4rem;text-align:left}",
        "footer{margin-top:2rem;font-size:.85rem;color:#627d98}",
        "</style>",
        "</head>",
        "<body>",
        f"<h1>Caderno de Revisão — Ciclo {html.escape(ciclo)}</h1>",
        f'<section id="placar"><h2>Placar</h2><div class="cartao">{_render_placar(placar)}</div></section>',
        f'<section id="selos"><h2>Selos Determinísticos</h2>{_render_lista(selos)}</section>',
        f'<section id="matriz-prova"><h2>Matriz de Prova</h2>{_render_lista(matriz)}</section>',
        f'<section id="incertezas-confirmadas"><h2>Incertezas Confirmadas</h2>{_render_lista(incertezas)}</section>',
        f'<section id="riscos-residuais"><h2>Riscos Residuais</h2>{_render_lista(riscos)}</section>',
        f'<section id="evidencias"><h2>Evidências</h2>{_render_links(evidencias, preview=True)}</section>',
        f'<section id="saidas-renderizadas"><h2>Saídas Renderizadas</h2>{_render_links(saidas, preview=True)}</section>',
    ]
    if ancora:
        partes.append(
            '<section id="ancora"><h2>Âncora do Manifesto de Evidências</h2>'
            f"<p><code>{html.escape(ancora)}</code></p></section>"
        )
    partes.extend(
        [
            f"<footer>Gerado em {html.escape(timestamp_iso_local())}. "
            "Artefato estático autocontido; referências ao núcleo durável em "
            "docs/ciclos/ciclo-XX/manifesto.md.</footer>",
            "</body>",
            "</html>",
        ]
    )
    return "\n".join(partes) + "\n", secoes


def gerar_caderno_html(
    projeto: Union[str, Path],
    ciclo: Union[int, str],
    *,
    dados: Optional[Mapping[str, Any]] = None,
    caminho: Optional[Union[str, Path]] = None,
    config: Optional[ConfigProjeto] = None,
    pack: Optional[Any] = None,
    **campos: Any,
) -> ResultadoCadernoHtml:
    """Gera ``caderno-revisao-ciclo-XX.html`` sanitizado e autocontido."""
    raiz = Path(projeto)
    ciclo_txt = _nome_ciclo(ciclo)
    dir_ciclo = raiz / CICLOS_DIR / f"ciclo-{ciclo_txt}"
    destino = (
        Path(caminho)
        if caminho is not None
        else dir_ciclo / NOME_CADERNO.format(ciclo=ciclo_txt)
    )
    base = ler_dados_caderno(raiz, ciclo, config=config, pack=pack)
    if dados:
        for chave, valor in dados.items():
            base[chave] = valor
    for chave, valor in campos.items():
        if valor is not None:
            base[chave] = valor
    base.setdefault("ciclo", ciclo_txt)
    try:
        bruto, secoes = montar_html_caderno(base)
        # impede vazamento de caminhos efêmeros e identificadores internos
        sem_efemeras = sanear_referencias_duradouras(
            bruto, ciclo=ciclo_txt, referencia_duravel=f"docs/ciclos/ciclo-{ciclo_txt}/manifesto.md"
        )
        if detectar_referencias_efemeras(sem_efemeras):
            return ResultadoCadernoHtml(
                ok=False,
                status="BLOQUEADO_EFEMERO",
                caminho=destino,
                fis=(_fis_id(f"caderno-efemero:{ciclo_txt}"),),
                erros=("referência efêmera residual no caderno",),
                timestamp_iso_local=timestamp_iso_local(),
            )
        limpo = sanitizar_texto_airlock(sem_efemeras)
        verificar_residual_airlock(limpo, arquivo=destino.name)
    except ErroAirlockResidual as exc:
        return ResultadoCadernoHtml(
            ok=False,
            status="BLOQUEADO_AIRLOCK",
            caminho=destino,
            fis=(_fis_id(f"caderno-airlock:{exc.categoria}:{exc.linha}"),),
            erros=(str(exc),),
            timestamp_iso_local=timestamp_iso_local(),
        )
    escrever_texto_atomico(destino, limpo)
    return ResultadoCadernoHtml(
        ok=True,
        status="CADERNO_GERADO",
        caminho=destino,
        html=limpo,
        sha256=_sha256_texto(limpo),
        secoes=secoes,
        sanitizacao={"contagem": 0},
        timestamp_iso_local=timestamp_iso_local(),
    )


caderno_html = gerar_caderno_html
gerar_caderno = gerar_caderno_html
gerar_caderno_revisao_html = gerar_caderno_html
montar_caderno_html = montar_html_caderno
