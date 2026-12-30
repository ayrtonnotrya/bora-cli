"""Fase 2 (parte 2): Rodada 0 de incertezas e rodadas de política."""

from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Mapping, Optional, Sequence, Union

from .airlock import ErroAirlockResidual, sanitizar_texto_airlock
from .auditar import carregar_perfil_para_prompt
from .caminhos import escrever_texto_atomico, timestamp_iso_local
from .consolidar import classificar_natureza
from .notificador import (
    enviar_foto_telegram,
    enviar_telegram,
    interpretar_resposta_decisor,
)
from .pauta import (
    NATUREZAS,
    FichaDecisaoDOS,
    calcular_vedacoes_opcoes,
    caminho_fatos_confirmados,
    formalizar_texto_decisor,
    gravar_fichas_decisao,
    registrar_fato_confirmado,
)

SCHEMA_VERSION = 1
ORIGEM_DELIBERAR = "bora.core.deliberar:deliberar"
CODIGO_USO = 1
CODIGO_BLOQUEIO = 2

OPCOES_POLITICA = ("A", "B", "C", "R", "L", "V", "E", "M", "P", "X", "Q")
_EXTENSOES_IMAGEM = (".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".tif", ".tiff")
_RE_VER_ARG = re.compile(r"^\s*V\s+(.+?)\s*$", re.IGNORECASE)

AJUDA_POLITICA = (
    "A=aceitar opção A; B=opção B com justificativa; C=opção C com ajuste; "
    "R=rejeitar e adiar com justificativa; L=listar opções; V <arquivo:linha>=inspecionar; "
    "E=explicar; M=modificar com ajuste; P=pausar; X=descartar; Q=encerrar; ?=ajuda"
)


@dataclass(frozen=True)
class RegistroRodada0:
    id: str
    pergunta: str
    valor_confirmado: str
    responsavel: str
    timestamp_iso_local: str
    evidencia: str = ""
    caminho_fatos: Optional[Path] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "pergunta": self.pergunta,
            "valor_confirmado": self.valor_confirmado,
            "responsavel": self.responsavel,
            "timestamp_iso_local": self.timestamp_iso_local,
            "evidencia": self.evidencia,
            "caminho_fatos": str(self.caminho_fatos) if self.caminho_fatos else None,
        }


@dataclass(frozen=True)
class ResultadoDeliberacao:
    ok: bool
    codigo: int
    status: str
    fichas: tuple[FichaDecisaoDOS, ...] = ()
    registros_fatos: tuple[RegistroRodada0, ...] = ()
    caminho_deliberacao: Optional[Path] = None
    caminho_fatos: Optional[Path] = None
    pausado: bool = False
    pausa_origem: Optional[str] = None
    erros: tuple[str, ...] = ()
    avisos: tuple[str, ...] = ()
    perfil_injetado: str = ""
    telegram_envios: tuple[str, ...] = ()
    timestamp_iso_local: str = ""

    def __bool__(self) -> bool:
        return self.ok

    def __int__(self) -> int:
        return self.codigo

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "origem": ORIGEM_DELIBERAR,
            "ok": self.ok,
            "codigo": self.codigo,
            "status": self.status,
            "fichas": [ficha.to_dict() for ficha in self.fichas],
            "registros_fatos": [item.to_dict() for item in self.registros_fatos],
            "caminho_deliberacao": (
                str(self.caminho_deliberacao) if self.caminho_deliberacao else None
            ),
            "caminho_fatos": (
                str(self.caminho_fatos) if self.caminho_fatos else None
            ),
            "pausado": self.pausado,
            "pausa_origem": self.pausa_origem,
            "erros": list(self.erros),
            "avisos": list(self.avisos),
            "perfil_injetado": self.perfil_injetado,
            "telegram_envios": list(self.telegram_envios),
            "timestamp_iso_local": self.timestamp_iso_local,
        }


class _EntradaEsgotada(Exception):
    """Sinal interno de EOF na entrada interativa."""


def _nome_ciclo(ciclo: Union[int, str]) -> str:
    if isinstance(ciclo, int):
        return f"{ciclo:02d}"
    return str(ciclo)


def _criar_leitor(
    entrada: Optional[Union[Callable[[], str], Iterable[str], str, Any]]
) -> Callable[[], str]:
    if entrada is None:
        def _stdin() -> str:
            linha = sys.stdin.readline()
            if linha == "":
                raise _EntradaEsgotada()
            return linha.rstrip("\n")

        return _stdin
    if callable(entrada):
        def _call() -> str:
            try:
                valor = entrada()
            except StopIteration as exc:
                raise _EntradaEsgotada() from exc
            except EOFError as exc:
                raise _EntradaEsgotada() from exc
            if valor is None:
                raise _EntradaEsgotada()
            return str(valor).rstrip("\n")

        return _call
    if isinstance(entrada, str):
        itens = iter(entrada.splitlines())
    else:
        itens = iter(entrada)

    def _iter() -> str:
        try:
            valor = next(itens)
        except StopIteration as exc:
            raise _EntradaEsgotada() from exc
        return str(valor).rstrip("\n")

    return _iter


def _emitir(fluxo: Any, texto: str) -> str:
    limpo = sanitizar_texto_airlock(texto)
    fluxo.write(limpo)
    if not limpo.endswith("\n"):
        fluxo.write("\n")
    return limpo


def _campo(item: Any, nome: str, padrao: Any = "") -> Any:
    if isinstance(item, Mapping):
        return item.get(nome, padrao)
    return getattr(item, nome, padrao)


def _normalizar_item(item: Any, indice: int) -> dict[str, Any]:
    if isinstance(item, Mapping):
        dados = dict(item)
    else:
        dados = {
            "id": getattr(item, "id", ""),
            "titulo": getattr(item, "titulo", ""),
            "natureza": getattr(item, "natureza", ""),
            "pergunta": getattr(item, "pergunta", ""),
            "texto": getattr(item, "texto", ""),
            "opcoes": getattr(item, "opcoes", None),
            "recomendacao": getattr(item, "recomendacao", ""),
            "evidencia": getattr(item, "evidencia", ""),
            "imagem": getattr(item, "imagem", ""),
            "impacto_normativo": getattr(item, "impacto_normativo", ""),
        }
    identificador = str(
        dados.get("id") or dados.get("identificador") or f"DOS-{indice + 1:03d}"
    ).strip()
    natureza = str(dados.get("natureza") or "").strip().upper()
    if natureza not in NATUREZAS:
        natureza = classificar_natureza(dados)
    return {
        "id": identificador,
        "titulo": str(dados.get("titulo") or dados.get("nome") or identificador).strip(),
        "natureza": natureza,
        "pergunta": str(
            dados.get("pergunta")
            or dados.get("texto")
            or dados.get("descricao")
            or ""
        ).strip(),
        "opcoes": dados.get("opcoes") or {},
        "recomendacao": str(dados.get("recomendacao") or "").strip(),
        "evidencia": str(dados.get("evidencia") or "").strip(),
        "imagem": str(
            dados.get("imagem")
            or dados.get("evidencia_imagem")
            or dados.get("foto")
            or ""
        ).strip(),
        "impacto_normativo": str(
            dados.get("impacto_normativo") or dados.get("impacto") or ""
        ).strip(),
        "base": str(dados.get("base") or "").strip(),
    }


def _eh_imagem(caminho: str) -> bool:
    return Path(str(caminho)).suffix.lower() in _EXTENSOES_IMAGEM


def _inspecionar_referencia(projeto: Union[str, Path], referencia: str) -> str:
    bruto = str(referencia or "").strip()
    if not bruto:
        return "referência de inspeção ausente"
    alvo = bruto
    linha_alvo: Optional[int] = None
    casou = re.match(r"^(.*):(\d+)(?::(\d+))?$", bruto)
    if casou:
        alvo = casou.group(1)
        linha_alvo = int(casou.group(2))
    raiz = Path(projeto).resolve()
    caminho = Path(alvo)
    if not caminho.is_absolute():
        caminho = raiz / caminho
    try:
        resolvido = caminho.resolve()
    except OSError:
        return f"caminho inválido: {bruto}"
    if resolvido != raiz and raiz not in resolvido.parents:
        return f"inspeção restrita ao projeto: {bruto}"
    if not resolvido.is_file():
        return f"arquivo não encontrado: {alvo}"
    try:
        linhas = resolvido.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return f"falha ao ler arquivo: {alvo}"
    if linha_alvo is None:
        trecho = "\n".join(linhas[:20])
        return sanitizar_texto_airlock(f"{alvo} (1-{min(20, len(linhas))}):\n{trecho}")
    if linha_alvo < 1 or linha_alvo > len(linhas):
        return f"linha fora do intervalo: {bruto}"
    return sanitizar_texto_airlock(
        f"{alvo}:{linha_alvo}: {linhas[linha_alvo - 1]}"
    )


def _enviar_texto(
    texto: str,
    *,
    telegram: bool,
    enviar_texto: Optional[Callable[[str], Any]],
    token: str,
    chat_id: Union[str, int],
    envios: list[str],
    avisos: list[str],
) -> None:
    if not telegram:
        return
    limpo = sanitizar_texto_airlock(texto)
    if enviar_texto is not None:
        enviar_texto(limpo)
        envios.append(limpo)
        return
    if token and str(chat_id).strip():
        enviar_telegram(token, chat_id, limpo)
        envios.append(limpo)
        return
    avisos.append("Telegram habilitado sem token/chat configurado; envio ignorado")


def _enviar_foto(
    caminho: str,
    legenda: str,
    *,
    telegram: bool,
    enviar_foto: Optional[Callable[[str, str], Any]],
    token: str,
    chat_id: Union[str, int],
    envios: list[str],
    avisos: list[str],
) -> None:
    if not telegram or not caminho:
        return
    limpa = sanitizar_texto_airlock(legenda)
    if enviar_foto is not None:
        enviar_foto(caminho, limpa)
        envios.append(f"FOTO:{Path(caminho).name}")
        return
    if token and str(chat_id).strip():
        enviar_foto_telegram(token, chat_id, caminho, limpa)
        envios.append(f"FOTO:{Path(caminho).name}")
        return
    avisos.append("Telegram habilitado sem token/chat configurado; foto ignorada")


def _confirmar_revisao(
    ler: Callable[[], str],
    emitir: Callable[[str], None],
    *,
    revisar: bool,
) -> bool:
    if not revisar:
        return True
    emitir("Revisão: digite S para confirmar a decisão registrada.")
    try:
        resposta = ler().strip()
    except _EntradaEsgotada:
        return False
    return resposta == "S"


def executar_rodada_zero(
    itens: Sequence[Any],
    *,
    projeto: Union[str, Path] = ".",
    ciclo: Union[int, str] = "01",
    entrada: Optional[Union[Callable[[], str], Iterable[str], str, Any]] = None,
    saida: Any = None,
    responsavel: str = "operador",
    telegram: bool = False,
    telegram_token: str = "",
    telegram_chat_id: Union[str, int] = "",
    enviar_texto: Optional[Callable[[str], Any]] = None,
    enviar_foto: Optional[Callable[[str, str], Any]] = None,
    revisar: bool = False,
    caminho_fatos: Optional[Union[str, Path]] = None,
    perfil_injetado: str = "",
) -> tuple[ResultadoDeliberacao, tuple[dict[str, Any], ...]]:
    """Executa a Rodada 0 para itens INCERTEZA_FACTUAL.

    Retorna ``(resultado_parcial, itens_restantes_nao_processados)``.
    """
    fluxo = saida if saida is not None else sys.stdout
    ler = _criar_leitor(entrada)
    registros: list[RegistroRodada0] = []
    envios: list[str] = []
    avisos: list[str] = []
    normais: list[dict[str, Any]] = []
    incertezas: list[dict[str, Any]] = []

    def emitir(texto: str) -> None:
        _emitir(fluxo, texto)
        _enviar_texto(
            texto,
            telegram=telegram,
            enviar_texto=enviar_texto,
            token=telegram_token,
            chat_id=telegram_chat_id,
            envios=envios,
            avisos=avisos,
        )

    for indice, bruto in enumerate(itens or ()):
        normalizado = _normalizar_item(bruto, indice)
        if normalizado["natureza"] == "INCERTEZA_FACTUAL":
            incertezas.append(normalizado)
        else:
            normais.append(normalizado)

    for posicao, item in enumerate(incertezas):
        identificador = item["id"]
        pergunta = item["pergunta"] or item["titulo"]
        evidencia = item["evidencia"]
        emitir(
            f"[RODADA 0 — INCERTEZA_FACTUAL] {identificador} — {item['titulo']}\n"
            f"Pergunta: {pergunta}\n"
            f"Evidência: {evidencia or '(não informada)'}\n"
            f"Use `V <arquivo:linha>` para inspecionar e informe o valor confirmado."
        )
        if perfil_injetado:
            emitir(
                "[Perfil Decisório — Conselho, Nunca Autoridade]\n"
                + perfil_injetado
            )
        imagem = item["imagem"]
        if not imagem and evidencia and _eh_imagem(evidencia):
            imagem = evidencia
        if telegram and imagem:
            _enviar_foto(
                imagem,
                f"Evidência de {identificador}: {pergunta}",
                telegram=telegram,
                enviar_foto=enviar_foto,
                token=telegram_token,
                chat_id=telegram_chat_id,
                envios=envios,
                avisos=avisos,
            )
        while True:
            try:
                linha = ler().strip()
            except _EntradaEsgotada:
                return (
                    ResultadoDeliberacao(
                        ok=True,
                        codigo=0,
                        status="PAUSADA_AUTOMATICA_EOF",
                        registros_fatos=tuple(registros),
                        caminho_fatos=Path(caminho_fatos) if caminho_fatos else None,
                        pausado=True,
                        pausa_origem="automatico_eof",
                        avisos=tuple(avisos),
                        perfil_injetado=perfil_injetado,
                        telegram_envios=tuple(envios),
                        timestamp_iso_local=timestamp_iso_local(),
                    ),
                    tuple(incertezas[posicao + 1 :] + normais),
                )
            if linha.upper().startswith("V "):
                emitir(_inspecionar_referencia(projeto, linha[2:]))
                continue
            if linha == "?":
                emitir(
                    "Informe o valor confirmado ou `V <arquivo:linha>` para inspecionar."
                )
                continue
            if linha.upper() in ("D", "P"):
                return (
                    ResultadoDeliberacao(
                        ok=True,
                        codigo=0,
                        status="PAUSADA",
                        registros_fatos=tuple(registros),
                        caminho_fatos=Path(caminho_fatos) if caminho_fatos else None,
                        pausado=True,
                        pausa_origem="humano",
                        avisos=tuple(avisos),
                        perfil_injetado=perfil_injetado,
                        telegram_envios=tuple(envios),
                        timestamp_iso_local=timestamp_iso_local(),
                    ),
                    tuple(incertezas[posicao:] + normais),
                )
            if not linha:
                emitir("Valor confirmado não pode ser vazio.")
                continue
            if not _confirmar_revisao(ler, emitir, revisar=revisar):
                emitir("Revisão não confirmada; informe novamente o valor confirmado.")
                continue
            registro = registrar_fato_confirmado(
                projeto,
                ciclo,
                id_incerteza=identificador,
                pergunta=pergunta,
                valor_confirmado=formalizar_texto_decisor(linha),
                responsavel=responsavel,
                evidencia=evidencia,
                origem_confirmacao="Rodada 0",
                caminho=caminho_fatos,
            )
            registros.append(
                RegistroRodada0(
                    id=identificador,
                    pergunta=pergunta,
                    valor_confirmado=formalizar_texto_decisor(linha),
                    responsavel=responsavel,
                    timestamp_iso_local=registro.timestamp_iso_local,
                    evidencia=evidencia,
                    caminho_fatos=registro.caminho,
                )
            )
            emitir(f"[FATO CONFIRMADO] {identificador} -> arquivo {registro.caminho}")
            break

    caminho_final_fatos = Path(caminho_fatos) if caminho_fatos else caminho_fatos_confirmados(projeto, ciclo)
    resultado = ResultadoDeliberacao(
        ok=True,
        codigo=0,
        status="RODADA_ZERO_CONCLUIDA",
        registros_fatos=tuple(registros),
        caminho_fatos=caminho_final_fatos if registros else (
            Path(caminho_fatos) if caminho_fatos else None
        ),
        avisos=tuple(avisos),
        perfil_injetado=perfil_injetado,
        telegram_envios=tuple(envios),
        timestamp_iso_local=timestamp_iso_local(),
    )
    return resultado, tuple(normais)


def _normalizar_opcoes(opcoes: Any) -> dict[str, str]:
    if isinstance(opcoes, Mapping):
        return {str(k).strip().upper(): str(v).strip() for k, v in opcoes.items()}
    if isinstance(opcoes, (list, tuple)):
        resultado: dict[str, str] = {}
        for item in opcoes:
            texto = str(item).strip()
            casou = re.match(r"^\s*\[?([A-Za-z])\]?\s*[:—–-]?\s*(.*)$", texto)
            if casou:
                resultado[casou.group(1).upper()] = casou.group(2).strip()
        return resultado
    return {}


def executar_rodada_politica(
    itens: Sequence[Any],
    *,
    projeto: Union[str, Path] = ".",
    ciclo: Union[int, str] = "01",
    entrada: Optional[Union[Callable[[], str], Iterable[str], str, Any]] = None,
    saida: Any = None,
    responsavel: str = "operador",
    telegram: bool = False,
    telegram_token: str = "",
    telegram_chat_id: Union[str, int] = "",
    enviar_texto: Optional[Callable[[str], Any]] = None,
    enviar_foto: Optional[Callable[[str, str], Any]] = None,
    revisar: bool = False,
    perfil_injetado: str = "",
    caminho_deliberacao: Optional[Union[str, Path]] = None,
) -> ResultadoDeliberacao:
    """Executa rodadas de política com parser anti-ambiguidade e revisão."""
    fluxo = saida if saida is not None else sys.stdout
    ler = _criar_leitor(entrada)
    fichas: list[FichaDecisaoDOS] = []
    envios: list[str] = []
    avisos: list[str] = []

    def emitir(texto: str) -> None:
        _emitir(fluxo, texto)
        _enviar_texto(
            texto,
            telegram=telegram,
            enviar_texto=enviar_texto,
            token=telegram_token,
            chat_id=telegram_chat_id,
            envios=envios,
            avisos=avisos,
        )

    normalizados = [_normalizar_item(item, indice) for indice, item in enumerate(itens or ())]
    for indice_item, item in enumerate(normalizados):
        identificador = item["id"]
        opcoes = _normalizar_opcoes(item["opcoes"])
        recomendacao = item["recomendacao"]
        pergunta = item["pergunta"] or item["titulo"]

        def _mostrar_prompt() -> None:
            linhas = [
                f"[DELIBERAÇÃO] {identificador} — {item['titulo']}",
                f"Natureza: {item['natureza']}",
                f"Pergunta: {pergunta}",
            ]
            if opcoes:
                linhas.append("Opções:")
                for letra in sorted(opcoes):
                    linhas.append(f"  [{letra}] {opcoes[letra]}")
            if recomendacao:
                linhas.append(f"Recomendação (Enter aceita apenas se única): {recomendacao}")
            if item["evidencia"]:
                linhas.append(f"Evidência: {item['evidencia']}")
            if perfil_injetado:
                linhas.append(
                    "[Perfil Decisório — Conselho, Nunca Autoridade] "
                    + perfil_injetado.replace("\n", " ")
                )
            linhas.append(AJUDA_POLITICA)
            emitir("\n".join(linhas))

        _mostrar_prompt()
        while True:
            try:
                bruto = ler()
            except _EntradaEsgotada:
                parcial = tuple(fichas)
                return ResultadoDeliberacao(
                    ok=True,
                    codigo=0,
                    status="PAUSADA_AUTOMATICA_EOF",
                    fichas=parcial,
                    caminho_deliberacao=(
                        Path(caminho_deliberacao) if caminho_deliberacao else None
                    ),
                    pausado=True,
                    pausa_origem="automatico_eof",
                    avisos=tuple(avisos),
                    perfil_injetado=perfil_injetado,
                    telegram_envios=tuple(envios),
                    timestamp_iso_local=timestamp_iso_local(),
                )
            resposta = interpretar_resposta_decisor(
                bruto,
                origem="humano",
                recomendacao=recomendacao or None,
                opcoes_validas=OPCOES_POLITICA,
            )
            if not resposta.valida:
                emitir(f"[RECUSADA] {resposta.motivo}. Tente novamente.")
                emitir(AJUDA_POLITICA)
                continue

            letra = resposta.letra or ""
            justificativa = resposta.justificativa or ""
            ajuste = resposta.ajuste or ""

            if resposta.tipo == "INFORMACAO":
                emitir(AJUDA_POLITICA)
                continue
            if resposta.tipo == "PAUSA_HUMANA" or letra == "P":
                return ResultadoDeliberacao(
                    ok=True,
                    codigo=0,
                    status="PAUSADA",
                    fichas=tuple(fichas),
                    caminho_deliberacao=(
                        Path(caminho_deliberacao) if caminho_deliberacao else None
                    ),
                    pausado=True,
                    pausa_origem="humano",
                    avisos=tuple(avisos),
                    perfil_injetado=perfil_injetado,
                    telegram_envios=tuple(envios),
                    timestamp_iso_local=timestamp_iso_local(),
                )
            if letra == "Q":
                parciais = tuple(fichas)
                if parciais and caminho_deliberacao is not None:
                    gravar_fichas_decisao(caminho_deliberacao, parciais)
                return ResultadoDeliberacao(
                    ok=True,
                    codigo=0,
                    status="ENCERRADA_PELO_OPERADOR",
                    fichas=parciais,
                    caminho_deliberacao=(
                        Path(caminho_deliberacao) if caminho_deliberacao else None
                    ),
                    pausado=True,
                    pausa_origem="humano",
                    avisos=tuple(avisos),
                    perfil_injetado=perfil_injetado,
                    telegram_envios=tuple(envios),
                    timestamp_iso_local=timestamp_iso_local(),
                )
            if letra == "L":
                _mostrar_prompt()
                continue
            if letra == "E":
                emitir(
                    "Explicação: "
                    + (
                        item["impacto_normativo"]
                        or "sem impacto normativo declarado"
                    )
                    + " | Evidência: "
                    + (item["evidencia"] or "(não informada)")
                )
                continue
            if letra == "V":
                referencia = justificativa.strip()
                if referencia:
                    emitir(_inspecionar_referencia(projeto, referencia))
                elif item["evidencia"]:
                    emitir(f"Evidência: {item['evidencia']}")
                else:
                    emitir("Nenhuma evidência declarada para inspeção.")
                continue
            if letra == "R" and len(justificativa.strip()) < 4:
                emitir("[RECUSADA] R exige justificativa explícita (mínimo 4 caracteres).")
                continue
            if letra in ("M",) and len(justificativa.strip()) < 4:
                emitir("[RECUSADA] M exige ajuste explícito (mínimo 4 caracteres).")
                continue

            if not _confirmar_revisao(ler, emitir, revisar=revisar):
                emitir("Revisão não confirmada; escolha novamente.")
                continue

            if letra == "X":
                resolucao = "DESCARTADA"
                escolha_texto = "[X] Descartado pelo operador"
                condicionantes = justificativa
                vedacoes_lista = calcular_vedacoes_opcoes(opcoes, letra)
            elif letra == "R":
                resolucao = "ADIADA"
                escolha_texto = (
                    f"[R] Rejeitada a recomendação"
                    + (f": {recomendacao}" if recomendacao else "")
                    + f" — justificativa: {justificativa}"
                )
                condicionantes = justificativa
                vedacoes_lista = calcular_vedacoes_opcoes(opcoes, letra)
            else:
                resolucao = "APROVADA"
                texto_opcao = opcoes.get(letra, "")
                escolha_texto = f"[{letra}]"
                if texto_opcao:
                    escolha_texto += f" {texto_opcao}"
                condicionantes = justificativa
                if ajuste:
                    condicionantes = (
                        f"{condicionantes}; ajuste: {ajuste}".strip("; ")
                    )
                if resposta.tipo == "ESCOLHA_RECOMENDACAO_UNICA":
                    condicionantes = (
                        f"{condicionantes}; recomendação única aceita".strip("; ")
                    )
                vedacoes_lista = calcular_vedacoes_opcoes(opcoes, letra)

            vedacoes_texto = "; ".join(vedacoes_lista) if vedacoes_lista else "Vedações não declaradas."
            timestamp = timestamp_iso_local()
            ficha = FichaDecisaoDOS(
                id=identificador,
                natureza=item["natureza"],
                resolucao=resolucao,
                escolha_vencedora=escolha_texto,
                condicionantes=condicionantes,
                vedacoes=vedacoes_texto,
                impacto_normativo=item["impacto_normativo"]
                or "Mantém a NORMATIVA vigente.",
                data_responsavel=f"{timestamp} — {responsavel}",
                titulo=item["titulo"],
                justificativa=justificativa if letra in ("B", "R") else "",
            )
            fichas.append(ficha)
            emitir(
                f"[DECISÃO REGISTRADA] {identificador}: {resolucao} — {escolha_texto}"
            )
            break

    destino: Optional[Path] = None
    if fichas:
        destino = (
            Path(caminho_deliberacao)
            if caminho_deliberacao is not None
            else Path(projeto)
            / "docs"
            / "auditoria"
            / "consolidado"
            / f"deliberacao-ciclo-{_nome_ciclo(ciclo)}.md"
        )
        gravar_fichas_decisao(destino, fichas)
    return ResultadoDeliberacao(
        ok=True,
        codigo=0,
        status="DELIBERACAO_CONCLUIDA",
        fichas=tuple(fichas),
        caminho_deliberacao=destino,
        avisos=tuple(avisos),
        perfil_injetado=perfil_injetado,
        telegram_envios=tuple(envios),
        timestamp_iso_local=timestamp_iso_local(),
    )


def deliberar(
    projeto: Union[str, Path] = ".",
    ciclo: Union[int, str] = "01",
    itens: Sequence[Any] = (),
    *,
    entrada: Optional[Union[Callable[[], str], Iterable[str], str, Any]] = None,
    saida: Any = None,
    responsavel: str = "operador",
    telegram: bool = False,
    telegram_token: str = "",
    telegram_chat_id: Union[str, int] = "",
    enviar_texto: Optional[Callable[[str], Any]] = None,
    enviar_foto: Optional[Callable[[str, str], Any]] = None,
    perfil: Optional[Union[str, Path]] = None,
    revisar: bool = False,
    caminho_deliberacao: Optional[Union[str, Path]] = None,
    caminho_fatos: Optional[Union[str, Path]] = None,
    fluxo_saida: Any = None,
) -> ResultadoDeliberacao:
    """Executa Rodada 0 (INCERTEZA_FACTUAL) seguida das rodadas de política."""
    timestamp = timestamp_iso_local()
    try:
        perfil_sanitizado = carregar_perfil_para_prompt(perfil)
    except ErroAirlockResidual as exc:
        return ResultadoDeliberacao(
            ok=False,
            codigo=exc.codigo,
            status="BLOQUEADO_AIRLOCK",
            erros=(str(exc),),
            timestamp_iso_local=timestamp,
        )
    fluxo = fluxo_saida if fluxo_saida is not None else (saida if saida is not None else sys.stdout)
    leitor_compartilhado = _criar_leitor(entrada)
    rodada0, restantes = executar_rodada_zero(
        itens,
        projeto=projeto,
        ciclo=ciclo,
        entrada=leitor_compartilhado,
        saida=fluxo,
        responsavel=responsavel,
        telegram=telegram,
        telegram_token=telegram_token,
        telegram_chat_id=telegram_chat_id,
        enviar_texto=enviar_texto,
        enviar_foto=enviar_foto,
        revisar=revisar,
        caminho_fatos=caminho_fatos,
        perfil_injetado=perfil_sanitizado,
    )
    if rodada0.pausado:
        return rodada0
    restantes_politica = [item for item in restantes if isinstance(item, Mapping)]
    resultado_politica = executar_rodada_politica(
        restantes_politica,
        projeto=projeto,
        ciclo=ciclo,
        entrada=leitor_compartilhado,
        saida=fluxo,
        responsavel=responsavel,
        telegram=telegram,
        telegram_token=telegram_token,
        telegram_chat_id=telegram_chat_id,
        enviar_texto=enviar_texto,
        enviar_foto=enviar_foto,
        revisar=revisar,
        perfil_injetado=perfil_sanitizado,
        caminho_deliberacao=caminho_deliberacao,
    )
    fichas = resultado_politica.fichas
    return ResultadoDeliberacao(
        ok=True,
        codigo=0,
        status=(
            "PAUSADA" if resultado_politica.pausado else "DELIBERACAO_CONCLUIDA"
        ),
        fichas=fichas,
        registros_fatos=rodada0.registros_fatos,
        caminho_deliberacao=resultado_politica.caminho_deliberacao,
        caminho_fatos=rodada0.caminho_fatos,
        pausado=resultado_politica.pausado,
        pausa_origem=resultado_politica.pausa_origem,
        erros=resultado_politica.erros,
        avisos=tuple(rodada0.avisos) + tuple(resultado_politica.avisos),
        perfil_injetado=perfil_sanitizado,
        telegram_envios=tuple(rodada0.telegram_envios) + tuple(resultado_politica.telegram_envios),
        timestamp_iso_local=timestamp_iso_local(),
    )


def criar_parser_deliberar():
    import argparse

    parser = argparse.ArgumentParser(prog="bora deliberar")
    parser.add_argument("--projeto", default=".")
    parser.add_argument("--ciclo", default="01")
    parser.add_argument("--itens", default=None)
    parser.add_argument("--perfil", default=None)
    parser.add_argument("--telegram", action="store_true")
    parser.add_argument("--revisar", action="store_true")
    return parser


def cmd_deliberar(args: Any, *, saida=None) -> int:
    import os

    fluxo = saida if saida is not None else sys.stdout
    itens: list[Any] = []
    caminho_itens = getattr(args, "itens", None)
    if caminho_itens and Path(caminho_itens).is_file():
        dados = json.loads(Path(caminho_itens).read_text(encoding="utf-8"))
        if isinstance(dados, list):
            itens = dados
        elif isinstance(dados, Mapping) and isinstance(dados.get("itens"), list):
            itens = list(dados["itens"])
    resultado = deliberar(
        getattr(args, "projeto", "."),
        getattr(args, "ciclo", "01"),
        itens,
        saida=fluxo,
        telegram=getattr(args, "telegram", False),
        telegram_token=os.environ.get("BORA_TELEGRAM_TOKEN", ""),
        telegram_chat_id=os.environ.get("BORA_TELEGRAM_CHAT_ID", ""),
        perfil=getattr(args, "perfil", None),
        revisar=bool(getattr(args, "revisar", False)),
    )
    if resultado.ok:
        fluxo.write(
            f"DELIBERACAO: {resultado.status} "
            f"(fichas={len(resultado.fichas)}, fatos={len(resultado.registros_fatos)})\n"
        )
    else:
        fluxo.write(
            f"[BLOQUEADO] {resultado.erros[0] if resultado.erros else 'falha'}\n"
        )
    return resultado.codigo
