"""Notificador: terminal sanitizado, Telegram multimodal stdlib e parser decisor."""

from __future__ import annotations

import hashlib
import json
import mimetypes
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional, Callable, Mapping, Sequence, TextIO, Union

from .airlock import (
    ErroAirlockResidual,
    sanitizar_texto_airlock,
    verificar_residual_airlock,
)

LIMITE_MENSAGEM_TELEGRAM = 4096
API_BASE_TELEGRAM = "https://api.telegram.org"
TIMEOUT_TELEGRAM_S = 15.0
CODIGO_ERRO_TELEGRAM = 2
MARCADOR_TOKEN_REDIGIDO = "[REDACTED_TELEGRAM_TOKEN]"
AVISO_EGRESSO_PADRAO = (
    "Egresso externo via Telegram: payload sanitizado pelo Airlock; "
    "o operador deve confirmar que o envio é autorizado."
)

LETRAS_OPCOES = ("A", "B", "C", "R", "L", "V", "E", "M", "P", "X", "Q", "F")
_RE_AMBIGUIDADE = re.compile(
    r"(?<![A-Za-z])\[?([A-Za-z])\]?\s*(?:ou|e|/|,|;)\s*\[?([A-Za-z])\]?(?![A-Za-z])",
    re.IGNORECASE,
)
_RE_TALVEZ = re.compile(r"\btalvez\b", re.IGNORECASE)
_RE_LETRA_INICIAL = re.compile(
    r"^\s*\[?([A-Za-z])\]?\s*(?:[:—–-]\s*)?(.*)$", re.DOTALL
)
_RE_OPCAO_BRACKET = re.compile(r"\[([A-Z])\]")
_RE_OPCAO_SOLTA = re.compile(r"(?<![A-Za-z])([A-Z])(?![A-Za-z])")
_RE_PAUSA_D = re.compile(r"^\s*\[?D\]?\s*$", re.IGNORECASE)


class ErroTelegram(RuntimeError):
    """Erro de Telegram sempre com token redigido e sem URL completa."""

    codigo = CODIGO_ERRO_TELEGRAM
    codigo_saida = CODIGO_ERRO_TELEGRAM

    def __init__(self, mensagem: str, codigo: Optional[int] = None) -> None:
        self.codigo = int(codigo) if codigo is not None else CODIGO_ERRO_TELEGRAM
        self.codigo_saida = self.codigo
        super().__init__(mensagem)


@dataclass(frozen=True)
class ResultadoTelegram:
    """Resultado serializável de envio ao Telegram."""

    ok: bool
    metodo: str
    numero_partes: int = 1
    respostas: tuple[Any, ...] = ()
    aviso_egresso: str = ""
    texto_sanitizado: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "metodo": self.metodo,
            "numero_partes": self.numero_partes,
            "respostas": list(self.respostas),
            "aviso_egresso": self.aviso_egresso,
        }

    def __bool__(self) -> bool:
        return self.ok


@dataclass(frozen=True)
class RespostaDecisor:
    """Resultado do parser anti-ambiguidade da resposta humana."""

    valida: bool
    tipo: str
    motivo: str = ""
    letra: Optional[str] = None
    justificativa: str = ""
    ajuste: str = ""
    origem_pausa: Optional[str] = None
    rotulo: str = ""
    texto_original: str = ""

    @property
    def eh_pausa(self) -> bool:
        return self.tipo in (
            "PAUSA_HUMANA",
            "PAUSA_AUTOMATICA_EOF",
            "PAUSA_AUTOMATICA_TIMEOUT",
        )

    @property
    def pausa_automatica(self) -> bool:
        return self.tipo in (
            "PAUSA_AUTOMATICA_EOF",
            "PAUSA_AUTOMATICA_TIMEOUT",
        )

    def __bool__(self) -> bool:
        return self.valida


def sanitizar_token(texto: str, token: Optional[str]) -> str:
    """Remove qualquer ocorrência do token e aplica o Airlock."""
    base = "" if texto is None else str(texto)
    if token:
        token_txt = str(token)
        base = base.replace(token_txt, MARCADOR_TOKEN_REDIGIDO)
        cotado = urllib.parse.quote(token_txt, safe="")
        if cotado and cotado != token_txt:
            base = base.replace(cotado, MARCADOR_TOKEN_REDIGIDO)
    return sanitizar_texto_airlock(base)


def dividir_mensagem(
    texto: str, limite: int = LIMITE_MENSAGEM_TELEGRAM
) -> list[str]:
    """Divide texto em partes estritamente menores ou iguais ao limite."""
    if limite <= 0:
        raise ValueError("limite de mensagem deve ser positivo")
    bruto = "" if texto is None else str(texto)
    if not bruto:
        return [""]
    return [bruto[inicio : inicio + limite] for inicio in range(0, len(bruto), limite)]


def _executar_requisicao(
    token: str,
    metodo: str,
    corpo: bytes,
    content_type: str,
    *,
    timeout: float,
    abrir: Optional[Callable[..., Any]] = None,
    api_base: str = API_BASE_TELEGRAM,
) -> dict[str, Any]:
    if not token:
        raise ErroTelegram("token do Telegram ausente")
    timeout_eff = float(timeout)
    if timeout_eff <= 0:
        raise ErroTelegram("timeout do Telegram deve ser positivo")
    url = f"{api_base.rstrip('/')}/bot{token}/{metodo}"
    requisicao = urllib.request.Request(
        url,
        data=corpo,
        headers={"Content-Type": content_type},
        method="POST",
    )
    abridor = abrir if abrir is not None else urllib.request.urlopen
    try:
        resposta = abridor(requisicao, timeout=timeout_eff)
        if hasattr(resposta, "__enter__"):
            with resposta as objeto:
                bruto = objeto.read()
        else:
            bruto = resposta.read()
    except urllib.error.HTTPError as exc:
        motivo = sanitizar_token(str(exc.reason or ""), token)
        mensagem = f"falha HTTP do Telegram: {exc.code}"
        if motivo:
            mensagem += f" ({motivo})"
        try:
            exc.close()
        except Exception:
            pass
        raise ErroTelegram(sanitizar_token(mensagem, token), codigo=exc.code) from None
    except urllib.error.URLError as exc:
        motivo = sanitizar_token(str(exc.reason or ""), token)
        raise ErroTelegram(
            sanitizar_token(f"falha de rede do Telegram: {motivo}", token)
        ) from None
    except ErroAirlockResidual:
        raise
    except Exception as exc:
        raise ErroTelegram(
            sanitizar_token(
                f"falha na chamada ao Telegram ({type(exc).__name__})", token
            )
        ) from None
    try:
        texto_resposta = bruto.decode("utf-8") if isinstance(bruto, bytes) else str(bruto)
        dados = json.loads(texto_resposta)
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError):
        raise ErroTelegram(
            "resposta inválida do Telegram: JSON malformado"
        ) from None
    if not isinstance(dados, dict) or dados.get("ok") is not True:
        descricao = ""
        if isinstance(dados, dict):
            descricao = sanitizar_token(str(dados.get("description") or ""), token)
        mensagem = "resposta inválida do Telegram: ok diferente de true"
        if descricao:
            mensagem += f" ({descricao})"
        raise ErroTelegram(sanitizar_token(mensagem, token)) from None
    return dados


def _sanitizar_egresso(texto: str, excecoes: Any = None) -> str:
    limpo = sanitizar_texto_airlock(texto, excecoes)
    verificar_residual_airlock(limpo, arquivo="<egresso_telegram>")
    return limpo


def enviar_telegram(
    token: str,
    chat_id: Union[str, int],
    texto: str,
    *,
    timeout: float = TIMEOUT_TELEGRAM_S,
    abrir: Optional[Callable[..., Any]] = None,
    api_base: str = API_BASE_TELEGRAM,
    excecoes: Any = None,
) -> ResultadoTelegram:
    """Envia texto sanitizado dividido em blocos de até 4096 caracteres."""
    limpo = _sanitizar_egresso(texto, excecoes)
    partes = dividir_mensagem(limpo, LIMITE_MENSAGEM_TELEGRAM)
    respostas: list[Any] = []
    for parte in partes:
        payload = json.dumps(
            {"chat_id": chat_id, "text": parte}, ensure_ascii=False
        ).encode("utf-8")
        dados = _executar_requisicao(
            token,
            "sendMessage",
            payload,
            "application/json",
            timeout=timeout,
            abrir=abrir,
            api_base=api_base,
        )
        respostas.append(dados.get("result"))
    return ResultadoTelegram(
        ok=True,
        metodo="sendMessage",
        numero_partes=len(partes),
        respostas=tuple(respostas),
        aviso_egresso=AVISO_EGRESSO_PADRAO,
        texto_sanitizado=limpo,
    )


def _sanitizar_nome_arquivo(nome: str) -> str:
    limpo = Path(str(nome)).name
    limpo = limpo.replace('"', "'").replace("\r", "_").replace("\n", "_")
    return limpo or "arquivo"


def montar_multipart_form_data(
    campos: Mapping[str, str],
    arquivo_campo: str,
    nome_arquivo: str,
    conteudo: bytes,
    content_type_arquivo: str,
) -> tuple[bytes, str]:
    """Monta corpo multipart/form-data determinístico em stdlib pura."""
    material = (
        json.dumps(dict(campos), sort_keys=True, ensure_ascii=False).encode("utf-8")
        + b"\0"
        + str(arquivo_campo).encode("utf-8")
        + b"\0"
        + bytes(conteudo)
    )
    frontier = f"----boraFormBoundary{hashlib.sha256(material).hexdigest()[:24]}"
    while frontier.encode("utf-8") in bytes(conteudo):
        frontier += "X"
    linhas: list[bytes] = []
    for nome, valor in campos.items():
        linhas.append(
            b"--" + frontier.encode("ascii") + b"\r\n"
            b"Content-Disposition: form-data; name=\"" + str(nome).encode("utf-8") + b"\"\r\n\r\n"
            + str(valor).encode("utf-8") + b"\r\n"
        )
    linhas.append(
        b"--" + frontier.encode("ascii") + b"\r\n"
        b"Content-Disposition: form-data; name=\"" + str(arquivo_campo).encode("utf-8")
        + b"\"; filename=\"" + _sanitizar_nome_arquivo(nome_arquivo).encode("utf-8") + b"\"\r\n"
        b"Content-Type: " + str(content_type_arquivo).encode("utf-8") + b"\r\n\r\n"
        + bytes(conteudo) + b"\r\n"
    )
    linhas.append(b"--" + frontier.encode("ascii") + b"--\r\n")
    corpo = b"".join(linhas)
    return corpo, f"multipart/form-data; boundary={frontier}"


def _enviar_arquivo_telegram(
    token: str,
    chat_id: Union[str, int],
    metodo: str,
    campo_arquivo: str,
    caminho_arquivo: Union[str, Path],
    legenda: str,
    *,
    nome_arquivo: Optional[str] = None,
    content_type_padrao: str = "application/octet-stream",
    timeout: float = TIMEOUT_TELEGRAM_S,
    abrir: Optional[Callable[..., Any]] = None,
    api_base: str = API_BASE_TELEGRAM,
    excecoes: Any = None,
) -> ResultadoTelegram:
    origem = Path(caminho_arquivo)
    try:
        conteudo = origem.read_bytes()
    except OSError:
        raise ErroTelegram(
            f"arquivo indisponível para egresso Telegram: {origem.name}"
        ) from None
    legenda_limpa = _sanitizar_egresso(legenda, excecoes) if legenda else ""
    tipo_estimado = mimetypes.guess_type(origem.name)[0] or content_type_padrao
    campos = {"chat_id": str(chat_id)}
    if legenda_limpa:
        campos["caption"] = legenda_limpa
    corpo, content_type = montar_multipart_form_data(
        campos,
        campo_arquivo,
        nome_arquivo or origem.name,
        conteudo,
        tipo_estimado,
    )
    dados = _executar_requisicao(
        token,
        metodo,
        corpo,
        content_type,
        timeout=timeout,
        abrir=abrir,
        api_base=api_base,
    )
    return ResultadoTelegram(
        ok=True,
        metodo=metodo,
        numero_partes=1,
        respostas=(dados.get("result"),),
        aviso_egresso=AVISO_EGRESSO_PADRAO,
        texto_sanitizado=legenda_limpa,
    )


def enviar_foto_telegram(
    token: str,
    chat_id: Union[str, int],
    caminho_foto: Union[str, Path],
    legenda: str = "",
    *,
    timeout: float = TIMEOUT_TELEGRAM_S,
    abrir: Optional[Callable[[urllib.request.Request, float], Any]] = None,
    api_base: str = API_BASE_TELEGRAM,
    excecoes: Any = None,
) -> ResultadoTelegram:
    return _enviar_arquivo_telegram(
        token,
        chat_id,
        "sendPhoto",
        "photo",
        caminho_foto,
        legenda,
        content_type_padrao="image/jpeg",
        timeout=timeout,
        abrir=abrir,
        api_base=api_base,
        excecoes=excecoes,
    )


def enviar_documento_telegram(
    token: str,
    chat_id: Union[str, int],
    caminho_documento: Union[str, Path],
    legenda: str = "",
    *,
    nome_arquivo: Optional[str] = None,
    timeout: float = TIMEOUT_TELEGRAM_S,
    abrir: Optional[Callable[[urllib.request.Request, float], Any]] = None,
    api_base: str = API_BASE_TELEGRAM,
    excecoes: Any = None,
) -> ResultadoTelegram:
    return _enviar_arquivo_telegram(
        token,
        chat_id,
        "sendDocument",
        "document",
        caminho_documento,
        legenda,
        nome_arquivo=nome_arquivo,
        timeout=timeout,
        abrir=abrir,
        api_base=api_base,
        excecoes=excecoes,
    )


def enviar_terminal(texto: str, fluxo: Optional[TextIO] = None) -> str:
    """Notifica no terminal com sanitização determinística do Airlock."""
    limpo = sanitizar_texto_airlock(texto)
    destino = fluxo if fluxo is not None else sys.stdout
    destino.write(limpo)
    if not limpo.endswith("\n"):
        destino.write("\n")
    return limpo


notificar_terminal = enviar_terminal


def _extrair_letras_recomendacao(
    recomendacao: str, opcoes_validas: Sequence[str]
) -> list[str]:
    validas = {letra.upper() for letra in opcoes_validas}
    letras = [letra for letra in _RE_OPCAO_BRACKET.findall(recomendacao) if letra in validas]
    if not letras:
        letras = [letra for letra in _RE_OPCAO_SOLTA.findall(recomendacao) if letra in validas]
    unicas: list[str] = []
    for letra in letras:
        if letra not in unicas:
            unicas.append(letra)
    return unicas


def _detectar_ambiguidade(texto: str, validas: Sequence[str]) -> bool:
    conjunto = {letra.upper() for letra in validas}
    for casou in _RE_AMBIGUIDADE.finditer(texto):
        esquerda = casou.group(1).upper()
        direita = casou.group(2).upper()
        if esquerda in conjunto and direita in conjunto and esquerda != direita:
            return True
    return False


def interpretar_resposta_decisor(
    resposta: str,
    *,
    origem: str = "humano",
    recomendacao: Optional[str] = None,
    opcoes_validas: Optional[Sequence[str]] = None,
) -> RespostaDecisor:
    """Parser anti-ambiguidade da resposta humana e pausas [D]."""
    validas = tuple(opcoes_validas) if opcoes_validas is not None else LETRAS_OPCOES
    origem_norm = (origem or "humano").strip().lower()
    bruto = "" if resposta is None else str(resposta).strip()
    if origem_norm in ("automatico", "auto", "eof", "automatico_eof", "timeout", "automatico_timeout"):
        if origem_norm in ("timeout", "automatico_timeout"):
            tipo = "PAUSA_AUTOMATICA_TIMEOUT"
            motivo = "pausa automática por timeout; distinta da pausa [D] humana"
            rotulo = "[D] automático (timeout)"
            origem_pausa = "automatico_timeout"
        else:
            tipo = "PAUSA_AUTOMATICA_EOF"
            motivo = "pausa automática por EOF; distinta da pausa [D] humana"
            rotulo = "[D] automático (EOF)"
            origem_pausa = "automatico_eof"
        return RespostaDecisor(
            valida=True,
            tipo=tipo,
            motivo=motivo,
            letra="D",
            origem_pausa=origem_pausa,
            rotulo=rotulo,
            texto_original=bruto,
        )
    if origem_norm != "humano":
        raise ValueError(f"origem de resposta inválida: {origem}")

    if not bruto:
        if recomendacao:
            letras = _extrair_letras_recomendacao(recomendacao, validas)
            ambiguo_recomendacao = _detectar_ambiguidade(recomendacao, validas)
            if ambiguo_recomendacao or len(letras) > 1:
                return RespostaDecisor(
                    valida=False,
                    tipo="AMBIGUA",
                    motivo="recomendação ambígua: Enter só aceita recomendação única",
                    texto_original=bruto,
                )
            if len(letras) == 1:
                return RespostaDecisor(
                    valida=True,
                    tipo="ESCOLHA_RECOMENDACAO_UNICA",
                    motivo="Enter aceitou a recomendação única",
                    letra=letras[0],
                    justificativa="recomendação única aceita",
                    texto_original=bruto,
                )
        return RespostaDecisor(
            valida=False,
            tipo="VAZIA",
            motivo="resposta vazia sem recomendação única",
            texto_original=bruto,
        )

    if _RE_TALVEZ.search(bruto):
        return RespostaDecisor(
            valida=False,
            tipo="INDECISA",
            motivo="resposta indecisa ('talvez'): escolha explícita é obrigatória",
            texto_original=bruto,
        )

    if _detectar_ambiguidade(bruto, validas):
        return RespostaDecisor(
            valida=False,
            tipo="AMBIGUA",
            motivo="resposta ambígua: escolha uma única opção",
            texto_original=bruto,
        )

    if _RE_PAUSA_D.match(bruto):
        return RespostaDecisor(
            valida=True,
            tipo="PAUSA_HUMANA",
            motivo="pausa [D] solicitada pelo operador humano",
            letra="D",
            origem_pausa="humano",
            rotulo="[D] humano (pausa solicitada pelo operador)",
            texto_original=bruto,
        )

    if bruto.startswith("?"):
        return RespostaDecisor(
            valida=True,
            tipo="INFORMACAO",
            motivo="consulta de inspeção/ajuda",
            rotulo="?",
            texto_original=bruto,
        )

    casou = _RE_LETRA_INICIAL.match(bruto)
    if not casou:
        return RespostaDecisor(
            valida=False,
            tipo="OPCAO_INVALIDA",
            motivo="resposta não inicia com opção reconhecida",
            texto_original=bruto,
        )
    letra = casou.group(1).upper()
    resto = casou.group(2).strip()
    if letra not in {valor.upper() for valor in validas}:
        return RespostaDecisor(
            valida=False,
            tipo="OPCAO_INVALIDA",
            motivo=f"opção não reconhecida: {letra}",
            texto_original=bruto,
        )
    if letra == "D":
        return RespostaDecisor(
            valida=True,
            tipo="PAUSA_HUMANA",
            motivo="pausa [D] solicitada pelo operador humano",
            letra="D",
            justificativa=resto,
            origem_pausa="humano",
            rotulo="[D] humano (pausa solicitada pelo operador)",
            texto_original=bruto,
        )
    if letra == "B":
        if len(resto) < 4:
            return RespostaDecisor(
                valida=False,
                tipo="JUSTIFICATIVA_AUSENTE",
                motivo="opção B exige justificativa explícita",
                letra="B",
                texto_original=bruto,
            )
        return RespostaDecisor(
            valida=True,
            tipo="ESCOLHA_COM_JUSTIFICATIVA",
            motivo="opção B aceita com justificativa",
            letra="B",
            justificativa=resto,
            texto_original=bruto,
        )
    if letra == "C":
        if len(resto) < 4:
            return RespostaDecisor(
                valida=False,
                tipo="AJUSTE_AUSENTE",
                motivo="opção C exige ajuste explícito",
                letra="C",
                texto_original=bruto,
            )
        return RespostaDecisor(
            valida=True,
            tipo="ESCOLHA_COM_AJUSTE",
            motivo="opção C aceita com ajuste explícito",
            letra="C",
            ajuste=resto,
            texto_original=bruto,
        )
    return RespostaDecisor(
        valida=True,
        tipo="ESCOLHA_UNICA",
        motivo="escolha única registrada",
        letra=letra,
        justificativa=resto,
        texto_original=bruto,
    )
