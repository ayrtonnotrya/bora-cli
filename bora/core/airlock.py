"""Sanitização determinística do Airlock e detecção fail-closed de resíduos."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Optional, Sequence, Union

from .caminhos import timestamp_iso_local

CODIGO_AIRLOCK_RESIDUAL = 2
SCHEMA_VERSION = 1

_MASCARAS = {
    "pem": "[REDACTED_PEM]",
    "jwt": "[REDACTED_JWT]",
    "aws": "[REDACTED_AWS]",
    "token": "[REDACTED_TOKEN]",
    "token_telegram": "[REDACTED_TOKEN]",
    "cnpj": "[REDACTED_CNPJ]",
    "credencial_url": "[REDACTED_CREDENCIAL]",
    "atribuicao": "[REDACTED_ATRIBUICAO]",
    "cpf": "[REDACTED_CPF]",
    "telefone": "[REDACTED_TELEFONE]",
    "email": "[REDACTED_EMAIL]",
}

_RE_PEM_BLOCO = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?"
    r"-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_RE_PEM_CABECALHO = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_RE_JWT = re.compile(
    r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}"
)
_RE_AWS = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
_RE_TOKEN = re.compile(
    r"(?<![A-Za-z0-9_-])(?:ghp_[A-Za-z0-9]{10,}|gho_[A-Za-z0-9]{10,}"
    r"|sk-[A-Za-z0-9_-]{10,}|AIza[0-9A-Za-z_-]{10,}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,})(?![A-Za-z0-9_-])"
)
_RE_TELEGRAM = re.compile(
    r"(?<![A-Za-z0-9_])(?:bot)?\d{8,10}:[A-Za-z0-9_-]{35}"
)
_RE_CNPJ_PONTUADO = re.compile(r"\b\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}\b")
_RE_CNPJ_NU = re.compile(r"(?<!\d)\d{14}(?!\d)")
_RE_CREDENCIAL_URL = re.compile(
    r"([A-Za-z][A-Za-z0-9+.-]*://)([^/\s:@]+:[^/\s@]+)@"
)

_CHAVES_SENSIVEIS = (
    "password",
    "senha",
    "secret",
    "token",
    "private_key",
    "credential",
    "api_key",
    "access_key",
    "dsn",
    "connection_string",
)
_RE_ATRIBUICAO = re.compile(
    r"(?i)(?P<chave>\b(?:"
    + "|".join(_CHAVES_SENSIVEIS)
    + r")\b)(?P<sep>\s*[:=]\s*)"
    r"(?P<valor>\"[^\"\n]*\"|'[^'\n]*'|[^\s,;\"']+)"
)
_RE_VALOR_NUMERICO = re.compile(r"^[+-]?\d+(?:[.,]\d+)?$")

_RE_CPF_PONTUADO = re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b")
_RE_TELEFONE = re.compile(
    r"(?<!\d)(?:\+?55[\s.-]?)?(?:\(\d{2}\)\s?|\d{2}[\s.-])"
    r"\d{4,5}[\s.-]\d{4}(?!\d)"
)
_RE_TELEFONE_PREFIXO = re.compile(r"(?<!\d)\+?55\d{10,11}(?!\d)")
_RE_CPF_NU = re.compile(r"(?<!\d)\d{11}(?!\d)")
_RE_EMAIL = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)

_PADROES_SENSIVEIS_ALLOWLIST = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"PRIVATE KEY"),
    re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}"),
    re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    re.compile(
        r"\b(?:ghp_[A-Za-z0-9]{10,}|sk-[A-Za-z0-9_-]{10,}"
        r"|AIza[0-9A-Za-z_-]{10,}|xox[baprs]-[A-Za-z0-9-]{10,})\b"
    ),
    re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b"),
    re.compile(r"\b\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}\b"),
    re.compile(r"(?<!\d)\d{14}(?!\d)"),
    re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    re.compile(
        r"(?<!\d)(?:\+?55[\s.-]?)?(?:\(?\d{2}\)?[\s.-]?)?9?\d{4}[\s.-]\d{4}(?!\d)"
    ),
    re.compile(r"(?<!\d)(?:\+?55)?\(?\d{2}\)?9?\d{8}(?!\d)"),
)

_AMOSTRAS_SENSIVEIS = (
    "-----BEGIN PRIVATE KEY-----",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop",
    "AKIAIOSFODNN7EXAMPLE",
    "ghp_abcdefghijklmnopqrstuvwxyz1234567890",
    "sk-abcdefghijklmnopqrstuvwx",
    "AIzaSyA1234567890abcdefghijklmnopqrstuv",
    "xoxb-1234567890-abcdefghijkl",
    "123.456.789-09",
    "12.345.678/0001-95",
    "12345678901234",
    "usuario@exemplo.com",
    "(11) 98765-4321",
    "11987654321",
)

_AMOSTRAS_GENERICAS = (
    "a",
    "teste",
    "arquivo.txt",
    "texto comum",
    "12345678901",
)

_RE_BEARER = re.compile(
    r"(?i)\b(?:bearer|basic)\s+[A-Za-z0-9._~+/-]{12,}=*"
)
_RE_CREDENCIAL_GENERICA = re.compile(
    r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token"
    r"|x-api-key|password|senha|secret|token|credential|credentials"
    r"|access[_-]?key|dsn|connection[_-]string)\s*[:=]\s*"
    r"[\"']?(?P<valor>[A-Za-z0-9._~+/-]{8,})"
)
_RE_VALOR_RESIDUAL_IGNORADO = re.compile(r"^[+-]?\d+(?:[.,]\d+)?$")
_RE_BASE64 = re.compile(
    r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{32,}={0,2}(?![A-Za-z0-9+/=])"
)
_RE_IDENT_CAMEL = re.compile(r"[A-Za-z][A-Za-z0-9]*")


@dataclass(frozen=True)
class ResultadoAllowlist:
    """Resultado da validação fail-closed da allowlist do Airlock."""

    termos: tuple[str, ...] = ()
    padroes: tuple[str, ...] = ()
    erro_critico: Optional[str] = None
    erros: tuple[str, ...] = ()

    def __iter__(self):
        yield self.termos
        yield self.padroes
        yield self.erro_critico


class DeteccaoResidual(tuple):
    """Detecção sem exposição do valor: apenas categoria e linha."""

    __slots__ = ()

    def __new__(cls, categoria: str, linha: int) -> "DeteccaoResidual":
        return super().__new__(cls, (categoria, int(linha)))

    @property
    def categoria(self) -> str:
        return self[0]

    @property
    def linha(self) -> int:
        return self[1]


class ErroAirlockResidual(RuntimeError):
    """Bloqueio fail-closed do Airlock sem eco de segredo."""

    codigo = CODIGO_AIRLOCK_RESIDUAL
    codigo_saida = CODIGO_AIRLOCK_RESIDUAL
    exit_code = CODIGO_AIRLOCK_RESIDUAL

    def __init__(self, categoria: str, arquivo: str, linha: int) -> None:
        self.categoria = categoria
        self.arquivo = arquivo
        self.linha = int(linha)
        super().__init__(
            f"credencial residual não classificada ({self.categoria}) "
            f"em {self.arquivo}:{self.linha}"
        )


class ContagemSanitizacao(int):
    """Total de máscaras com metadados acessáveis por atributo ou chave."""

    def __new__(
        cls,
        total: int,
        por_categoria: Optional[Mapping[str, int]] = None,
        excecoes_aplicadas: Sequence[str] = (),
    ) -> "ContagemSanitizacao":
        obj = super().__new__(cls, total)
        obj.total = int(total)
        obj.por_categoria = dict(por_categoria or {})
        obj.excecoes_aplicadas = tuple(excecoes_aplicadas)
        return obj

    def __getitem__(self, chave: Any) -> Any:
        if isinstance(chave, str):
            if chave == "total":
                return self.total
            if chave == "por_categoria":
                return dict(self.por_categoria)
            if chave == "excecoes_aplicadas":
                return list(self.excecoes_aplicadas)
            return self.por_categoria[chave]
        return int(self)

    def get(self, chave: str, padrao: Any = None) -> Any:
        try:
            return self[chave]
        except (KeyError, TypeError):
            return padrao

    def keys(self) -> tuple[str, ...]:
        return ("total", "por_categoria", "excecoes_aplicadas")

    def __contains__(self, chave: object) -> bool:
        return chave in self.keys()

    def __eq__(self, outro: object) -> bool:
        if isinstance(outro, int):
            return int(self) == int(outro)
        return object.__eq__(self, outro)

    __hash__ = int.__hash__


def _contem_padrao_sensivel(valor: str) -> bool:
    return any(padrao.search(valor) for padrao in _PADROES_SENSIVEIS_ALLOWLIST)


def _regex_e_ampla(padrao: str) -> bool:
    i = 0
    tamanho = len(padrao)
    while i < tamanho:
        caractere = padrao[i]
        if caractere == "\\":
            proximo = padrao[i + 1] if i + 1 < tamanho else ""
            if proximo in "dwDsSbBAZW0123456789":
                return True
            i += 2
            continue
        if caractere in "*+?[](){}|":
            return True
        if caractere == ".":
            return True
        i += 1
    return False


def _entrada_permitida(entrada: str, eh_regex: bool) -> bool:
    if not isinstance(entrada, str) or not entrada.strip():
        return False
    if _contem_padrao_sensivel(entrada):
        return False
    if not eh_regex:
        return True
    if _regex_e_ampla(entrada):
        return False
    try:
        compilado = re.compile(entrada)
    except re.error:
        return False
    if any(compilado.search(amostra) for amostra in _AMOSTRAS_SENSIVEIS):
        return False
    if any(compilado.search(amostra) for amostra in _AMOSTRAS_GENERICAS):
        return False
    return True


def _extrair_listas_allowlist(
    ignorar_termos: Any, ignorar_padroes: Any
) -> tuple[Sequence[str], Sequence[str]]:
    if ignorar_padroes is None and isinstance(ignorar_termos, str):
        return (ignorar_termos,), ()
    if ignorar_padroes is None and not isinstance(ignorar_termos, (list, tuple)):
        objeto = ignorar_termos
        if isinstance(objeto, Mapping):
            termos = objeto.get("ignorar_termos", ())
            padroes = objeto.get("ignorar_padroes", ())
            return (
                tuple(termos) if isinstance(termos, (list, tuple)) else (),
                tuple(padroes) if isinstance(padroes, (list, tuple)) else (),
            )
        if hasattr(objeto, "ignorar_termos") or hasattr(objeto, "ignorar_padroes"):
            termos = getattr(objeto, "ignorar_termos", ()) or ()
            padroes = getattr(objeto, "ignorar_padroes", ()) or ()
            return (
                tuple(termos) if isinstance(termos, (list, tuple)) else (),
                tuple(padroes) if isinstance(padroes, (list, tuple)) else (),
            )
    termos = ignorar_termos if isinstance(ignorar_termos, (list, tuple)) else ()
    padroes = ignorar_padroes if isinstance(ignorar_padroes, (list, tuple)) else ()
    return tuple(termos), tuple(padroes)


def validar_allowlist_airlock(
    ignorar_termos: Any = (),
    ignorar_padroes: Any = None,
) -> ResultadoAllowlist:
    """Validação fail-closed da allowlist do Airlock.

    Aceita listas de termos/padrões, mapeamento ou objeto com atributos
    ``ignorar_termos``/``ignorar_padroes``. Entradas que casam com padrões
    sensíveis ou regex ampla demais são rejeitadas com erro crítico.
    """
    termos_brutos, padroes_brutos = _extrair_listas_allowlist(
        ignorar_termos, ignorar_padroes
    )
    erros: list[str] = []
    termos: list[str] = []
    padroes: list[str] = []
    for entrada in termos_brutos:
        if isinstance(entrada, str) and _entrada_permitida(entrada, False):
            termos.append(entrada)
        else:
            erros.append(
                "entrada rejeitada em airlock.ignorar_termos (fail-closed)"
            )
    for entrada in padroes_brutos:
        if isinstance(entrada, str) and _entrada_permitida(entrada, True):
            padroes.append(entrada)
        else:
            erros.append(
                "entrada rejeitada em airlock.ignorar_padroes (fail-closed)"
            )
    erro_critico = "; ".join(erros) if erros else None
    return ResultadoAllowlist(
        termos=tuple(termos),
        padroes=tuple(padroes),
        erro_critico=erro_critico,
        erros=tuple(erros),
    )


def _proteger_excecoes(
    texto: str, excecoes: Any
) -> tuple[str, list[tuple[str, str]], tuple[str, ...], list[str]]:
    """Substitui ocorrências protegidas por sentinelas com espaços."""
    if excecoes is None:
        return texto, [], (), []
    validado = validar_allowlist_airlock(excecoes)
    sentinelas: list[tuple[str, str]] = []
    aplicadas: list[str] = []
    texto_atual = texto
    indice = 0

    def _sentinela() -> str:
        nonlocal indice
        token = f"__BORA_AIRLOCK_SENTINELA_{indice:04d}__"
        indice += 1
        return f" {token} "

    for termo in sorted(validado.termos, key=len, reverse=True):
        regex = re.compile(re.escape(termo))
        if not regex.search(texto_atual):
            continue
        aplicadas.append(termo)

        def _sub_termo(_match: re.Match[str], _termo: str = termo) -> str:
            marca = _sentinela()
            sentinelas.append((marca, _termo))
            return marca

        texto_atual = regex.sub(_sub_termo, texto_atual)
    for padrao in validado.padroes:
        try:
            regex = re.compile(padrao, re.MULTILINE)
        except re.error:
            continue
        if not regex.search(texto_atual):
            continue
        aplicadas.append(padrao)

        def _sub_padrao(match: re.Match[str]) -> str:
            marca = _sentinela()
            sentinelas.append((marca, match.group(0)))
            return marca

        texto_atual = regex.sub(_sub_padrao, texto_atual)
    return texto_atual, sentinelas, tuple(aplicadas), list(validado.erros)


def _substituir_atribuicao(match: re.Match[str]) -> str:
    chave = match.group("chave")
    separador = match.group("sep")
    valor = match.group("valor")
    aspas = ""
    interno = valor
    if len(valor) >= 2 and valor[0] in "\"'" and valor[-1] == valor[0]:
        aspas = valor[0]
        interno = valor[1:-1]
    if _RE_VALOR_NUMERICO.fullmatch(interno.strip()):
        return match.group(0)
    if interno.startswith("[REDACTED_"):
        return match.group(0)
    return f"{chave}{separador}{aspas}{_MASCARAS['atribuicao']}{aspas}"


def _substituir_credencial_url(match: re.Match[str]) -> str:
    return f"{match.group(1)}{_MASCARAS['credencial_url']}@"


def _padroes_mascaramento() -> tuple[tuple[str, re.Pattern[str], Any], ...]:
    return (
        ("pem", _RE_PEM_BLOCO, _MASCARAS["pem"]),
        ("pem", _RE_PEM_CABECALHO, _MASCARAS["pem"]),
        ("jwt", _RE_JWT, _MASCARAS["jwt"]),
        ("aws", _RE_AWS, _MASCARAS["aws"]),
        ("token", _RE_TOKEN, _MASCARAS["token"]),
        ("token_telegram", _RE_TELEGRAM, _MASCARAS["token_telegram"]),
        ("cnpj", _RE_CNPJ_PONTUADO, _MASCARAS["cnpj"]),
        ("cnpj", _RE_CNPJ_NU, _MASCARAS["cnpj"]),
        ("credencial_url", _RE_CREDENCIAL_URL, _substituir_credencial_url),
        ("atribuicao", _RE_ATRIBUICAO, _substituir_atribuicao),
        ("cpf", _RE_CPF_PONTUADO, _MASCARAS["cpf"]),
        ("telefone", _RE_TELEFONE, _MASCARAS["telefone"]),
        ("telefone", _RE_TELEFONE_PREFIXO, _MASCARAS["telefone"]),
        ("cpf", _RE_CPF_NU, _MASCARAS["cpf"]),
        ("email", _RE_EMAIL, _MASCARAS["email"]),
    )


def _aplicar_mascara(
    trecho: str, regex: re.Pattern[str], mascara: Any
) -> tuple[str, int]:
    contador = 0

    def _substituir(match: re.Match[str]) -> str:
        nonlocal contador
        original = match.group(0)
        substituicao = mascara(match) if callable(mascara) else mascara
        if substituicao != original:
            contador += 1
        return substituicao

    return regex.sub(_substituir, trecho), contador


def sanitizar_texto_airlock_com_contagem(
    texto: str, excecoes: Any = None
) -> tuple[str, ContagemSanitizacao]:
    """Sanitiza texto aplicando os padrões determinísticos do Airlock.

    Retorna ``(texto_sanitizado, contagem)``; ``contagem`` se comporta como
    inteiro e também expõe ``por_categoria`` e ``excecoes_aplicadas``.
    """
    original = "" if texto is None else str(texto)
    protegido, sentinelas, excecoes_aplicadas, _ = _proteger_excecoes(
        original, excecoes
    )
    por_categoria: dict[str, int] = {}
    total = 0
    for categoria, regex, mascara in _padroes_mascaramento():
        novas_partes: list[str] = []
        posicao = 0
        for inicio, fim in [
            (m.start(), m.end())
            for m in re.finditer(r" __BORA_AIRLOCK_SENTINELA_\d{4}__ ", protegido)
        ]:
            if inicio > posicao:
                trecho = protegido[posicao:inicio]
                trecho, ocorrencias = _aplicar_mascara(trecho, regex, mascara)
                if ocorrencias:
                    por_categoria[categoria] = (
                        por_categoria.get(categoria, 0) + ocorrencias
                    )
                    total += ocorrencias
                novas_partes.append(trecho)
            novas_partes.append(protegido[inicio:fim])
            posicao = fim
        if posicao < len(protegido):
            trecho = protegido[posicao:]
            trecho, ocorrencias = _aplicar_mascara(trecho, regex, mascara)
            if ocorrencias:
                por_categoria[categoria] = (
                    por_categoria.get(categoria, 0) + ocorrencias
                )
                total += ocorrencias
            novas_partes.append(trecho)
        protegido = "".join(novas_partes)

    restaurado = protegido
    for marca, valor in sentinelas:
        restaurado = restaurado.replace(marca, valor)
    contagem = ContagemSanitizacao(
        total=total,
        por_categoria=por_categoria,
        excecoes_aplicadas=excecoes_aplicadas,
    )
    return restaurado, contagem


def sanitizar_texto_airlock(texto: str, excecoes: Any = None) -> str:
    """Versão que retorna apenas o texto sanitizado."""
    sanitizado, _ = sanitizar_texto_airlock_com_contagem(texto, excecoes)
    return sanitizado


def sanitizar_texto_airlock_com_envelope(
    texto: str,
    excecoes: Any = None,
    origem: str = "bora.core.airlock:sanitizar_texto_airlock",
) -> dict[str, Any]:
    """Produz artefato de sanitização com envelope DTC-001."""
    sanitizado, contagem = sanitizar_texto_airlock_com_contagem(texto, excecoes)
    alerta = avaliar_sobre_mascaramento(texto, sanitizado)
    hash_referencia = hashlib.sha256(sanitizado.encode("utf-8")).hexdigest()
    return {
        "schema_version": SCHEMA_VERSION,
        "origem": origem,
        "hash_referencia": hash_referencia,
        "timestamp_iso_local": timestamp_iso_local(),
        "status": "ALERTA_SOBRE_MASCARAMENTO" if alerta else "SANITIZADO",
        "texto": sanitizado,
        "contagem": int(contagem),
        "por_categoria": dict(contagem.por_categoria),
        "excecoes_aplicadas": list(contagem.excecoes_aplicadas),
        "alerta_sobre_mascaramento": alerta,
    }


def avaliar_sobre_mascaramento(
    texto_original: str, texto_sanitizado: Optional[str] = None
) -> Optional[str]:
    """Alertar quando todo conteúdo útil foi substituído por máscaras."""
    if texto_sanitizado is None:
        original = ""
        sanitizado = "" if texto_original is None else str(texto_original)
        conteve_mascara = bool(re.search(r"\[REDACTED_[A-Z_]+\]", sanitizado))
    else:
        original = "" if texto_original is None else str(texto_original)
        sanitizado = "" if texto_sanitizado is None else str(texto_sanitizado)
        conteve_mascara = sanitizado != original or bool(
            re.search(r"\[REDACTED_[A-Z_]+\]", sanitizado)
        )
        if not conteve_mascara:
            return None
    conteudo_util_original = re.sub(
        r"\[REDACTED_[A-Z_]+\]", "", original
    )
    conteudo_util_sanitizado = re.sub(
        r"\[REDACTED_[A-Z_]+\]", "", sanitizado
    )
    util_original = bool(re.search(r"[A-Za-z0-9]", conteudo_util_original))
    util_restante = bool(re.search(r"[A-Za-z0-9]", conteudo_util_sanitizado))
    if conteve_mascara and not util_restante and (
        util_original or not original.strip()
    ):
        return (
            "sobre-mascaramento: todo o conteúdo útil foi substituído "
            "por [REDACTED_*]"
        )
    return None


def _parece_caminho(candidato: str) -> bool:
    if "/" not in candidato:
        return False
    segmentos = candidato.split("/")
    if not all(
        segmento and re.fullmatch(r"[A-Za-z0-9._-]+", segmento)
        for segmento in segmentos
    ):
        return False
    if not re.search(r"[a-z]", candidato):
        return False
    return (
        candidato.startswith(("/", "./", "../"))
        or candidato.count("/") >= 2
        or bool(re.search(r"\.[A-Za-z0-9]{1,8}$", candidato))
    )


def _parece_camel_case(candidato: str) -> bool:
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9]*", candidato):
        return False
    if re.fullmatch(r"(?:[A-Z][a-z0-9]+){3,}", candidato):
        return True
    return bool(re.fullmatch(r"[a-z][a-z0-9]*(?:[A-Z][a-z0-9]+){2,}", candidato))


def _e_base64_longo(candidato: str) -> bool:
    if len(candidato) < 32:
        return False
    if re.fullmatch(r"[0-9a-fA-F]+", candidato):
        return False
    if _parece_caminho(candidato):
        return False
    if _parece_camel_case(candidato):
        return False
    classes = 0
    if re.search(r"[a-z]", candidato):
        classes += 1
    if re.search(r"[A-Z]", candidato):
        classes += 1
    if re.search(r"[0-9]", candidato):
        classes += 1
    if classes < 2:
        return False
    return bool(
        re.search(r"[0-9+=]", candidato) or (classes >= 2 and len(candidato) >= 40)
    )


def detectar_dado_sensivel_nao_classificado(
    texto: str,
) -> list[DeteccaoResidual]:
    """Detecta credencial genérica e base64 longo sem falsos positivos comuns."""
    deteccoes: list[DeteccaoResidual] = []
    texto = "" if texto is None else str(texto)
    for numero_linha, linha in enumerate(texto.splitlines(), start=1):
        credencial_generica = bool(_RE_BEARER.search(linha))
        if not credencial_generica:
            for match in _RE_CREDENCIAL_GENERICA.finditer(linha):
                valor = match.group("valor")
                if _RE_VALOR_RESIDUAL_IGNORADO.fullmatch(valor):
                    continue
                if valor.startswith("[REDACTED_"):
                    continue
                credencial_generica = True
                break
        if credencial_generica:
            deteccoes.append(
                DeteccaoResidual("credencial_generica", numero_linha)
            )
        for match in _RE_BASE64.finditer(linha):
            candidato = match.group(0)
            if _e_base64_longo(candidato):
                deteccoes.append(
                    DeteccaoResidual("base64_longo", numero_linha)
                )
                break
    return deteccoes


def verificar_residual_airlock(
    texto: str, arquivo: str = "<memoria>"
) -> None:
    """Levanta ``ErroAirlockResidual`` (código 2) diante de resíduo."""
    deteccoes = detectar_dado_sensivel_nao_classificado(texto)
    if deteccoes:
        primeira = deteccoes[0]
        raise ErroAirlockResidual(primeira.categoria, arquivo, primeira.linha)
