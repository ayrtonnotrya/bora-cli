"""Runner resiliente de comandos monitorados e agentes CLI externos."""

from __future__ import annotations

import atexit
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Iterator, Mapping, Optional, Sequence, Union

from .airlock import sanitizar_texto_airlock
from .caminhos import (
    RUNTIME_DIR,
    escrever_texto_atomico,
    timestamp_iso_local,
    travar_arquivo_exclusivo,
)
from .config import ConfigProjeto, carregar_config
from .progresso import SinalDeVida

STATUS_OK = "OK"
STATUS_ERRO = "ERRO"
STATUS_ERRO_INFRA = "ERRO_INFRA"
STATUS_TIMEOUT = "TIMEOUT"
STATUS_INTERROMPIDO = "INTERROMPIDO"
STATUS_FERRAMENTA_AUSENTE = "FERRAMENTA_AUSENTE"
STATUS_AGENTE_NAO_CONFIGURADO = "AGENTE_NAO_CONFIGURADO"
STATUS_LIMITE_EXCEDIDO = "LIMITE_EXCEDIDO"

CODIGO_TIMEOUT = 124
CODIGO_INTERRUPCAO = 130

LIMITE_AVISO_PROMPT_BYTES = 100_000
LIMITE_MAX_ARG_STRLEN_BYTES = 120_000
TIMEOUT_PADRAO_S = 900.0
RETRIES_INFRA_PADRAO = 1

DELIMITADOR_DADOS_ABERTURA = "<<DADOS_NAO_CONFIAVEIS>>"
DELIMITADOR_DADOS_FECHAMENTO = "<<FIM_DADOS_NAO_CONFIAVEIS>>"
DELIMITADOR_DIRETIVA_ABERTURA = "<<<DIRETIVA_VINCULANTE>>>"
DELIMITADOR_DIRETIVA_FECHAMENTO = "<<<FIM_DIRETIVA_VINCULANTE>>>"
MARCADOR_TEMPORARIO = "[DIRETORIO_TEMPORARIO]"

_RE_VARIANTE = re.compile(r"^[A-Za-z0-9._:-]+$")
_RE_OVERRIDE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.DOTALL)
_RE_DELIMITADOR = re.compile(
    r"<{2,3}\s*(?:FIM_)?(?:DADOS_NAO_CONFIAVEIS|DIRETIVA_VINCULANTE"
    r"|DIRETIVA_OPERADOR)\s*>{2,3}",
    re.IGNORECASE,
)
_RE_INFRA_STDERR = re.compile(
    r"(?i)(sqlite_busy|database is locked|resource temporarily unavailable"
    r"|temporarily unavailable|connection reset|too many open files"
    r"|overloaded|rate[ -]?limit|\b429\b|\b502\b|\b503\b|\b504\b"
    r"|timed out|timeout)"
)
_RE_TOKENS_TELEMETRIA = re.compile(r"~(\d+)\s*tok")


class LimiteChamadasSessaoError(RuntimeError):
    """Aborta a sessão quando o teto de chamadas está ativo e foi atingido."""

    codigo = 2


@dataclass(frozen=True)
class ResultadoExecucao:
    status: str
    ok: bool = False
    returncode: Optional[int] = None
    stdout: str = ""
    stderr: str = ""
    duracao_s: float = 0.0
    comando: tuple[str, ...] = ()
    erro: Optional[str] = None
    avisos: tuple[str, ...] = ()
    tentativas: int = 1
    telemetria_path: Optional[Path] = None

    def __bool__(self) -> bool:
        return self.ok

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "ok": self.ok,
            "returncode": self.returncode,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "duracao_s": self.duracao_s,
            "comando": list(self.comando),
            "erro": self.erro,
            "avisos": list(self.avisos),
            "tentativas": self.tentativas,
            "telemetria_path": (
                str(self.telemetria_path) if self.telemetria_path is not None else None
            ),
        }

    def __getitem__(self, chave: str) -> Any:
        return self.to_dict()[chave]

    def get(self, chave: str, padrao: Any = None) -> Any:
        return self.to_dict().get(chave, padrao)

    @property
    def saida(self) -> str:
        return self.stdout

    @property
    def codigo_retorno(self) -> Optional[int]:
        return self.returncode


@dataclass(frozen=True)
class AmbienteAgente(Mapping[str, str]):
    """Ambiente isolado para execução de um agente CLI."""

    valores: Mapping[str, str]
    diretorio_xdg: Path
    sessao_dir: Optional[Path] = None
    temporario: bool = True
    agente_cli: str = ""
    credenciais_copiadas: tuple[str, ...] = field(default_factory=tuple)

    @property
    def env(self) -> Mapping[str, str]:
        return self.valores

    @property
    def xdg_data_home(self) -> Path:
        return self.diretorio_xdg

    @property
    def diretorio(self) -> Path:
        return self.diretorio_xdg

    def __getitem__(self, chave: str) -> str:
        return self.valores[chave]

    def __iter__(self) -> Iterator[str]:
        return iter(self.valores)

    def __len__(self) -> int:
        return len(self.valores)


_TEMP_LOCK = threading.RLock()
_DIRETORIOS_TEMPORARIOS: set[Path] = set()
_GRUPOS_ATIVOS: set[int] = set()
_HANDLER_LOCK = threading.Lock()
_HANDLER_INSTALADO = False
_TELEMETRIA_LOCKS_LOCK = threading.Lock()
_TELEMETRIA_LOCKS: dict[str, threading.Lock] = {}


def _registrar_temporario(caminho: Union[str, Path]) -> Path:
    destino = Path(caminho)
    with _TEMP_LOCK:
        _DIRETORIOS_TEMPORARIOS.add(destino)
    return destino


def _desregistrar_temporario(caminho: Union[str, Path]) -> None:
    destino = Path(caminho)
    with _TEMP_LOCK:
        _DIRETORIOS_TEMPORARIOS.discard(destino)


def _remover_diretorio_temporario(caminho: Union[str, Path]) -> None:
    destino = Path(caminho)
    try:
        shutil.rmtree(destino, ignore_errors=True)
    finally:
        _desregistrar_temporario(destino)


def _limpar_todos_temporarios() -> None:
    with _TEMP_LOCK:
        caminhos = tuple(_DIRETORIOS_TEMPORARIOS)
    for caminho in caminhos:
        _remover_diretorio_temporario(caminho)


atexit.register(_limpar_todos_temporarios)


def caminhos_temporarios_ativos() -> tuple[Path, ...]:
    with _TEMP_LOCK:
        return tuple(sorted(_DIRETORIOS_TEMPORARIOS, key=str))


def caminhos_excluidos_airlock() -> tuple[str, ...]:
    """Caminhos temporários que o Airlock deve excluir de qualquer egresso."""
    itens: list[str] = []
    for caminho in caminhos_temporarios_ativos():
        itens.append(str(caminho))
        try:
            resolvido = str(caminho.resolve())
        except OSError:
            resolvido = ""
        if resolvido and resolvido not in itens:
            itens.append(resolvido)
    return tuple(itens)


def _redigir_caminhos_temporarios(texto: str) -> str:
    if not texto:
        return texto
    resultado = str(texto)
    for caminho in caminhos_excluidos_airlock():
        if caminho and caminho in resultado:
            resultado = resultado.replace(caminho, MARCADOR_TEMPORARIO)
    return resultado


def sanitizar_egresso_airlock(texto: str, excecoes: Any = None) -> str:
    """Remove caminhos temporários e aplica o Airlock antes de qualquer egresso."""
    limpo = _redigir_caminhos_temporarios(texto)
    return sanitizar_texto_airlock(limpo, excecoes)


def _registrar_grupo(pid: int) -> None:
    with _TEMP_LOCK:
        _GRUPOS_ATIVOS.add(pid)


def _desregistrar_grupo(pid: int) -> None:
    with _TEMP_LOCK:
        _GRUPOS_ATIVOS.discard(pid)


def _enviar_sinal_grupo(pid: int, sinal: int) -> None:
    try:
        os.killpg(pid, sinal)
    except (ProcessLookupError, PermissionError, OSError):
        pass


def _encerrar_grupos_ativos() -> None:
    with _TEMP_LOCK:
        pids = tuple(_GRUPOS_ATIVOS)
    for pid in pids:
        _enviar_sinal_grupo(pid, signal.SIGTERM)
    if pids:
        time.sleep(0.05)
    for pid in pids:
        _enviar_sinal_grupo(pid, signal.SIGKILL)


def instalar_handler_sigterm() -> bool:
    """Instala handler idempotente de SIGTERM/SIGINT seguro fora da thread principal."""
    global _HANDLER_INSTALADO
    with _HANDLER_LOCK:
        if _HANDLER_INSTALADO:
            return False
        if threading.current_thread() is not threading.main_thread():
            return False

        def _handler(signum: int, frame: Any) -> None:
            _encerrar_grupos_ativos()
            _limpar_todos_temporarios()
            raise SystemExit(CODIGO_INTERRUPCAO)

        try:
            signal.signal(signal.SIGTERM, _handler)
            signal.signal(signal.SIGINT, _handler)
        except (ValueError, OSError):
            return False
        _HANDLER_INSTALADO = True
        return True


def _matar_grupo_processo(proc: subprocess.Popen) -> None:
    pid = proc.pid
    _enviar_sinal_grupo(pid, signal.SIGTERM)
    try:
        proc.wait(timeout=0.5)
        return
    except subprocess.TimeoutExpired:
        pass
    except Exception:
        pass
    _enviar_sinal_grupo(pid, signal.SIGKILL)
    try:
        proc.kill()
    except Exception:
        pass
    try:
        proc.wait(timeout=1.0)
    except Exception:
        pass


def _decodificar_saida(valor: Any) -> str:
    if valor is None:
        return ""
    if isinstance(valor, bytes):
        return valor.decode("utf-8", errors="replace")
    return str(valor)


def _parece_erro_infra(resultado: ResultadoExecucao) -> bool:
    if resultado.status == STATUS_FERRAMENTA_AUSENTE:
        return False
    if resultado.status == STATUS_TIMEOUT:
        return True
    if resultado.returncode in (75, 111, 124):
        return True
    if resultado.status == STATUS_ERRO_INFRA:
        return True
    return bool(_RE_INFRA_STDERR.search(resultado.stderr or ""))


def _normalizar_args(args: Any) -> tuple[str, ...]:
    if args is None:
        return ()
    if isinstance(args, str):
        return tuple(shlex.split(args))
    return tuple(str(item) for item in args)


def executar_ferramenta_opcional(
    nome: str,
    args: Union[str, Sequence[str], None] = (),
    cwd: Union[str, Path, None] = None,
    timeout: Optional[float] = 10.0,
    env: Optional[Mapping[str, str]] = None,
) -> ResultadoExecucao:
    """Executa ferramenta opcional detectada via shutil.which com shell=False."""
    if timeout is None:
        timeout = 10.0
    executavel = shutil.which(str(nome))
    argumentos = _normalizar_args(args)
    if not executavel:
        return ResultadoExecucao(
            status=STATUS_FERRAMENTA_AUSENTE,
            ok=False,
            returncode=None,
            erro=f"ferramenta ausente: {nome}",
            comando=(str(nome), *argumentos),
        )
    comando = (executavel, *argumentos)
    inicio = time.monotonic()
    try:
        proc = subprocess.run(
            list(comando),
            cwd=str(cwd) if cwd is not None else None,
            env=dict(env) if env is not None else None,
            shell=False,
            timeout=float(timeout),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        return ResultadoExecucao(
            status=STATUS_TIMEOUT,
            ok=False,
            returncode=CODIGO_TIMEOUT,
            stdout=_redigir_caminhos_temporarios(_decodificar_saida(exc.stdout)),
            stderr=_redigir_caminhos_temporarios(
                _decodificar_saida(exc.stderr) or "tempo limite excedido"
            ),
            duracao_s=time.monotonic() - inicio,
            comando=comando,
            erro="tempo limite excedido",
        )
    except FileNotFoundError:
        return ResultadoExecucao(
            status=STATUS_FERRAMENTA_AUSENTE,
            ok=False,
            returncode=None,
            erro=f"ferramenta ausente: {nome}",
            comando=comando,
        )
    except OSError as exc:
        return ResultadoExecucao(
            status=STATUS_ERRO,
            ok=False,
            returncode=None,
            erro=_redigir_caminhos_temporarios(str(exc)),
            comando=comando,
        )
    duracao = time.monotonic() - inicio
    stdout = _redigir_caminhos_temporarios(_decodificar_saida(proc.stdout))
    stderr = _redigir_caminhos_temporarios(_decodificar_saida(proc.stderr))
    status = STATUS_OK if proc.returncode == 0 else STATUS_ERRO
    return ResultadoExecucao(
        status=status,
        ok=status == STATUS_OK,
        returncode=proc.returncode,
        stdout=stdout,
        stderr=stderr,
        duracao_s=duracao,
        comando=comando,
        erro=None if status == STATUS_OK else (stderr.strip() or None),
    )


def _tokenizar_comando(comando: str) -> list[str]:
    tokens = shlex.split(comando)
    if any("&&" in token and token != "&&" for token in tokens):
        lexer = shlex.shlex(comando, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        lexer.commenters = ""
        tokens = list(lexer)
    return tokens


def dividir_cadeia_comandos(
    comando: Union[str, Sequence[str]],
) -> list[list[str]]:
    """Divide uma cadeia ``&&`` em segmentos tokenizados via shlex.split."""
    if isinstance(comando, (list, tuple)):
        tokens = [str(item) for item in comando]
    else:
        tokens = _tokenizar_comando(str(comando))
    segmentos: list[list[str]] = []
    atual: list[str] = []
    for token in tokens:
        if token == "&&":
            if atual:
                segmentos.append(atual)
            atual = []
        else:
            atual.append(token)
    if atual:
        segmentos.append(atual)
    return segmentos


def _extrair_overrides(tokens: Sequence[str]) -> tuple[dict[str, str], list[str]]:
    overrides: dict[str, str] = {}
    indice = 0
    while indice < len(tokens):
        casou = _RE_OVERRIDE.match(tokens[indice])
        if not casou:
            break
        overrides[casou.group(1)] = casou.group(2)
        indice += 1
    return overrides, list(tokens[indice:])


def _executar_segmento(
    argv: Sequence[str],
    *,
    cwd: Optional[str],
    timeout: float,
    env: Mapping[str, str],
    log_path: Optional[Path],
    intervalo_sinal_s: Optional[float],
    entrada: Optional[str],
) -> ResultadoExecucao:
    inicio = time.monotonic()
    comando = tuple(str(item) for item in argv)
    if not comando:
        return ResultadoExecucao(
            status=STATUS_ERRO,
            ok=False,
            erro="comando vazio",
            comando=comando,
        )
    try:
        proc = subprocess.Popen(
            list(comando),
            cwd=cwd,
            env=dict(env),
            shell=False,
            start_new_session=True,
            stdin=subprocess.PIPE if entrada is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except FileNotFoundError:
        return ResultadoExecucao(
            status=STATUS_FERRAMENTA_AUSENTE,
            ok=False,
            returncode=None,
            duracao_s=time.monotonic() - inicio,
            comando=tuple(
                _redigir_caminhos_temporarios(item) for item in comando
            ),
            erro=f"ferramenta ausente: {comando[0]}",
        )
    except OSError as exc:
        return ResultadoExecucao(
            status=STATUS_ERRO,
            ok=False,
            returncode=None,
            duracao_s=time.monotonic() - inicio,
            comando=tuple(
                _redigir_caminhos_temporarios(item) for item in comando
            ),
            erro=_redigir_caminhos_temporarios(str(exc)),
        )

    _registrar_grupo(proc.pid)
    sinal = SinalDeVida(caminho_log=log_path, intervalo_s=intervalo_sinal_s)
    sinal.iniciar()
    try:
        try:
            stdout, stderr = proc.communicate(input=entrada, timeout=timeout)
            duracao = time.monotonic() - inicio
            status = STATUS_OK if proc.returncode == 0 else STATUS_ERRO
            return ResultadoExecucao(
                status=status,
                ok=status == STATUS_OK,
                returncode=proc.returncode,
                stdout=_redigir_caminhos_temporarios(_decodificar_saida(stdout)),
                stderr=_redigir_caminhos_temporarios(_decodificar_saida(stderr)),
                duracao_s=duracao,
                comando=tuple(_redigir_caminhos_temporarios(item) for item in comando),
                erro=(
                    None
                    if status == STATUS_OK
                    else _redigir_caminhos_temporarios(
                        _decodificar_saida(stderr).strip()
                        or f"código {proc.returncode}"
                    )
                ),
            )
        except subprocess.TimeoutExpired as exc:
            _matar_grupo_processo(proc)
            try:
                stdout, stderr = proc.communicate(timeout=2.0)
            except Exception:
                stdout = _decodificar_saida(exc.stdout)
                stderr = _decodificar_saida(exc.stderr)
            return ResultadoExecucao(
                status=STATUS_TIMEOUT,
                ok=False,
                returncode=CODIGO_TIMEOUT,
                stdout=_redigir_caminhos_temporarios(_decodificar_saida(stdout)),
                stderr=_redigir_caminhos_temporarios(
                    _decodificar_saida(stderr) or "tempo limite excedido"
                ),
                duracao_s=time.monotonic() - inicio,
                comando=tuple(_redigir_caminhos_temporarios(item) for item in comando),
                erro="tempo limite excedido",
            )
        except KeyboardInterrupt:
            _matar_grupo_processo(proc)
            try:
                stdout, stderr = proc.communicate(timeout=2.0)
            except Exception:
                stdout, stderr = "", ""
            return ResultadoExecucao(
                status=STATUS_INTERROMPIDO,
                ok=False,
                returncode=CODIGO_INTERRUPCAO,
                stdout=_redigir_caminhos_temporarios(_decodificar_saida(stdout)),
                stderr=_redigir_caminhos_temporarios(_decodificar_saida(stderr)),
                duracao_s=time.monotonic() - inicio,
                comando=tuple(_redigir_caminhos_temporarios(item) for item in comando),
                erro="execução interrompida",
            )
    finally:
        sinal.parar()
        _desregistrar_grupo(proc.pid)


def _executar_cadeia_uma_vez(
    segmentos: Sequence[Sequence[str]],
    *,
    cwd: Optional[str],
    timeout: float,
    env: Mapping[str, str],
    log_path: Optional[Path],
    intervalo_sinal_s: Optional[float],
    entrada: Optional[str],
) -> ResultadoExecucao:
    stdout_total: list[str] = []
    stderr_total: list[str] = []
    duracao_total = 0.0
    comando_total: list[str] = []
    ultimo: Optional[ResultadoExecucao] = None
    for indice, segmento in enumerate(segmentos):
        overrides, argv = _extrair_overrides(segmento)
        if not argv:
            return ResultadoExecucao(
                status=STATUS_ERRO,
                ok=False,
                erro="segmento sem comando executável",
                comando=tuple(comando_total),
            )
        env_segmento = dict(env)
        env_segmento.update(overrides)
        resultado = _executar_segmento(
            argv,
            cwd=cwd,
            timeout=timeout,
            env=env_segmento,
            log_path=log_path,
            intervalo_sinal_s=intervalo_sinal_s,
            entrada=entrada if indice == 0 else None,
        )
        stdout_total.append(resultado.stdout)
        stderr_total.append(resultado.stderr)
        duracao_total += resultado.duracao_s
        comando_total.extend(resultado.comando)
        ultimo = resultado
        if not resultado.ok:
            return replace(
                resultado,
                stdout=_redigir_caminhos_temporarios("".join(stdout_total)),
                stderr=_redigir_caminhos_temporarios("".join(stderr_total)),
                duracao_s=duracao_total,
                comando=tuple(
                    _redigir_caminhos_temporarios(item) for item in comando_total
                ),
            )
    if ultimo is None:
        return ResultadoExecucao(
            status=STATUS_ERRO,
            ok=False,
            erro="comando vazio",
        )
    return replace(
        ultimo,
        stdout=_redigir_caminhos_temporarios("".join(stdout_total)),
        stderr=_redigir_caminhos_temporarios("".join(stderr_total)),
        duracao_s=duracao_total,
        comando=tuple(_redigir_caminhos_temporarios(item) for item in comando_total),
    )


def executar_comando_monitorado(
    comando: Union[str, Sequence[str]],
    cwd: Union[str, Path, None] = None,
    timeout: Optional[float] = None,
    env: Optional[Mapping[str, str]] = None,
    log_path: Union[str, Path, None] = None,
    *,
    intervalo_sinal_s: Optional[float] = None,
    retries_infra: int = 0,
    entrada: Optional[str] = None,
) -> ResultadoExecucao:
    """Executa comando/cadeia ``&&`` com shell=False, sessão própria e SinalDeVida."""
    if timeout is None:
        timeout = TIMEOUT_PADRAO_S
    try:
        segmentos = dividir_cadeia_comandos(comando)
    except ValueError as exc:
        return ResultadoExecucao(
            status=STATUS_ERRO,
            ok=False,
            erro=_redigir_caminhos_temporarios(f"comando inválido: {exc}"),
        )
    if not segmentos:
        return ResultadoExecucao(
            status=STATUS_ERRO,
            ok=False,
            erro="comando vazio",
        )
    instalar_handler_sigterm()
    ambiente = dict(os.environ) if env is None else dict(env)
    caminho_log = Path(log_path) if log_path is not None else None
    cwd_txt = str(cwd) if cwd is not None else None
    tentativas_max = max(1, 1 + max(0, int(retries_infra or 0)))
    ultimo: Optional[ResultadoExecucao] = None
    for tentativa in range(1, tentativas_max + 1):
        resultado = _executar_cadeia_uma_vez(
            segmentos,
            cwd=cwd_txt,
            timeout=float(timeout),
            env=ambiente,
            log_path=caminho_log,
            intervalo_sinal_s=intervalo_sinal_s,
            entrada=entrada,
        )
        resultado = replace(resultado, tentativas=tentativa)
        ultimo = resultado
        if resultado.ok or not _parece_erro_infra(resultado):
            break
        if tentativa >= tentativas_max:
            break
    assert ultimo is not None
    if ultimo.status == STATUS_ERRO and _parece_erro_infra(ultimo):
        ultimo = replace(ultimo, status=STATUS_ERRO_INFRA)
    return ultimo


def _resolver_config(
    projeto: Union[str, Path], config: Optional[Any]
) -> ConfigProjeto:
    raiz = Path(projeto)
    if isinstance(config, ConfigProjeto):
        base = config
    elif isinstance(config, (str, Path)):
        base = carregar_config(config)
    elif isinstance(config, Mapping):
        dominio = config.get("dominio", {})
        if isinstance(dominio, Mapping):
            from .config import ConfigDominio

            base = ConfigProjeto(
                dominio=ConfigDominio(
                    pack=str(dominio.get("pack", "")),
                    cerimonia=str(dominio.get("cerimonia", "enxuto")),
                    vcs=str(dominio.get("vcs", "git")),
                    permitir_scripts_pack=bool(
                        dominio.get("permitir_scripts_pack", False)
                    ),
                    agente_cli=str(dominio.get("agente_cli", "")),
                    arquivos_credencial=tuple(
                        str(item) for item in dominio.get("arquivos_credencial", ())
                    ),
                )
            )
        else:
            base = ConfigProjeto()
    elif config is None:
        caminho = raiz / ".bora.toml"
        base = carregar_config(caminho) if caminho.exists() else ConfigProjeto()
    else:
        base = ConfigProjeto()
    if base.erro_critico:
        raise ValueError(f"configuração inválida: {base.erro_critico}")
    return base


def _ler_dominio_pack(pack_toml: Path) -> dict[str, Any]:
    try:
        with pack_toml.open("rb") as arquivo:
            dados = tomllib.load(arquivo)
    except (OSError, tomllib.TOMLDecodeError):
        return {}
    if not isinstance(dados, Mapping):
        return {}
    dominio = dados.get("dominio", {})
    if not isinstance(dominio, Mapping):
        dominio = {}
    resultado = dict(dominio)
    for chave in ("agente_cli", "arquivos_credencial"):
        if chave not in resultado and chave in dados:
            resultado[chave] = dados[chave]
    return resultado


def _caminhos_pack_toml(
    projeto: Union[str, Path], cfg: ConfigProjeto
) -> list[Path]:
    raiz = Path(projeto)
    candidatos = [raiz / "pack.toml"]
    nome_pack = cfg.dominio.pack.strip()
    if nome_pack:
        candidatos.append(raiz / ".bora" / "packs" / nome_pack / "pack.toml")
        home = Path.home()
        candidatos.append(
            home / ".config" / "bora" / "packs" / nome_pack / "pack.toml"
        )
    return [caminho for caminho in candidatos if caminho.is_file()]


def _parametros_dominio(
    projeto: Union[str, Path],
    config: Optional[Any],
    arquivos_credencial: Optional[Sequence[str]],
    agente_cli: Optional[str],
) -> tuple[ConfigProjeto, tuple[str, ...], str]:
    cfg = _resolver_config(projeto, config)
    arquivos = (
        tuple(str(item) for item in arquivos_credencial)
        if arquivos_credencial is not None
        else tuple(cfg.dominio.arquivos_credencial)
    )
    agente = (
        str(agente_cli)
        if agente_cli is not None
        else str(cfg.dominio.agente_cli)
    )
    if not arquivos or not agente:
        for caminho in _caminhos_pack_toml(projeto, cfg):
            dominio = _ler_dominio_pack(caminho)
            if not arquivos and isinstance(
                dominio.get("arquivos_credencial"), (list, tuple)
            ):
                arquivos = tuple(
                    str(item) for item in dominio.get("arquivos_credencial", ())
                )
            if not agente and isinstance(dominio.get("agente_cli"), str):
                agente = dominio["agente_cli"]
            if arquivos and agente:
                break
    return cfg, arquivos, agente


def _raizes_xdg_data() -> tuple[Path, ...]:
    raizes: list[Path] = []
    valor_env = os.environ.get("XDG_DATA_HOME", "").strip()
    if valor_env:
        raizes.append(Path(os.path.expanduser(valor_env)))
    padrao = Path.home() / ".local" / "share"
    if all(
        os.path.normpath(os.path.abspath(str(item)))
        != os.path.normpath(os.path.abspath(str(padrao)))
        for item in raizes
    ):
        raizes.append(padrao)
    return tuple(raizes)


def _caminho_absoluto_norm(path: Union[str, Path]) -> Path:
    return Path(os.path.normpath(os.path.abspath(os.path.expanduser(str(path)))))


def _relativo_sob_raiz(caminho: Path, raiz: Path) -> Optional[Path]:
    try:
        rel = caminho.relative_to(raiz)
    except ValueError:
        return None
    if not rel.parts:
        return None
    return rel


def _resolver_credencial(
    projeto: Path, rel: str
) -> tuple[Optional[Path], Path]:
    bruto = str(rel).strip()
    raizes = _raizes_xdg_data()
    for prefixo in ("$XDG_DATA_HOME/", "${XDG_DATA_HOME}/"):
        if bruto.startswith(prefixo):
            resto = bruto[len(prefixo):]
            partes_resto = [
                parte
                for parte in Path(resto).parts
                if parte not in ("", ".", "/")
            ]
            if not partes_resto or ".." in partes_resto:
                rel_dest = Path(Path(resto).name or "credencial")
            else:
                rel_dest = Path(*partes_resto)
            resto_seguro = Path(*partes_resto) if partes_resto and ".." not in partes_resto else Path(Path(resto).name)
            for raiz in raizes:
                candidato = raiz / resto_seguro
                if candidato.is_file():
                    return candidato, rel_dest
            return None, rel_dest
    expandido = _caminho_absoluto_norm(bruto)
    if Path(os.path.expanduser(bruto)).is_absolute():
        if not expandido.is_file():
            return None, Path(expandido.name)
        for raiz in raizes:
            raiz_norm = _caminho_absoluto_norm(raiz)
            rel_sob = _relativo_sob_raiz(expandido, raiz_norm)
            if rel_sob is not None:
                return expandido, rel_sob
        return expandido, Path(expandido.name)
    rel_path = Path(bruto)
    partes = [parte for parte in rel_path.parts if parte not in ("", ".")]
    if any(parte == ".." for parte in partes):
        return None, Path(rel_path.name)
    rel_dest = Path(*partes) if partes else Path(rel_path.name)
    if len(partes) >= 3 and partes[:2] == [".local", "share"]:
        resto = Path(*partes[2:])
        for raiz in raizes:
            candidato = raiz / resto
            if candidato.is_file():
                return candidato, resto
        candidato_home = Path.home() / Path(*partes)
        if candidato_home.is_file():
            return candidato_home, resto
    candidatos = [
        Path(projeto) / rel_path,
        Path.home() / rel_path,
        Path.home() / ".config" / rel_path,
        *(raiz / rel_path for raiz in raizes),
    ]
    for candidato in candidatos:
        if candidato.is_file():
            return candidato, rel_dest
    return None, rel_dest


def _localizar_credencial(
    projeto: Path, rel: str
) -> Optional[Path]:
    origem, _destino = _resolver_credencial(projeto, rel)
    return origem


def _copiar_credenciais(
    base: Path,
    projeto: Path,
    arquivos: Sequence[str],
) -> tuple[str, ...]:
    copiadas: list[str] = []
    for rel in arquivos:
        origem, rel_dest = _resolver_credencial(projeto, str(rel))
        if origem is None:
            continue
        destino = base / rel_dest
        destino.parent.mkdir(parents=True, exist_ok=True)
        for pai in [destino.parent, *destino.parent.parents]:
            if pai == base or base in pai.parents:
                try:
                    os.chmod(pai, 0o700)
                except OSError:
                    pass
        shutil.copyfile(origem, destino)
        os.chmod(destino, 0o600)
        copiadas.append(rel_dest.as_posix())
    return tuple(copiadas)


@contextmanager
def ambiente_agente(
    projeto: Optional[Union[str, Path]] = None,
    config: Optional[Any] = None,
    *,
    sessao_dir: Optional[Union[str, Path]] = None,
    arquivos_credencial: Optional[Sequence[str]] = None,
    agente_cli: Optional[str] = None,
    base_env: Optional[Mapping[str, str]] = None,
) -> Iterator[AmbienteAgente]:
    """Isola XDG_DATA_HOME em diretório 0o700 e copia credenciais declaradas."""
    instalar_handler_sigterm()
    raiz = Path(projeto) if projeto is not None else Path.cwd()
    cfg, arquivos, agente = _parametros_dominio(
        raiz, config, arquivos_credencial, agente_cli
    )
    temporario = sessao_dir is None
    if temporario:
        base = Path(tempfile.mkdtemp(prefix="bora-xdg-"))
        os.chmod(base, 0o700)
        _registrar_temporario(base)
    else:
        base = Path(sessao_dir)
        base.mkdir(parents=True, exist_ok=True)
        os.chmod(base, 0o700)
    try:
        copiadas = _copiar_credenciais(base, raiz, arquivos)
        env = dict(os.environ if base_env is None else base_env)
        env["XDG_DATA_HOME"] = str(base)
        yield AmbienteAgente(
            valores=env,
            diretorio_xdg=base,
            sessao_dir=Path(sessao_dir) if sessao_dir is not None else None,
            temporario=temporario,
            agente_cli=agente,
            credenciais_copiadas=copiadas,
        )
    finally:
        if temporario:
            _remover_diretorio_temporario(base)


@contextmanager
def _diretorio_auxiliar(prefixo: str = "bora-prompt-") -> Iterator[Path]:
    base = Path(tempfile.mkdtemp(prefix=prefixo))
    os.chmod(base, 0o700)
    _registrar_temporario(base)
    try:
        yield base
    finally:
        _remover_diretorio_temporario(base)


def _neutralizar_delimitadores(texto: str) -> str:
    return _RE_DELIMITADOR.sub("[DELIMITADOR_NEUTRALIZADO]", texto)


def cercar_dados_nao_confiaveis(texto: str) -> str:
    """Cerca dados externos neutralizando delimitadores de fechamento."""
    conteudo = _neutralizar_delimitadores(str(texto))
    return (
        f"{DELIMITADOR_DADOS_ABERTURA}\n"
        f"{conteudo}\n"
        f"{DELIMITADOR_DADOS_FECHAMENTO}"
    )


def cercar_diretiva_operador(texto: str) -> str:
    """Cerca diretriz do operador neutralizando delimitadores de fechamento."""
    conteudo = _neutralizar_delimitadores(str(texto))
    return (
        f"{DELIMITADOR_DIRETIVA_ABERTURA}\n"
        f"{conteudo}\n"
        f"{DELIMITADOR_DIRETIVA_FECHAMENTO}"
    )


def formatar_files_flags(
    anexos: Sequence[Union[str, Path]], flag: str = "--file"
) -> str:
    """Formata anexos como flags com shlex.quote para composição segura."""
    partes: list[str] = []
    for anexo in anexos:
        partes.append(f"{shlex.quote(str(flag))} {shlex.quote(str(anexo))}")
    return " ".join(partes)


def _validar_variante(variant: Optional[str]) -> Optional[str]:
    if variant is None:
        return None
    valor = str(variant)
    if valor == "":
        return None
    if not _RE_VARIANTE.fullmatch(valor):
        raise ValueError("variant inválido para {variant_flag}")
    return valor


def _tokens_template(template: Union[str, Sequence[str]]) -> list[str]:
    if isinstance(template, str):
        return list(shlex.split(template))
    return [str(item) for item in template]


def _template_tem_placeholder(
    template: Union[str, Sequence[str]], placeholder: str
) -> bool:
    if isinstance(template, str):
        return placeholder in template
    return any(placeholder in str(item) for item in template)


def _construir_argv(
    template: Union[str, Sequence[str]],
    *,
    prompt_text: str,
    arquivo_prompt: Optional[Path],
    projeto: str,
    model: str,
    slug: str,
    variant: Optional[str],
    anexos: Sequence[Union[str, Path]],
    flag_anexo: str,
    flag_variant: str,
    usar_envelope: bool,
    mensagem_envelope: str,
) -> list[str]:
    caminho_prompt = str(arquivo_prompt) if arquivo_prompt is not None else ""
    texto_prompt = mensagem_envelope if usar_envelope else prompt_text
    if isinstance(template, str):
        mapa = {
            "{model}": shlex.quote(str(model)),
            "{prompt_file}": shlex.quote(caminho_prompt),
            "{projeto}": shlex.quote(str(projeto)),
            "{slug}": shlex.quote(str(slug)),
            "{variant_flag}": (
                f"{shlex.quote(flag_variant)} {shlex.quote(variant)}"
                if variant
                else ""
            ),
            "{files_flags}": formatar_files_flags(anexos, flag_anexo),
            "{prompt}": shlex.quote(texto_prompt),
        }
        expandido = template
        for chave, valor in mapa.items():
            expandido = expandido.replace(chave, valor)
        argv = shlex.split(expandido)
    else:
        argv = []
        for token in _tokens_template(template):
            if token == "{files_flags}":
                for anexo in anexos:
                    argv.extend([str(flag_anexo), str(anexo)])
            elif token == "{variant_flag}":
                if variant:
                    argv.extend([str(flag_variant), variant])
            elif token == "{prompt}":
                argv.append(texto_prompt)
            else:
                substituido = token
                substituido = substituido.replace("{model}", str(model))
                substituido = substituido.replace("{prompt_file}", caminho_prompt)
                substituido = substituido.replace("{projeto}", str(projeto))
                substituido = substituido.replace("{slug}", str(slug))
                argv.append(substituido)
    tem_prompt = _template_tem_placeholder(template, "{prompt}")
    tem_prompt_file = _template_tem_placeholder(template, "{prompt_file}")
    if prompt_text and not tem_prompt and not tem_prompt_file:
        argv.append(texto_prompt)
    return argv


def _preparar_execucao_agente(
    template: Union[str, Sequence[str]],
    *,
    prompt: str,
    prompt_file: Optional[Union[str, Path]],
    projeto: str,
    model: str,
    slug: str,
    variant: Optional[str],
    anexos: Sequence[Union[str, Path]],
    flag_anexo: str,
    flag_variant: str,
    aux: Path,
) -> tuple[list[str], tuple[str, ...], bool]:
    avisos: list[str] = []
    prompt_text = str(prompt or "")
    arquivo_prompt = Path(prompt_file) if prompt_file is not None else None
    if arquivo_prompt is not None and not prompt_text and arquivo_prompt.is_file():
        prompt_text = arquivo_prompt.read_text(encoding="utf-8", errors="replace")
    prompt_bytes = len(prompt_text.encode("utf-8"))
    if prompt_bytes > LIMITE_AVISO_PROMPT_BYTES:
        avisos.append(
            f"[AVISO] prompt com {prompt_bytes} bytes excede "
            f"{LIMITE_AVISO_PROMPT_BYTES} bytes"
        )
    usar_envelope = prompt_bytes > LIMITE_MAX_ARG_STRLEN_BYTES
    tem_prompt_file = _template_tem_placeholder(template, "{prompt_file}")
    tem_prompt = _template_tem_placeholder(template, "{prompt}")
    if arquivo_prompt is None and (usar_envelope or tem_prompt_file):
        destino = aux / "prompt.md"
        conteudo = prompt_text
        if usar_envelope:
            conteudo = (
                "# PROMPT-ENVELOPE\n\n"
                "Leia integralmente este arquivo antes de responder.\n\n"
                + prompt_text
            )
        destino.write_text(conteudo, encoding="utf-8")
        os.chmod(destino, 0o600)
        arquivo_prompt = destino
    elif usar_envelope and arquivo_prompt is None:
        destino = aux / "prompt-envelope.md"
        destino.write_text(prompt_text, encoding="utf-8")
        os.chmod(destino, 0o600)
        arquivo_prompt = destino
    mensagem_envelope = (
        f"Leia o prompt completo no arquivo {arquivo_prompt} e siga as instruções."
        if arquivo_prompt is not None
        else "Consulte o prompt-envelope em anexo e siga as instruções."
    )
    argv = _construir_argv(
        template,
        prompt_text=prompt_text,
        arquivo_prompt=arquivo_prompt,
        projeto=projeto,
        model=model,
        slug=slug,
        variant=variant,
        anexos=anexos,
        flag_anexo=flag_anexo,
        flag_variant=flag_variant,
        usar_envelope=usar_envelope,
        mensagem_envelope=mensagem_envelope,
    )
    tamanho = sum(len(item.encode("utf-8")) + 1 for item in argv)
    if tamanho > LIMITE_MAX_ARG_STRLEN_BYTES and not usar_envelope:
        usar_envelope = True
        if arquivo_prompt is None:
            destino = aux / "prompt-envelope.md"
            conteudo = (
                "# PROMPT-ENVELOPE\n\n"
                "Leia integralmente este arquivo antes de responder.\n\n"
                + prompt_text
            )
            destino.write_text(conteudo, encoding="utf-8")
            os.chmod(destino, 0o600)
            arquivo_prompt = destino
        mensagem_envelope = (
            f"Leia o prompt completo no arquivo {arquivo_prompt} e siga as instruções."
        )
        avisos.append(
            f"[AVISO] fallback para prompt-envelope acima de "
            f"{LIMITE_MAX_ARG_STRLEN_BYTES} bytes"
        )
        argv = _construir_argv(
            template,
            prompt_text=prompt_text,
            arquivo_prompt=arquivo_prompt,
            projeto=projeto,
            model=model,
            slug=slug,
            variant=variant,
            anexos=anexos,
            flag_anexo=flag_anexo,
            flag_variant=flag_variant,
            usar_envelope=usar_envelope,
            mensagem_envelope=mensagem_envelope,
        )
        tamanho = sum(len(item.encode("utf-8")) + 1 for item in argv)
        if tamanho > LIMITE_MAX_ARG_STRLEN_BYTES:
            avisos.append(
                f"[AVISO] linha de comando permanece acima de "
                f"{LIMITE_MAX_ARG_STRLEN_BYTES} bytes após envelope"
            )
    if usar_envelope and not any(
        "prompt-envelope" in aviso or "fallback para prompt-envelope" in aviso
        for aviso in avisos
    ):
        avisos.append(
            f"[AVISO] fallback para prompt-envelope acima de "
            f"{LIMITE_MAX_ARG_STRLEN_BYTES} bytes"
        )
    return argv, tuple(avisos), usar_envelope


def caminho_telemetria(
    projeto: Union[str, Path], ciclo: Union[int, str]
) -> Path:
    nome = f"{ciclo:02d}" if isinstance(ciclo, int) else str(ciclo)
    return Path(projeto) / RUNTIME_DIR / f"telemetria-ciclo-{nome}.md"


def _lock_thread_telemetria(caminho: Path) -> threading.Lock:
    chave = str(caminho)
    with _TELEMETRIA_LOCKS_LOCK:
        lock = _TELEMETRIA_LOCKS.get(chave)
        if lock is None:
            lock = threading.Lock()
            _TELEMETRIA_LOCKS[chave] = lock
        return lock


def _sanitizar_celula(texto: Any) -> str:
    limpo = _redigir_caminhos_temporarios(str(texto if texto is not None else ""))
    limpo = sanitizar_texto_airlock(limpo)
    return limpo.replace("|", "/").replace("\r", " ").replace("\n", " ").strip()


def _cabecalho_telemetria(ciclo: str) -> str:
    return (
        f"# TELEMETRIA — CICLO {ciclo}\n\n"
        "- **CUSTO_MEDIO_POR_ETAPA:** ~0 tok (0 etapas concluídas)\n"
        "- **TOTAL_CHAMADAS:** 0\n\n"
        "| Timestamp | Agente | Modelo | Duracao_s | Custo | Tentativas | "
        "Resultado | Etapa | Volta | Observacao |\n"
        "|---|---|---|---|---|---|---|---|---|---|\n"
    )


def _ler_linhas_telemetria(texto: str) -> list[list[str]]:
    linhas: list[list[str]] = []
    for bruta in texto.splitlines():
        linha = bruta.strip()
        if not linha.startswith("|"):
            continue
        celulas = [celula.strip() for celula in linha.strip("|").split("|")]
        if not celulas or celulas[0] in ("Timestamp", "---"):
            continue
        if all(set(celula) <= {"-", ":", " "} for celula in celulas):
            continue
        if len(celulas) < 9:
            continue
        if len(celulas) < 10:
            celulas.append("")
        linhas.append(celulas[:10])
    return linhas


def _renderizar_telemetria(
    ciclo: str, linhas: Sequence[Sequence[str]]
) -> str:
    tokens_concluidos: list[int] = []
    for linha in linhas:
        resultado = linha[6] if len(linha) > 6 else ""
        etapa = linha[7] if len(linha) > 7 else ""
        custo = linha[4] if len(linha) > 4 else ""
        if resultado == STATUS_OK and etapa:
            casou = _RE_TOKENS_TELEMETRIA.search(custo)
            if casou:
                tokens_concluidos.append(int(casou.group(1)))
    media = (
        round(sum(tokens_concluidos) / len(tokens_concluidos))
        if tokens_concluidos
        else 0
    )
    conteudo = [
        f"# TELEMETRIA — CICLO {ciclo}",
        "",
        f"- **CUSTO_MEDIO_POR_ETAPA:** ~{media} tok "
        f"({len(tokens_concluidos)} etapas concluídas)",
        f"- **TOTAL_CHAMADAS:** {len(linhas)}",
        "",
        "| Timestamp | Agente | Modelo | Duracao_s | Custo | Tentativas | "
        "Resultado | Etapa | Volta | Observacao |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for linha in linhas:
        conteudo.append("| " + " | ".join(str(celula) for celula in linha) + " |")
    return "\n".join(conteudo) + "\n"


def contar_chamadas_telemetria(caminho: Union[str, Path]) -> int:
    destino = Path(caminho)
    if not destino.exists():
        return 0
    try:
        texto = destino.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return 0
    return len(_ler_linhas_telemetria(texto))


def custo_medio_por_etapa(caminho: Union[str, Path]) -> float:
    destino = Path(caminho)
    if not destino.exists():
        return 0.0
    try:
        texto = destino.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return 0.0
    linhas = _ler_linhas_telemetria(texto)
    tokens: list[int] = []
    for linha in linhas:
        if len(linha) >= 10 and linha[6] == STATUS_OK and linha[7]:
            casou = _RE_TOKENS_TELEMETRIA.search(linha[4])
            if casou:
                tokens.append(int(casou.group(1)))
    if not tokens:
        return 0.0
    return sum(tokens) / len(tokens)


def resumo_custo_medio_por_etapa(caminho: Union[str, Path]) -> str:
    return f"~{round(custo_medio_por_etapa(caminho))} tok"


def registrar_telemetria(
    caminho: Union[str, Path],
    *,
    etapa: str = "",
    volta: Union[int, str] = "",
    resultado: str = STATUS_OK,
    agente: str = "",
    modelo: str = "",
    duracao_s: float = 0.0,
    bytes_saida: int = 0,
    tokens: Optional[int] = None,
    tentativas: int = 1,
    observacao: str = "",
    timestamp: Optional[str] = None,
    ciclo: Optional[Union[int, str]] = None,
) -> Path:
    """Grava telemetria em tabela Markdown sob trava exclusiva + lock de thread."""
    destino = Path(caminho)
    if ciclo is None:
        casou = re.search(r"ciclo-([0-9]+)", destino.name)
        ciclo_txt = casou.group(1) if casou else "01"
    else:
        ciclo_txt = f"{ciclo:02d}" if isinstance(ciclo, int) else str(ciclo)
    carimbo = timestamp or timestamp_iso_local()
    estimativa = (
        int(tokens)
        if tokens is not None
        else max(0, int(bytes_saida) // 4)
    )
    custo = f"{int(bytes_saida)} B (~{estimativa} tok)"
    linha = [
        _sanitizar_celula(carimbo),
        _sanitizar_celula(agente),
        _sanitizar_celula(modelo),
        _sanitizar_celula(f"{float(duracao_s):.2f}"),
        _sanitizar_celula(custo),
        _sanitizar_celula(str(int(tentativas))),
        _sanitizar_celula(resultado),
        _sanitizar_celula(etapa),
        _sanitizar_celula(str(volta)),
        _sanitizar_celula(observacao),
    ]
    lock_path = Path(str(destino) + ".lock")
    lock_thread = _lock_thread_telemetria(destino)
    with lock_thread:
        with travar_arquivo_exclusivo(lock_path, bloquear=True):
            linhas: list[list[str]] = []
            if destino.exists():
                try:
                    texto = destino.read_text(encoding="utf-8", errors="replace")
                    linhas = _ler_linhas_telemetria(texto)
                except OSError:
                    linhas = []
            linhas.append(linha)
            conteudo = _renderizar_telemetria(ciclo_txt, linhas)
            escrever_texto_atomico(destino, conteudo)
    return destino


gravar_telemetria = registrar_telemetria


def _obter_limites(
    cfg: ConfigProjeto,
    limites: Optional[Any],
    max_chamadas_sessao: Optional[int],
    abortar_no_limite: Optional[bool],
) -> tuple[int, bool]:
    origem = limites if limites is not None else cfg.limites
    if isinstance(origem, Mapping):
        maximo = int(origem.get("max_chamadas_sessao", cfg.limites.max_chamadas_sessao))
        abortar = bool(origem.get("abortar_no_limite", cfg.limites.abortar_no_limite))
    else:
        maximo = int(getattr(origem, "max_chamadas_sessao", cfg.limites.max_chamadas_sessao))
        abortar = bool(
            getattr(origem, "abortar_no_limite", cfg.limites.abortar_no_limite)
        )
    if max_chamadas_sessao is not None:
        maximo = int(max_chamadas_sessao)
    if abortar_no_limite is not None:
        abortar = bool(abortar_no_limite)
    return maximo, abortar


def _obter_timeout_padrao(cfg: ConfigProjeto, limites: Optional[Any]) -> float:
    origem = limites if limites is not None else cfg.limites
    if isinstance(origem, Mapping):
        valor = origem.get("timeout_padrao_s", cfg.limites.timeout_padrao_s)
    else:
        valor = getattr(origem, "timeout_padrao_s", cfg.limites.timeout_padrao_s)
    try:
        return float(valor)
    except (TypeError, ValueError):
        return TIMEOUT_PADRAO_S


def executar_agente_cli(
    agente_cli: Optional[Union[str, Sequence[str]]] = None,
    prompt: str = "",
    projeto: Union[str, Path] = ".",
    *,
    config: Optional[Any] = None,
    template: Optional[Union[str, Sequence[str]]] = None,
    prompt_file: Optional[Union[str, Path]] = None,
    model: str = "",
    slug: str = "",
    variant: Optional[str] = None,
    anexos: Sequence[Union[str, Path]] = (),
    files: Optional[Sequence[Union[str, Path]]] = None,
    flag_anexo: str = "--file",
    flag_variant: str = "--variant",
    cwd: Optional[Union[str, Path]] = None,
    timeout: Optional[float] = None,
    limites: Optional[Any] = None,
    sessao_dir: Optional[Union[str, Path]] = None,
    log_path: Optional[Union[str, Path]] = None,
    telemetria_path: Optional[Union[str, Path]] = None,
    gravar_telemetria: bool = True,
    ciclo: Union[int, str] = "01",
    etapa: str = "",
    volta: Union[int, str] = 1,
    retries_infra: int = RETRIES_INFRA_PADRAO,
    max_chamadas_sessao: Optional[int] = None,
    abortar_no_limite: Optional[bool] = None,
    env: Optional[Mapping[str, str]] = None,
    **_ignorados: Any,
) -> ResultadoExecucao:
    """Executa agente CLI externo com placeholders, envelope e telemetria."""
    cfg = _resolver_config(projeto, config)
    variante = _validar_variante(variant)
    lista_anexos = tuple(anexos or ()) if files is None else tuple(files)
    if anexos is None and isinstance(_ignorados.get("arquivos"), (list, tuple)):
        lista_anexos = tuple(_ignorados["arquivos"])
    cmd_template: Optional[Union[str, Sequence[str]]] = None
    if template is not None:
        cmd_template = template
    elif isinstance(
        _ignorados.get("comando", _ignorados.get("template_cmd", _ignorados.get("comando_template"))),
        (str, list, tuple),
    ):
        cmd_template = _ignorados.get(
            "comando",
            _ignorados.get("template_cmd", _ignorados.get("comando_template")),
        )
    elif agente_cli is not None and not (
        isinstance(agente_cli, str) and not agente_cli.strip()
    ):
        cmd_template = agente_cli
    else:
        cmd_template = cfg.dominio.agente_cli or None
    if not cmd_template:
        _, _, agente_pack = _parametros_dominio(projeto, cfg, None, None)
        cmd_template = agente_pack or None
    if not cmd_template:
        return ResultadoExecucao(
            status=STATUS_AGENTE_NAO_CONFIGURADO,
            ok=False,
            erro="agente_cli não declarado em [dominio]",
        )
    maximo, abortar = _obter_limites(
        cfg, limites, max_chamadas_sessao, abortar_no_limite
    )
    if timeout is None:
        timeout = _obter_timeout_padrao(cfg, limites)
    tpath = (
        Path(telemetria_path)
        if telemetria_path is not None
        else caminho_telemetria(projeto, ciclo)
    )
    avisos_limite: list[str] = []
    if maximo > 0:
        chamadas_previas = (
            contar_chamadas_telemetria(tpath) if gravar_telemetria else 0
        )
        if chamadas_previas >= maximo:
            mensagem = (
                f"[AVISO DE LIMITE] teto de {maximo} chamadas da sessão "
                f"atingido ({chamadas_previas} já registradas)"
            )
            if abortar:
                if gravar_telemetria:
                    registrar_telemetria(
                        tpath,
                        etapa=etapa,
                        volta=volta,
                        resultado=STATUS_LIMITE_EXCEDIDO,
                        agente="",
                        modelo=model,
                        bytes_saida=0,
                        tokens=0,
                        tentativas=0,
                        observacao=mensagem,
                        ciclo=ciclo,
                    )
                raise LimiteChamadasSessaoError(mensagem)
            avisos_limite.append(mensagem)
            try:
                sys.stderr.write(mensagem + "\n")
                sys.stderr.flush()
            except (OSError, ValueError):
                pass
    agente_texto = (
        cmd_template
        if isinstance(cmd_template, str)
        else " ".join(str(item) for item in cmd_template)
    )
    with _diretorio_auxiliar("bora-prompt-") as aux:
        with ambiente_agente(
            projeto,
            cfg,
            sessao_dir=sessao_dir,
            agente_cli=agente_texto,
            base_env=env,
        ) as ambiente:
            argv, avisos_prompt, _ = _preparar_execucao_agente(
                cmd_template,
                prompt=prompt,
                prompt_file=prompt_file,
                projeto=str(Path(projeto)),
                model=str(model),
                slug=str(slug),
                variant=variante,
                anexos=lista_anexos,
                flag_anexo=flag_anexo,
                flag_variant=flag_variant,
                aux=aux,
            )
            resultado = executar_comando_monitorado(
                argv,
                cwd=cwd if cwd is not None else projeto,
                timeout=timeout,
                env=dict(ambiente),
                log_path=log_path,
                retries_infra=retries_infra,
            )
            avisos = (
                tuple(avisos_limite) + tuple(avisos_prompt) + tuple(resultado.avisos)
            )
            resultado = replace(resultado, avisos=avisos)
            if gravar_telemetria:
                bytes_saida = len(resultado.stdout.encode("utf-8")) + len(
                    resultado.stderr.encode("utf-8")
                )
                tokens = bytes_saida // 4
                agente_nome = (
                    Path(argv[0]).name if argv and argv[0] else ""
                )
                registrar_telemetria(
                    tpath,
                    etapa=etapa,
                    volta=volta,
                    resultado=resultado.status,
                    agente=agente_nome,
                    modelo=model,
                    duracao_s=resultado.duracao_s,
                    bytes_saida=bytes_saida,
                    tokens=tokens,
                    tentativas=resultado.tentativas,
                    observacao="; ".join(avisos),
                    ciclo=ciclo,
                )
                resultado = replace(resultado, telemetria_path=tpath)
    return resultado
