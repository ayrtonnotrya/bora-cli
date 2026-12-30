"""Interface de linha de comando do bora-cli."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Optional, Sequence

from . import __version__
from .core import auditar as mod_auditar
from .core import conceber as mod_conceber
from .core import consolidar as mod_consolidar
from .core import deliberar as mod_deliberar
from .core import doctor as mod_doctor
from .core import eval_pack as mod_eval_pack
from .core import executar as mod_executar
from .core import fechar as mod_fechar
from .core import init_projeto as mod_init
from .core import normatizar as mod_normatizar
from .core import packs as mod_packs
from .core import perfil_decisor as mod_perfil
from .core import planejar as mod_planejar
from .core import rastrear as mod_rastrear
from .core import status as mod_status
from .core import validar as mod_validar
from .core import visual as mod_visual
from .core.airlock import ErroAirlockResidual, sanitizar_texto_airlock
from .core.caminhos import CODIGO_TRAVA_CONCORRENTE, ArquivoJaTravadoError
from .core.config import carregar_config
from .core.diretriz import ESCOPOS_VALIDOS, usar_modo_escopo
from .core.runner import CODIGO_INTERRUPCAO, instalar_handler_sigterm

TIMEOUT_GIT_VERSAO_S = 5
CERIMONIAS = ("rapido", "enxuto", "completo")


class _ErroUsoBora(ValueError):
    pass


class ParserBora(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        self.print_usage(sys.stderr)
        sys.stderr.write(f"{self.prog}: erro: {message}\n")
        raise _ErroUsoBora(message)


def _commit_hash_curto() -> str:
    try:
        resultado = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            capture_output=True,
            text=True,
            timeout=TIMEOUT_GIT_VERSAO_S,
            check=False,
            shell=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    if resultado.returncode != 0:
        return ""
    linhas = resultado.stdout.strip().splitlines()
    return linhas[0].strip() if linhas else ""


def versao_formatada() -> str:
    sufixo = _commit_hash_curto()
    return f"bora {__version__}" + (f" ({sufixo})" if sufixo else "")


def _adicionar_flags_comuns(parser: argparse.ArgumentParser) -> None:
    existentes = parser._option_string_actions
    if "--escopo-diretriz" not in existentes:
        parser.add_argument(
            "--escopo-diretriz",
            choices=list(ESCOPOS_VALIDOS),
            default="estrito",
        )
    if "--desbloquear-petrea" not in existentes:
        parser.add_argument(
            "--desbloquear-petrea", action="append", default=[]
        )
    if "--motivo" not in existentes:
        parser.add_argument("--motivo", default=None)
    if "--cerimonia" not in existentes:
        parser.add_argument(
            "--cerimonia", choices=list(CERIMONIAS), default=None
        )


def _adicionar_subcomando(
    sub: Any,
    nome: str,
    descricao: str,
    parent: Optional[argparse.ArgumentParser] = None,
) -> argparse.ArgumentParser:
    if parent is None:
        parser = sub.add_parser(nome, help=descricao)
    else:
        parser = sub.add_parser(
            nome, parents=[parent], add_help=False, help=descricao
        )
    _adicionar_flags_comuns(parser)
    return parser


def _adicionar_conceber(sub: Any) -> argparse.ArgumentParser:
    parser = sub.add_parser(
        "conceber", help="Fase 0: concepção interativa e linter de diretriz"
    )
    parser.add_argument("--retomar", action="store_true")
    parser.add_argument("--insumo", action="append", default=[])
    parser.add_argument("--session", "--sessao-dir", dest="sessao_dir", default=None)
    parser.add_argument("--file", dest="arquivos", action="append", default=[])
    parser.add_argument("--estrito", action="store_true")
    parser.add_argument("--model", default="")
    parser.add_argument("--pedido", nargs="?", default=None)
    parser.add_argument("--projeto", default=None)
    _adicionar_flags_comuns(parser)
    return parser


def _adicionar_pack(sub: Any) -> argparse.ArgumentParser:
    parser = sub.add_parser("pack", help="Listar e validar pacotes de domínio")
    nested = parser.add_subparsers(
        dest="pack_acao", required=True, parser_class=ParserBora
    )
    listar = nested.add_parser("listar", help="Lista packs disponíveis")
    listar.add_argument("--projeto", default=".")
    _adicionar_flags_comuns(listar)
    validar = nested.add_parser("validar", help="Valida um pack por nome")
    validar.add_argument("nome")
    validar.add_argument("--projeto", default=".")
    _adicionar_flags_comuns(validar)
    return parser


def _adicionar_eval(sub: Any) -> argparse.ArgumentParser:
    parser = sub.add_parser(
        "eval", help="Bancada determinística de avaliação de packs"
    )
    parser.add_argument("--deterministico", action="store_true")
    parser.add_argument("--pack", default=None)
    parser.add_argument("--projeto", default=".")
    parser.add_argument("--ciclo", default="01")
    parser.add_argument("--fixtures", default=None)
    _adicionar_flags_comuns(parser)
    return parser


def _adicionar_visual(sub: Any) -> argparse.ArgumentParser:
    parser = sub.add_parser("visual", help="Inspeção visual SVG/PDF e baseline")
    nested = parser.add_subparsers(
        dest="visual_acao", required=True, parser_class=ParserBora
    )
    inspecionar = nested.add_parser("inspecionar", help="Inspeciona SVG/PDF")
    inspecionar.add_argument("arquivo")
    inspecionar.add_argument("--projeto", default=".")
    inspecionar.add_argument("--ciclo", default="01")
    inspecionar.add_argument("--comparar-baseline", action="store_true")
    inspecionar.add_argument("--renderizar-png", action="store_true")
    inspecionar.add_argument("--json", action="store_true")
    _adicionar_flags_comuns(inspecionar)
    baseline = nested.add_parser("baseline", help="Atualiza baseline visual")
    baseline.add_argument("arquivo")
    baseline.add_argument("--projeto", default=".")
    baseline.add_argument("--ciclo", default="01")
    _adicionar_flags_comuns(baseline)
    return parser


def _adicionar_perfil(sub: Any) -> argparse.ArgumentParser:
    parser = sub.add_parser(
        "perfil-decisor", help="Perfil decisório consultivo multi-projeto"
    )
    parser.add_argument("--projeto", dest="projetos", action="append", default=[])
    parser.add_argument("--saida", default=None)
    parser.add_argument("--formato", choices=["markdown", "json"], default="markdown")
    _adicionar_flags_comuns(parser)
    return parser


def criar_parser() -> ParserBora:
    parser = ParserBora(
        prog="bora",
        description=(
            "BORA — Motor determinístico de concepção, governança normativa "
            "e execução controlada sobre ferramentas Linux"
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=versao_formatada(),
        help="Mostra a versão do BORA e o commit Git curto, e encerra",
    )
    sub = parser.add_subparsers(
        dest="comando", required=True, parser_class=ParserBora
    )
    _adicionar_subcomando(
        sub,
        "init",
        "Inicializa projeto-alvo com pack e .bora.toml seguros",
        mod_init.criar_parser_init(),
    )
    _adicionar_conceber(sub)
    _adicionar_subcomando(
        sub,
        "auditar",
        "Fase 1: executa lentes de auditoria do pack",
        mod_auditar.criar_parser_auditar(),
    )
    _adicionar_subcomando(
        sub,
        "consolidar",
        "Fase 1: consolida achados da auditoria",
        mod_consolidar.criar_parser_consolidar(),
    )
    _adicionar_subcomando(
        sub,
        "deliberar",
        "Fase 2: Rodada 0 e deliberação de política",
        mod_deliberar.criar_parser_deliberar(),
    )
    _adicionar_subcomando(
        sub,
        "normatizar",
        "Fase 2: normatização transacional com Cadeia de Prova",
        mod_normatizar.criar_parser_normatizar(),
    )
    _adicionar_subcomando(
        sub,
        "planejar",
        "Fase 3: planejamento adaptativo e importação híbrida",
        mod_planejar.criar_parser_planejar(),
    )
    _adicionar_subcomando(
        sub,
        "executar",
        "Fase 4: execução controlada de etapas",
        mod_executar.criar_parser_executar(),
    )
    _adicionar_subcomando(
        sub,
        "fechar",
        "Fase 5: trava epistemológica, Caderno HTML e Sign-Off",
        mod_fechar.criar_parser_fechar(),
    )
    _adicionar_subcomando(
        sub,
        "status",
        "Visão consolidada das Fases 0 a 5 e telemetria",
        mod_status.criar_parser_status(),
    )
    _adicionar_subcomando(
        sub,
        "validar",
        "Validação determinística read-only das Fases 0 a 5",
        mod_validar.criar_parser_validar(),
    )
    _adicionar_subcomando(
        sub,
        "rastrear",
        "Rastreabilidade read-only de normas e provas",
        mod_rastrear.criar_parser_rastrear(),
    )
    _adicionar_pack(sub)
    _adicionar_eval(sub)
    _adicionar_visual(sub)
    _adicionar_subcomando(
        sub,
        "doctor",
        "Diagnóstico do ambiente, pack e ferramentas opcionais",
        mod_doctor.criar_parser_doctor(),
    )
    _adicionar_perfil(sub)
    return parser


def _tokens_conceber(args: argparse.Namespace) -> list[str]:
    tokens: list[str] = []
    if getattr(args, "retomar", False):
        tokens.append("--retomar")
    for item in getattr(args, "insumo", []) or []:
        tokens.extend(["--insumo", str(item)])
    if getattr(args, "sessao_dir", None):
        tokens.extend(["--session", str(args.sessao_dir)])
    for item in getattr(args, "arquivos", []) or []:
        tokens.extend(["--file", str(item)])
    if getattr(args, "estrito", False):
        tokens.append("--estrito")
    if getattr(args, "model", ""):
        tokens.extend(["--model", str(args.model)])
    if getattr(args, "pedido", None) is not None:
        tokens.extend(["--pedido", str(args.pedido)])
    if getattr(args, "projeto", None):
        tokens.extend(["--projeto", str(args.projeto)])
    return tokens


def _despachar_pack(args: argparse.Namespace) -> int:
    acao = getattr(args, "pack_acao", "")
    projeto = getattr(args, "projeto", ".")
    if acao == "listar":
        packs = mod_packs.listar_packs(projeto)
        for item in packs:
            sys.stdout.write(
                f"- {item['nome']} ({item['origem']}) {item['diretorio']}\n"
            )
        if not packs:
            sys.stdout.write("Nenhum pack encontrado.\n")
        return 0
    nome = str(getattr(args, "nome", "") or "").strip()
    if not nome:
        sys.stdout.write("Uso inválido: nome do pack obrigatório.\n")
        return 1
    pack = mod_packs.validar_pack(nome, projeto)
    if pack.ok:
        sys.stdout.write(
            f"[OK] PACK VALIDO: {pack.nome} versao={pack.versao} "
            f"origem={pack.origem}\n"
        )
        for aviso in pack.avisos:
            sys.stdout.write(f"- [AVISO] {sanitizar_texto_airlock(aviso)}\n")
        return 0
    sys.stdout.write(f"[BLOQUEADO] PACK INVALIDO: {pack.nome}\n")
    for erro in pack.erros:
        sys.stdout.write(f"- {sanitizar_texto_airlock(erro)}\n")
    return 2


def _despachar_eval(args: argparse.Namespace) -> int:
    if not bool(getattr(args, "deterministico", False)):
        sys.stdout.write(
            "Uso inválido: bora eval exige --deterministico neste ciclo.\n"
        )
        return 1
    projeto = getattr(args, "projeto", ".")
    cfg = carregar_config(projeto)
    nome = getattr(args, "pack", None) or cfg.dominio.pack
    resultado = mod_eval_pack.avaliar_pack_deterministico(
        str(nome or ""),
        getattr(args, "fixtures", None),
        projeto=projeto,
        config=cfg,
        ciclo=getattr(args, "ciclo", "01"),
    )
    sys.stdout.write(
        f"EVAL: {resultado.status} (codigo {resultado.codigo}) "
        f"pack={resultado.pack_nome}\n"
    )
    if resultado.erro:
        sys.stdout.write(f"- [BLOQUEADO] {sanitizar_texto_airlock(resultado.erro)}\n")
    if resultado.limpa is not None:
        sys.stdout.write(
            f"- limpa: {'OK' if resultado.limpa.corresponde else 'FALHA'} "
            f"status={resultado.limpa.status}\n"
        )
    for defeito in resultado.defeitos:
        sys.stdout.write(
            f"- defeito {defeito.nome}: "
            f"{'OK' if defeito.corresponde else 'FALHA'} ({defeito.status})\n"
        )
    for item in resultado.falsos_negativos:
        sys.stdout.write(f"- falso negativo: {sanitizar_texto_airlock(item)}\n")
    for item in resultado.falsos_positivos:
        sys.stdout.write(f"- falso positivo: {sanitizar_texto_airlock(item)}\n")
    return resultado.codigo


def _despachar_visual(args: argparse.Namespace) -> int:
    acao = getattr(args, "visual_acao", "")
    arquivo = Path(getattr(args, "arquivo", ""))
    if not arquivo.is_file():
        sys.stdout.write(f"Uso inválido: arquivo inexistente: {arquivo}\n")
        return 1
    projeto = getattr(args, "projeto", ".")
    ciclo = getattr(args, "ciclo", "01")
    if acao == "inspecionar":
        resultado = mod_visual.inspecionar_visual(
            arquivo,
            projeto=projeto,
            ciclo=ciclo,
            comparar_baseline=bool(getattr(args, "comparar_baseline", False)),
            renderizar_png=bool(getattr(args, "renderizar_png", False)),
        )
        if bool(getattr(args, "json", False)):
            sys.stdout.write(
                json.dumps(resultado.to_dict(), ensure_ascii=False, sort_keys=True)
                + "\n"
            )
        else:
            sys.stdout.write(
                f"VISUAL: {resultado.status} selo={resultado.selo} "
                f"problemas={len(resultado.problemas)}\n"
            )
            for problema in resultado.problemas:
                sys.stdout.write(
                    f"- {problema.get('codigo')}: {problema.get('detalhes')}\n"
                )
        return resultado.codigo
    inspecao = mod_visual.inspecionar_visual(
        arquivo, projeto=projeto, ciclo=ciclo, comparar_baseline=False
    )
    try:
        caminho = mod_visual.atualizar_baseline_visual(
            projeto, ciclo, inspecao, caminho_arquivo=arquivo
        )
    except ValueError as exc:
        sys.stdout.write(f"[BLOQUEADO] {sanitizar_texto_airlock(str(exc))}\n")
        return 2
    sys.stdout.write(f"BASELINE VISUAL: {caminho}\n")
    return 0


def _despachar_perfil(args: argparse.Namespace) -> int:
    projetos = list(getattr(args, "projetos", []) or []) or ["."]
    perfil = mod_perfil.coletar_perfil_de_projetos(projetos)
    formato = getattr(args, "formato", "markdown")
    saida = getattr(args, "saida", None)
    if formato == "json":
        if saida:
            caminho = mod_perfil.gravar_perfil_decisor(perfil, saida)
            sys.stdout.write(f"PERFIL: {caminho}\n")
        else:
            sys.stdout.write(
                json.dumps(
                    mod_perfil.perfil_para_json(perfil),
                    ensure_ascii=False,
                    sort_keys=True,
                    indent=2,
                )
                + "\n"
            )
    else:
        texto = mod_perfil.renderizar_perfil_markdown(perfil)
        if saida:
            caminho = mod_perfil.gravar_perfil_markdown(perfil, saida)
            sys.stdout.write(f"PERFIL: {caminho}\n")
        else:
            sys.stdout.write(texto)
    return 0


def _despachar(args: argparse.Namespace) -> int:
    comando = getattr(args, "comando", "")
    escopo = getattr(args, "escopo_diretriz", None) or "estrito"
    with usar_modo_escopo(escopo):
        if comando == "init":
            return mod_init.cmd_init(args)
        if comando == "conceber":
            return mod_conceber.cmd_conceber(
                argv=_tokens_conceber(args),
                projeto=getattr(args, "projeto", None) or ".",
            )
        if comando == "auditar":
            return mod_auditar.cmd_auditar(args)
        if comando == "consolidar":
            return mod_consolidar.cmd_consolidar(args)
        if comando == "deliberar":
            return mod_deliberar.cmd_deliberar(args)
        if comando == "normatizar":
            return mod_normatizar.cmd_normatizar(args)
        if comando == "planejar":
            return mod_planejar.cmd_planejar(args)
        if comando == "executar":
            cfg_exec = carregar_config(getattr(args, "projeto", "."))
            despachar = bool(
                str(cfg_exec.dominio.agente_cli or "").strip()
            ) and not bool(getattr(args, "apenas_verificar", False))
            resultado = mod_executar.executar_etapa(
                projeto=getattr(args, "projeto", "."),
                ciclo=getattr(args, "ciclo", "01"),
                etapa=getattr(args, "etapa", None),
                caminho_plano=getattr(args, "plano", None),
                pack_nome=getattr(args, "pack", None),
                cerimonia=getattr(args, "cerimonia", None),
                repetir=getattr(args, "repetir", None),
                dry_run=bool(getattr(args, "dry_run", False)),
                commit=not bool(getattr(args, "sem_commit", False)),
                reconciliar=not bool(getattr(args, "sem_reconciliar", False)),
                despachar_implementador=despachar,
                max_voltas=int(getattr(args, "max_voltas", 3) or 3),
                continuar=bool(getattr(args, "continuar", False)),
            )
            sys.stdout.write(f"{resultado.status} (codigo {resultado.codigo})\n")
            for erro in resultado.erros:
                sys.stdout.write(f"- {sanitizar_texto_airlock(erro)}\n")
            return resultado.codigo
        if comando == "fechar":
            import os

            resultado = mod_fechar.fechar(
                projeto=getattr(args, "projeto", "."),
                ciclo=getattr(args, "ciclo", "01"),
                pack_nome=getattr(args, "pack", None),
                comando_global=getattr(args, "comando_global", None),
                caminho_plano=getattr(args, "plano", None),
                resposta_signoff=getattr(args, "resposta_signoff", None),
                autor=getattr(args, "autor", "operador"),
                telegram=bool(getattr(args, "telegram", False)),
                telegram_token=os.environ.get("BORA_TELEGRAM_TOKEN", ""),
                telegram_chat_id=os.environ.get("BORA_TELEGRAM_CHAT_ID", ""),
                gerar_pr=bool(getattr(args, "gerar_pr", False)),
                push=bool(getattr(args, "push", False)),
                confirmar_publicacao=bool(
                    getattr(args, "confirmar_publicacao", False)
                ),
                remoto=getattr(args, "remoto", "origin"),
                arquivar=not bool(getattr(args, "nao_arquivar", False)),
                commitar=not bool(getattr(args, "nao_commitar", False)),
            )
            sys.stdout.write(f"{resultado.status} (codigo {resultado.codigo})\n")
            return resultado.codigo
        if comando == "status":
            return mod_status.cmd_status(args)
        if comando == "validar":
            return mod_validar.cmd_validar(args)
        if comando == "rastrear":
            resultado = mod_rastrear.rastrear(
                projeto=getattr(args, "projeto", "."),
                ciclo=getattr(args, "ciclo", "01"),
                pack_nome=getattr(args, "pack", None),
                normativa=getattr(args, "normativa", None),
                estrito=bool(getattr(args, "estrito", False)),
            )
            saida = resultado.relatorio or "\n".join(resultado.erros)
            if saida:
                sys.stdout.write(saida if saida.endswith("\n") else saida + "\n")
            return resultado.codigo
        if comando == "pack":
            return _despachar_pack(args)
        if comando == "eval":
            return _despachar_eval(args)
        if comando == "visual":
            return _despachar_visual(args)
        if comando == "doctor":
            return mod_doctor.cmd_doctor(args)
        if comando == "perfil-decisor":
            return _despachar_perfil(args)
    sys.stdout.write(f"Uso inválido: subcomando desconhecido: {comando}\n")
    return 1


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = criar_parser()
    try:
        args = parser.parse_args(argv)
    except _ErroUsoBora:
        return 1
    instalar_handler_sigterm()
    try:
        return _despachar(args)
    except KeyboardInterrupt:
        sys.stderr.write("Execução interrompida pelo operador.\n")
        return CODIGO_INTERRUPCAO
    except ErroAirlockResidual as exc:
        sys.stderr.write(sanitizar_texto_airlock(str(exc)) + "\n")
        return 2
    except ArquivoJaTravadoError as exc:
        sys.stderr.write(sanitizar_texto_airlock(str(exc)) + "\n")
        return CODIGO_TRAVA_CONCORRENTE
    except SystemExit as exc:
        codigo = exc.code
        if codigo == CODIGO_INTERRUPCAO:
            return CODIGO_INTERRUPCAO
        raise


if __name__ == "__main__":
    sys.exit(main())
