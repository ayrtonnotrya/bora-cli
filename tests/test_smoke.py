"""Verificações iniciais de sanidade do pacote bora-cli."""

import io
import unittest
from contextlib import redirect_stdout

import bora
from bora.cli import main, versao_formatada


class TestSmokeBora(unittest.TestCase):
    def test_versao_definida(self) -> None:
        self.assertTrue(bora.__version__)
        self.assertTrue(versao_formatada().startswith(f"bora {bora.__version__}"))

    def test_cli_flag_version(self) -> None:
        saida = io.StringIO()
        with redirect_stdout(saida):
            with self.assertRaises(SystemExit) as ctx:
                main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn(f"bora {bora.__version__}", saida.getvalue())


if __name__ == "__main__":
    unittest.main()
