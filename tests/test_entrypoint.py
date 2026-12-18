"""Проверки параметров запуска, используемых в консоли и GUI."""

import contextlib
import io
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from analyzer_app.__main__ import main


class EntryPointTests(unittest.TestCase):
    def test_gui_receives_custom_paths(self):
        with TemporaryDirectory() as temporary:
            data = Path(temporary)
            reports = data / "versions" / "audits.json"
            settings = data / "configuration" / "preferences.json"
            ui = Path("analyzer_app/main_window.ui")
            with patch("analyzer_app.gui.run_gui", return_value=0) as run:
                result = main(
                    [
                        "--data-dir",
                        str(data),
                        "--reports",
                        str(reports),
                        "--settings",
                        str(settings),
                        "--ui",
                        str(ui),
                    ]
                )
            self.assertEqual(result, 0)
            paths = run.call_args.kwargs
            self.assertEqual(paths["storage"].reports_path, reports)
            self.assertEqual(paths["storage"].settings_path, settings)
            self.assertEqual(paths["ui_path"], ui)

    def test_cli_receives_configured_data_directory(self):
        with TemporaryDirectory() as temporary:
            with patch("analyzer_app.cli.run_cli") as run:
                self.assertEqual(main(["--cli", "--data-dir", temporary]), 0)
            self.assertEqual(run.call_args.args[0].root, Path(temporary))

    def test_rejects_gui_option_in_cli_mode(self):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as error:
                main(["--cli", "--ui", "another.ui"])
        self.assertEqual(error.exception.code, 2)

    def test_rejects_history_and_settings_with_same_path(self):
        with contextlib.redirect_stderr(io.StringIO()) as output:
            result = main(["--cli", "--reports", "same", "--settings", "same"])
        self.assertEqual(result, 1)
        self.assertIn("Ошибка запуска", output.getvalue())
