"""Проверки меню без обращения к реальным сетевым интерфейсам."""

import json
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from analyzer_app.cli import run_cli
from analyzer_app.models import Audit, Interface
from analyzer_app.storage import Storage


class CliTest(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.storage = Storage(self.root)

    def test_scans_and_exports_audit_from_configured_storage(self):
        interface = Interface("eth0", "192.168.10.5", "192.168.10.0/24")
        audit = Audit(
            "2026-01-01T10:00:00+00:00",
            "eth0",
            interface.network,
            None,
            [22],
            [],
        )
        export = self.root / "результат.json"
        actions = ["1", "", "", "4", "22", "22", "3", str(export), "0"]
        with (
            patch("builtins.input", side_effect=actions),
            patch(
                "analyzer_app.cli.list_interfaces", return_value=[interface]
            ),
            patch("analyzer_app.cli.scan", return_value=audit) as scan,
            redirect_stdout(StringIO()),
        ):
            run_cli(self.storage)
        self.assertEqual(scan.call_args.args[0].ports, [22])
        self.assertEqual(self.storage.history(), [audit])
        self.assertEqual(
            json.loads(export.read_text(encoding="utf-8"))["ports"], [22]
        )

    def test_invalid_action_recovers_without_writing_history(self):
        output = StringIO()
        with (
            patch("builtins.input", side_effect=["?", "1", "0"]),
            patch("analyzer_app.cli.list_interfaces", return_value=[]),
            patch("analyzer_app.cli.scan") as scan,
            redirect_stdout(output),
        ):
            run_cli(self.storage)
        scan.assert_not_called()
        self.assertIn("Ошибка: Введите номер действия.", output.getvalue())
        self.assertIn("Активных интерфейсов с IPv4", output.getvalue())
        self.assertEqual(self.storage.history(), [])
