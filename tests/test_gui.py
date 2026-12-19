"""Проверки реального интерфейса Qt с подменой сетевых операций."""

import os
import unittest
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic, sleep
from unittest.mock import patch

from PySide6.QtCore import QModelIndex, Qt, QTimer
from PySide6.QtTest import QTest
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QFileDialog,
    QGraphicsSimpleTextItem,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QSpinBox,
    QTableWidget,
    QToolButton,
)

from analyzer_app import window
from analyzer_app.gui import (
    FirewallPlanDialog,
    MainWindow,
    local_time,
    parse_profile,
)
from analyzer_app.map_view import DeviceDialog, PortTableModel
from analyzer_app.models import (
    Audit,
    Device,
    FirewallReport,
    FirewallRule,
    Interface,
    ListeningSocket,
    Port,
    PortResults,
    Profile,
)
from analyzer_app.monitor import Monitor
from analyzer_app.scanner import ScanCancelled
from analyzer_app.storage import Storage
from analyzer_app.window import Window, fill_table

INTERFACE = Interface(
    "eth0", "192.168.10.2", "192.168.10.0/24", "192.168.10.1"
)
DEVICE = Device(
    "192.168.10.1", "00:11:22:33:44:55", "router", 0.8, [Port(23, "open")]
)


class GuiTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        interfaces = patch(
            "analyzer_app.gui.list_interfaces", return_value=[INTERFACE]
        )
        interfaces.start()
        self.addCleanup(interfaces.stop)
        self.storage = Storage(Path(temporary.name))
        self.now = 0.0
        self.window = MainWindow(self.storage, Monitor(clock=lambda: self.now))
        self.addCleanup(self.close_window)
        self.window.show()
        self.wait_for(lambda: not self.window.tasks)

    def wait_for(self, condition):
        deadline = monotonic() + 3
        while not condition():
            self.app.processEvents()
            if monotonic() > deadline:
                self.fail("Операция интерфейса не завершилась.")
            sleep(0.005)

    def close_window(self):
        self.window.close()
        self.wait_for(lambda: not self.window.tasks)
        self.app.processEvents()

    def test_completed_scan_is_shown_on_map_and_saved(self):
        audit = Audit(
            "2026-01-01T10:00:00+00:00",
            "eth0",
            INTERFACE.network,
            INTERFACE.gateway,
            [23],
            [DEVICE],
        )
        with patch("analyzer_app.gui.scan", return_value=audit):
            self.window.ui.startScan.click()
            self.wait_for(lambda: not self.window.tasks)
        self.assertEqual(self.storage.history(), [audit])
        self.assertEqual(self.window.ui.scanProgress.value(), 100)
        self.assertEqual(
            self.window.ui.deviceTable.item(0, 0).text(), DEVICE.ip
        )
        self.assertEqual(
            self.window.ui.warningTable.item(0, 0).text(), "Высокий"
        )
        ui = self.window.ui
        warning_index = ui.tabs.indexOf(ui.warningPage)
        self.assertEqual(ui.tabs.tabText(warning_index), "Предупреждения · 1")
        self.assertIn("Предупреждений: 1", ui.scanState.text())
        labels = [
            item.text()
            for item in self.window.map.items()
            if isinstance(item, QGraphicsSimpleTextItem)
        ]
        self.assertIn(f"Шлюз {INTERFACE.gateway}", labels)
        self.window.ui.deviceTable.selectRow(0)
        self.window.ui.deviceDetails.click()
        self.assertEqual(len(self.window.findChildren(DeviceDialog)), 1)
        self.window.ui.historyTable.selectRow(0)
        self.window.ui.openAudit.click()
        self.assertEqual(self.window.audit, audit)

    def test_monitoring_announces_findings_and_resets_badge(self):
        ui = self.window.ui
        self.window.resize(660, 480)
        tabs = ui.tabs.tabBar()
        font = tabs.font()
        font.setPixelSize(16)
        tabs.setFont(font)
        ui.tabs.setCurrentWidget(ui.monitorPage)
        warning_index = ui.tabs.indexOf(ui.warningPage)
        first = Audit(
            "2026-01-01T10:00:00+00:00",
            "eth0",
            INTERFACE.network,
            INTERFACE.gateway,
            [23],
            [DEVICE],
        )
        second = Audit(
            "2026-01-01T10:05:00+00:00",
            "eth0",
            INTERFACE.network,
            INTERFACE.gateway,
            [23],
            [Device(DEVICE.ip, DEVICE.mac, ports=[Port(23, "closed")])],
        )
        with patch("analyzer_app.gui.scan", side_effect=[first, second]):
            ui.toggleMonitor.click()
            self.wait_for(lambda: not self.window.tasks)
            self.assertEqual(
                ui.tabs.tabText(warning_index), "Предупреждения · 1"
            )
            self.assertIn(
                "Предупреждений: 1", self.window.statusBar().currentMessage()
            )
            self.assertGreater(tabs.width(), tabs.tabRect(6).right())

            self.now += self.window.settings.interval * 60
            self.window.monitor_tick()
            self.wait_for(lambda: not self.window.tasks)
        self.assertEqual(ui.tabs.tabText(warning_index), "Предупреждения")
        self.assertIn(
            "Предупреждений: 0", self.window.statusBar().currentMessage()
        )
        self.assertEqual(ui.warningTable.rowCount(), 0)
        self.assertEqual(len(self.window.findChildren(DeviceDialog)), 0)

    def test_card_shows_alternate_macs_and_map_falls_back_to_subnet(self):
        alternate = "00:11:22:33:44:66"
        device = Device(DEVICE.ip, DEVICE.mac, alternate_macs=[alternate])
        audit = Audit(
            "2026-01-01T10:00:00+00:00",
            "eth0",
            INTERFACE.network,
            None,
            [],
            [device],
        )
        self.window.display_audit(audit, [])
        labels = [
            item.text()
            for item in self.window.map.items()
            if isinstance(item, QGraphicsSimpleTextItem)
        ]
        self.assertIn(f"Подсеть {audit.subnet}", labels)
        self.assertIn(device.ip, labels)
        self.window.ui.deviceTable.selectRow(0)
        self.window.ui.deviceDetails.click()
        details = self.window.findChild(DeviceDialog).findChild(QPlainTextEdit)
        self.assertIn(alternate, details.toPlainText())
        self.assertIn("TCP-порты проверены по IP.", details.toPlainText())
        card = self.window.findChild(DeviceDialog)
        card.findChild(QToolButton, "closeDialog").click()
        self.assertFalse(card.isVisible())

    def test_cancel_keeps_event_loop_responsive_and_history_empty(self):
        running = Event()
        timer_handled = Event()

        def scan(plan, cancel, progress):
            running.set()
            progress(1, 10)
            if cancel.wait(2):
                raise ScanCancelled()
            self.fail("Сканер не получил сигнал отмены.")

        with patch("analyzer_app.gui.scan", side_effect=scan):
            self.window.ui.startScan.click()
            self.wait_for(running.is_set)
            QTimer.singleShot(0, timer_handled.set)
            self.wait_for(timer_handled.is_set)
            self.assertEqual(self.window.ui.scanProgress.value(), 10)

            self.assertFalse(self.window.ui.startScan.isEnabled())
            self.window.ui.toggleMonitor.click()
            self.assertTrue(self.window.monitor.running)
            self.assertEqual(list(self.window.tasks), ["scan"])
            self.window.ui.stopScan.click()
            self.wait_for(lambda: not self.window.tasks)
        self.assertEqual(self.storage.history(), [])
        self.assertEqual(self.window.ui.scanProgress.value(), 0)
        self.assertIn("остановлена", self.window.ui.scanState.text())
        self.assertEqual(
            self.window.ui.tabs.tabText(
                self.window.ui.tabs.indexOf(self.window.ui.warningPage)
            ),
            "Предупреждения",
        )

    def test_firewall_command_can_be_copied(self):
        report = FirewallReport(
            "active",
            [FirewallRule("23/tcp", "ALLOW IN", "Anywhere")],
            [ListeningSocket("0.0.0.0", 23)],
        )
        with patch("analyzer_app.gui.inspect_firewall", return_value=report):
            self.window.ui.refreshFirewall.click()
            self.wait_for(lambda: not self.window.tasks)
        self.assertEqual(self.window.ui.ruleTable.rowCount(), 1)
        self.window.ui.adviceTable.selectRow(0)
        self.window.ui.socketTable.selectRow(0)
        self.assertFalse(self.window.ui.scopeCommand.isHidden())
        self.window.ui.copyCommand.click()
        self.assertTrue(
            QApplication.clipboard().text().startswith("sudo ufw ")
        )

        with patch(
            "analyzer_app.gui.inspect_firewall",
            side_effect=RuntimeError("Ошибка обновления"),
        ):
            self.window.ui.refreshFirewall.click()
            self.assertFalse(self.window.ui.copyCommand.isEnabled())
            self.assertTrue(self.window.ui.scopeCommand.isHidden())
            self.wait_for(lambda: not self.window.tasks)
        self.assertFalse(self.window.ui.copyCommand.isEnabled())
        self.assertEqual(self.window.ui.ruleTable.rowCount(), 0)
        self.assertEqual(self.window.ui.adviceTable.rowCount(), 0)
        self.assertEqual(
            self.window.ui.firewallState.text(), "Ошибка обновления"
        )

    def test_scoped_firewall_dialog_copies_separate_validated_commands(self):
        ui = self.window.ui
        ui.tabs.setCurrentWidget(ui.firewallPage)
        self.assertTrue(ui.scopeCommand.isHidden())
        report = FirewallReport(
            "active",
            [FirewallRule("8443/tcp", "ALLOW IN", "192.168.10.0/24")],
            [ListeningSocket("192.168.10.2", 8443)],
        )
        with patch("analyzer_app.gui.inspect_firewall", return_value=report):
            ui.refreshFirewall.click()
            self.wait_for(lambda: not self.window.tasks)
        self.assertFalse(ui.copyCommand.isEnabled())
        ui.socketTable.selectRow(0)
        ui.scopeCommand.click()
        dialog = self.window.findChild(FirewallPlanDialog)
        self.assertIsNotNone(dialog)
        self.assertTrue(dialog.isModal())
        self.assertFalse(dialog.copy.isEnabled())

        dialog.source.setText("192.168.10.7")
        for field, fragment in (
            ("preview", "--dry-run insert 1 deny"),
            ("apply", "insert 1 deny"),
            ("undo", "delete deny"),
        ):
            dialog.action.setCurrentIndex(dialog.action.findData(field))
            command = dialog.command.text()
            self.assertTrue(dialog.copy.isEnabled())
            self.assertIn(fragment, command)
            self.assertIn("from 192.168.10.7 to any port 8443", command)
            dialog.copy.click()
            self.assertEqual(QApplication.clipboard().text(), command)

        dialog.source.setText("192.168.11.7")
        self.assertIn("в подсети аудита", dialog.message.text())
        self.assertFalse(dialog.copy.isEnabled())
        self.assertEqual(dialog.command.text(), "")
        dialog.findChild(QToolButton, "closeDialog").click()
        self.assertFalse(dialog.isVisible())

    def test_one_export_action_saves_both_formats(self):
        self.window.history.append(
            Audit(
                "2026-01-01T10:00:00+00:00",
                "eth0",
                INTERFACE.network,
                INTERFACE.gateway,
                [23],
                [DEVICE],
            )
        )
        self.window.render_history()
        ui = self.window.ui
        ui.historyTable.selectRow(0)
        with TemporaryDirectory() as directory:
            path = Path(directory) / "report"
            for name_filter, suffix in (
                ("JSON (*.json)", ".json"),
                ("CSV (*.csv)", ".csv"),
            ):
                with self.subTest(suffix=suffix):

                    def save():
                        dialog = QApplication.activeModalWidget()
                        self.assertIsInstance(dialog, QFileDialog)
                        dialog.selectNameFilter(name_filter)
                        dialog.filterSelected.emit(name_filter)
                        dialog.selectFile(str(path))
                        dialog.accept()

                    QTimer.singleShot(0, save)
                    ui.exportReport.click()
                    self.wait_for(lambda: not self.window.tasks)
                    report = path.with_suffix(suffix).read_text(
                        encoding="utf-8"
                    )
                    self.assertIn(DEVICE.ip, report)

    def test_diagnosis_shows_read_only_result(self):
        with patch("analyzer_app.gui.diagnose", return_value="SSH-2.0-test"):
            self.window.start_diagnosis(None, DEVICE, 23, "ssh")
            self.wait_for(lambda: not self.window.tasks)
        result = self.window.findChild(QPlainTextEdit)
        self.assertEqual(result.toPlainText(), "SSH-2.0-test")
        self.assertTrue(result.isReadOnly())
        dialog = result.window()
        dialog.findChild(QToolButton, "closeDialog").click()
        self.assertFalse(dialog.isVisible())

    def test_diagnosis_closes_with_escape(self):
        self.window.show_diagnosis("DNS: OK")
        result = self.window.findChild(QPlainTextEdit)
        dialog = result.window()
        QTest.keyClick(result, Qt.Key.Key_Escape)
        self.assertFalse(dialog.isVisible())

    def test_close_service_form_does_not_run_diagnosis(self):
        audit = Audit(
            "2026-01-01", "eth0", INTERFACE.network, None, [23], [DEVICE]
        )
        self.window.audit = audit
        self.window.show_device(DEVICE)
        card = self.window.findChild(DeviceDialog)

        def close_service_form():
            dialog = card.findChild(QDialog)
            dialog.findChild(QToolButton, "closeDialog").click()

        with patch("analyzer_app.gui.check_service") as check:
            QTimer.singleShot(0, close_service_form)
            button = next(
                control for control in card.findChildren(QPushButton)
                if control.text() == "Проверить сервис"
            )
            button.click()
            check.assert_not_called()
        self.assertFalse(self.window.tasks)

    def test_close_export_form_does_not_save_report(self):
        audit = Audit(
            "2026-01-01", "eth0", INTERFACE.network, None, [23], [DEVICE]
        )
        self.window.history.append(audit)
        self.window.render_history()
        self.window.ui.historyTable.selectRow(0)

        def close_export_form():
            dialog = self.window.findChild(QFileDialog)
            dialog.findChild(QToolButton, "closeDialog").click()

        with patch.object(self.storage, "export") as export:
            QTimer.singleShot(0, close_export_form)
            self.window.ui.exportReport.click()
            export.assert_not_called()
        self.assertFalse(self.window.tasks)

    def test_service_check_from_device_card(self):
        audit = Audit(
            "2026-01-01", "eth0", INTERFACE.network, None, [23], [DEVICE]
        )
        self.window.audit = audit
        self.window.show_device(DEVICE)
        card = self.window.findChild(DeviceDialog)
        button = next(
            control for control in card.findChildren(QPushButton)
            if control.text() == "Проверить сервис"
        )

        def enter_parameters():
            dialog = card.findChild(QDialog)
            dialog.findChild(QLineEdit, "serviceName").setText("demo.test")
            dialog.findChild(QLineEdit, "dnsServer").setText(DEVICE.ip)
            dialog.findChild(QSpinBox).setValue(8443)
            dialog.accept()

        with patch(
            "analyzer_app.gui.check_service", return_value="DNS: OK"
        ) as check:
            QTimer.singleShot(0, enter_parameters)
            button.click()
            self.wait_for(lambda: not self.window.tasks)
        check.assert_called_once_with(
            audit, DEVICE, "demo.test", 8443, DEVICE.ip
        )
        self.assertEqual(
            self.window.findChild(QPlainTextEdit).toPlainText(), "DNS: OK"
        )

    def test_window_keeps_tabs_accessible_at_compact_width(self):
        self.assertEqual(self.window.width(), 840)
        self.window.resize(660, 480)
        self.app.processEvents()
        tabs = self.window.ui.tabs.tabBar()
        self.assertEqual(self.window.width(), 660)
        self.assertGreater(tabs.width(), tabs.tabRect(6).right())

    def test_wrapped_warning_rows_fit_when_opened_after_loading(self):
        ui = self.window.ui
        table = ui.warningTable
        reason = (
            "Порт открыт вне разрешённого списка. Проверьте назначение "
            "сервиса и определите, кому действительно нужен доступ."
        )
        self.assertFalse(table.isVisible())
        row = ("Средний", "192.168.10.2", 8080, reason)
        fill_table(table, [row] * 5, wrap=True)
        ui.tabs.setCurrentWidget(ui.warningPage)
        self.app.processEvents()
        height = sum(table.rowHeight(row) for row in range(table.rowCount()))
        self.assertLess(height, table.viewport().height())

    def test_make_plan_limits_scan_to_selected_network(self):
        self.assertTrue(self.window.ui.firstPort.isHidden())
        self.assertTrue(self.window.ui.lastPort.isHidden())
        self.window.ui.modeBox.setCurrentIndex(
            self.window.ui.modeBox.findData("custom")
        )
        self.assertFalse(self.window.ui.firstPort.isHidden())
        self.assertFalse(self.window.ui.lastPort.isHidden())
        self.window.ui.firstPort.setValue(22)
        self.window.ui.lastPort.setValue(24)
        plan = self.window.make_plan()
        self.assertEqual(plan.interface, INTERFACE)
        self.assertEqual(plan.subnet, INTERFACE.network)
        self.assertEqual(plan.ports, [22, 23, 24])
        self.assertNotEqual(
            self.window.make_plan(quick=True).ports, plan.ports
        )

        for invalid in ("192.168.11.0/24", "192.168.0.0/16", "не сеть"):
            with self.subTest(subnet=invalid):
                self.window.ui.subnetEdit.setText(invalid)
                with self.assertRaises(ValueError):
                    self.window.make_plan()
        self.window.ui.subnetEdit.setText(INTERFACE.network)
        self.window.ui.firstPort.setValue(25)
        with self.assertRaises(ValueError):
            self.window.make_plan()

    def test_window_accepts_configured_ui_path_and_reports_missing_form(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "alternate.ui"
            original = Path(window.__file__).with_name("main_window.ui")
            path.write_bytes(original.read_bytes())
            alternate = Window(path)
            self.assertEqual(alternate.windowTitle(), "Анализатор сети")
            self.assertEqual(alternate.ui.tabs.count(), 7)
            alternate.close()
            with self.assertRaisesRegex(RuntimeError, "Не удалось открыть"):
                Window(path.with_name("missing.ui"))

    def test_port_table_model_handles_filters_and_invalid_cells(self):
        for ports in (
            [Port(23, "open"), Port(80, "closed")],
            PortResults([23, 80], "oc"),
        ):
            with self.subTest(ports=ports):
                model = PortTableModel(Device("192.168.10.1", "", ports=ports))
                self.assertEqual(model.rowCount(), 1)
                self.assertEqual(model.data(model.index(0, 0)), 23)
                model.show_open_only(False)
                self.assertEqual(model.rowCount(), 2)
                self.assertEqual(model.data(model.index(1, 1)), "Закрыт")
                self.assertIsNone(model.data(QModelIndex()))
                self.assertIsNone(
                    model.headerData(99, Qt.Orientation.Horizontal)
                )

    def test_replace_read_only_table_rows_and_clear_empty_result(self):
        table = QTableWidget(0, 2)
        fill_table(table, [("TCP", 23)], wrap=True)
        item = table.item(0, 1)
        self.assertEqual(item.text(), "23")
        self.assertFalse(item.flags() & Qt.ItemFlag.ItemIsEditable)
        fill_table(table, [])
        self.assertEqual(table.rowCount(), 0)
        self.assertTrue(table.updatesEnabled())


class GuiInputTest(unittest.TestCase):
    def test_profile_parsing_accepts_valid_and_rejects_bad_fields(self):
        mac, profile = parse_profile(
            " 00:AB:22:33:44:55 ", "443,22,443", "server"
        )
        self.assertEqual(mac, "00:ab:22:33:44:55")
        self.assertEqual(profile, Profile("server", [22, 443]))
        for fields in (
            ("invalid", "22", "server"),
            (mac, "0,65536", "server"),
            (mac, "example", "server"),
            (mac, "", "invalid"),
        ):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                parse_profile(*fields)

    def test_time_formats_valid_timestamp_and_preserves_invalid_value(self):
        now = datetime.now().astimezone()
        self.assertEqual(
            local_time(now.isoformat()), now.strftime("%d.%m.%Y %H:%M:%S")
        )
        self.assertEqual(local_time("not a timestamp"), "not a timestamp")
