"""Подключение интерфейса к сканеру, анализатору и локальной истории."""

import re
from datetime import datetime
from functools import partial
from ipaddress import IPv4Network
from pathlib import Path

from PySide6.QtCore import QSignalBlocker, Qt, QTimer, Slot
from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QVBoxLayout,
)

from .advice import can_plan_local_block, plan_local_block, recommend
from .changes import compare
from .diagnostics import diagnose
from .firewall import inspect_firewall
from .map_view import DeviceDialog, NetworkMap
from .models import Advice, FirewallReport, Profile, ScanPlan
from .monitor import INTERVALS, Monitor
from .network import list_interfaces, port_selection
from .rules import analyze
from .scanner import ScanCancelled, scan
from .services import PROFILE_NAMES
from .service_check import check_service
from .storage import Settings, Storage, StorageError
from .window import Window, add_dialog_close, fill_table
from .workers import Task

LEVELS = {"low": "Низкий", "medium": "Средний", "high": "Высокий"}
FIREWALL_STATUS = {
    "active": "UFW активен",
    "inactive": "UFW выключен",
    "unavailable": "UFW недоступен",
    "denied": "Недостаточно прав",
    "unsupported": "Формат правил не поддерживается",
    "error": "Ошибка аудита",
}
MAC_PATTERN = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}")


def local_time(timestamp: str) -> str:
    """Перевести время из ISO 8601 в локальную дату и время.

    Args:
        timestamp: Исходная отметка времени с часовым поясом.

    Returns:
        Локальное время для таблицы либо исходная строка при неверном формате.
    """
    try:
        return (
            datetime.fromisoformat(timestamp)
            .astimezone()
            .strftime("%d.%m.%Y %H:%M:%S")
        )
    except ValueError:
        return timestamp


def parse_profile(mac: str, ports_text: str, kind: str) -> tuple[str, Profile]:
    """Проверить поля профиля и преобразовать их в настройки устройства.

    Args:
        mac: MAC-адрес, введённый или выбранный пользователем.
        ports_text: Строка с номерами TCP-портов через запятую.
        kind: Код типа устройства из списка профилей.

    Returns:
        MAC-адрес в нижнем регистре и профиль с уникальными портами.

    Raises:
        ValueError: Тип, MAC-адрес или список портов некорректен.
    """
    mac = mac.strip().lower()
    if MAC_PATTERN.fullmatch(mac) is None:
        raise ValueError("Введите MAC-адрес в формате 00:11:22:33:44:55.")
    if kind not in PROFILE_NAMES:
        raise ValueError("Выберите тип устройства.")
    try:
        text = ports_text.strip()
        ports = (
            sorted({int(item.strip()) for item in text.split(",")})
            if text
            else []
        )
        if any(not 1 <= port <= 65535 for port in ports):
            raise ValueError()
    except ValueError as error:
        raise ValueError(
            "Укажите номера TCP-портов от 1 до 65535 через запятую."
        ) from error
    return mac, Profile(kind, ports)


class FirewallPlanDialog(QDialog):
    """Показывает команды UFW для ручной работы в терминале."""

    def __init__(
        self, report: FirewallReport, port: int, subnet: str, parent: Window
    ):
        """Подготовить ввод источника и независимые команды для копирования.

        Args:
            report: Последний успешный отчёт локального файрвола.
            port: Номер слушающего TCP-порта.
            subnet: Подсеть, выбранная на вкладке сканирования.
            parent: Главное окно приложения.
        """
        super().__init__(parent)
        self.setWindowTitle("Запрет входящего доступа")
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self.resize(560, 200)
        self.plan = partial(plan_local_block, report, port, subnet)
        self.source = QLineEdit()
        self.source.setPlaceholderText("IPv4-адрес или подсеть в CIDR")
        self.action = QComboBox()
        self.action.addItem("Проверка", "preview")
        self.action.addItem("Применение", "apply")
        self.action.addItem("Отмена", "undo")
        self.command = QLineEdit(readOnly=True)
        self.message = QLabel(wordWrap=True)
        self.message.setTextFormat(Qt.TextFormat.PlainText)
        buttons = QDialogButtonBox()
        buttons.addButton("Закрыть", QDialogButtonBox.ButtonRole.RejectRole)
        buttons.rejected.connect(self.reject)
        self.copy = buttons.addButton(
            "Копировать", QDialogButtonBox.ButtonRole.ActionRole
        )
        self.copy.clicked.connect(
            lambda: QApplication.clipboard().setText(self.command.text())
        )
        layout = QFormLayout(self)
        add_dialog_close(self)
        layout.addRow(QLabel(f"Локальный TCP-порт {port} · сеть {subnet}"))
        layout.addRow("Блокировать", self.source)
        layout.addRow("Действие", self.action)
        layout.addRow("Команда", self.command)
        layout.addRow(self.message)
        layout.addRow(buttons)
        self.source.textChanged.connect(self.update_command)
        self.action.currentIndexChanged.connect(self.update_command)
        self.update_command()
        self.source.setFocus()

    @Slot()
    def update_command(self):
        """Проверить источник и показать выбранную команду UFW."""
        command = ""
        message = "Укажите источник внутри выбранной сети."
        if source := self.source.text().strip():
            try:
                command = getattr(self.plan(source), self.action.currentData())
            except ValueError as error:
                message = str(error)
            else:
                message = (
                    "Сначала выполните проверку в терминале. "
                    "Используйте отмену только для добавленного правила."
                )
        self.command.setText(command)
        self.copy.setEnabled(bool(command))
        self.message.setText(message)


class MainWindow(Window):
    """Управляет аудитами, настройками и фоновыми задачами интерфейса.

    Attributes:
        storage: История, журнал и настройки приложения.
        monitor: Планировщик, управляющий текущей проверкой.
        settings: Настройки интервала и профилей устройств.
        history: Аудиты от старого к новому.
        events: Пары «время аудита, изменение» от старой к новой.
        audit: Аудит, открытый на данный момент, или None.
        changes: Изменения, относящиеся к открытому аудиту.
        warnings: Предупреждения, относящиеся к открытому аудиту.
        advice: Рекомендации из последнего аудита файрвола.
        firewall_report: Последний отчёт файрвола или None при обновлении.
        monitor_plan: Параметры периодической проверки или None.
        tasks: Фоновые задачи и обработчики их результатов по именам.
        closing: Запрошено закрытие окна с ожиданием фоновых задач.
        timer: Таймер опроса планировщика в потоке Qt.
        map: Графическая сцена сети.
    """

    def __init__(
        self,
        storage: Storage | None = None,
        monitor: Monitor | None = None,
        *,
        ui_path: Path | None = None,
    ):
        """Создать интерфейс и начать чтение сохранённых данных.

        Args:
            storage: Хранилище истории и настроек. При None создаётся
                хранилище с путями по умолчанию.
            monitor: Планировщик аудита или None для создания нового.
            ui_path: Путь к форме Qt Designer или None для встроенной формы.

        Raises:
            RuntimeError: Не удалось открыть или загрузить форму.
        """
        super().__init__(ui_path)
        self.storage = storage if storage is not None else Storage()
        self.monitor = monitor if monitor is not None else Monitor()
        self.settings = Settings()
        self.history = []
        self.events = []
        self.audit = None
        self.changes = []
        self.warnings = []
        self.advice = []
        self.firewall_report: FirewallReport | None = None
        self.monitor_plan = None
        self.tasks = {}
        self.closing = False

        self.timer = QTimer(self)
        self.timer.setInterval(1000)
        self.timer.timeout.connect(self.monitor_tick)
        self.map = NetworkMap(self.ui.mapView, self.show_device)
        self.connect_controls()
        self.launch("load", self.load_data, self.data_loaded)
        self.refresh_interfaces()

    def connect_controls(self):
        """Связать кнопки, таблицы и фильтры с обработчиками."""
        ui = self.ui
        for label in (
            ui.scanState,
            ui.monitorState,
            ui.firewallState,
            ui.settingsState,
        ):
            label.setTextFormat(Qt.TextFormat.PlainText)

        ui.severityBox.addItem("Все уровни")
        for value, title in LEVELS.items():
            ui.severityBox.addItem(title, value)
        for minutes in INTERVALS:
            ui.intervalBox.addItem(f"{minutes} мин", minutes)
        ui.intervalBox.setCurrentIndex(
            ui.intervalBox.findData(self.settings.interval)
        )
        for value, title in PROFILE_NAMES.items():
            ui.profileKind.addItem(title, value)

        ui.refreshInterfaces.clicked.connect(self.refresh_interfaces)
        ui.interfaceBox.currentIndexChanged.connect(self.interface_changed)
        ui.startScan.clicked.connect(self.start_scan)
        ui.stopScan.clicked.connect(self.stop_scan)
        for table in (
            ui.deviceTable,
            ui.historyTable,
            ui.adviceTable,
            ui.socketTable,
        ):
            table.itemSelectionChanged.connect(self.update_buttons)
        ui.deviceTable.itemDoubleClicked.connect(self.show_selected_device)
        ui.deviceDetails.clicked.connect(self.show_selected_device)
        ui.severityBox.currentIndexChanged.connect(self.render_warnings)
        ui.toggleMonitor.clicked.connect(self.toggle_monitor)
        ui.historyTable.itemDoubleClicked.connect(self.open_audit)
        ui.openAudit.clicked.connect(self.open_audit)
        ui.exportReport.clicked.connect(self.export_audit)
        ui.refreshFirewall.clicked.connect(self.refresh_firewall)
        ui.copyCommand.clicked.connect(self.copy_command)
        ui.scopeCommand.clicked.connect(self.open_firewall_plan)
        ui.profileAddress.currentTextChanged.connect(self.load_profile)
        ui.saveProfile.clicked.connect(self.save_profile)

    def launch(self, name, operation, on_success):
        """Запустить операцию в отдельном потоке и подключить её сигналы.

        Args:
            name: Уникальное имя операции, пока она выполняется.
            operation: Функция задачи. Аудит принимает колбэк прогресса.
            on_success: Обработчик результата в потоке интерфейса.
        """
        run = operation if name == "scan" else lambda _progress: operation()
        task = Task(name, run, self)
        task.succeeded.connect(self.task_succeeded)
        task.failed.connect(self.task_failed)
        task.finished.connect(self.task_finished)
        if name == "scan":
            task.progress.connect(self.show_progress)
            task.cancelled.connect(self.scan_cancelled)
        self.tasks[name] = task, on_success
        self.update_buttons()
        task.start()

    @Slot(object)
    def task_succeeded(self, result):
        """Показать результат задачи в открытом окне.

        Args:
            result: Данные, возвращённые фоновой операцией.
        """
        if not self.closing:
            _, callback = self.tasks[self.sender().name]
            callback(result)

    @Slot(str)
    def task_failed(self, message):
        """Показать сообщение об исключении от фоновой задачи.

        Args:
            message: Текст обработанного исключения.
        """
        if self.closing:
            return
        name = self.sender().name
        if name in {"scan", "interfaces"}:
            self.ui.scanState.setText(message)
        elif name == "firewall":
            self.ui.firewallState.setText(message)
        else:
            self.statusBar().showMessage(message, 15000)

    @Slot()
    def task_finished(self):
        """Освободить завершённую задачу и обновить доступные действия."""
        task = self.sender()
        if task.name == "scan":
            self.monitor.finish()
            self.ui.stopScan.setEnabled(False)
        del self.tasks[task.name]
        task.deleteLater()
        if not self.closing:
            self.update_buttons()
        elif not self.tasks:
            self.close()

    def update_buttons(self):
        """Пересчитать доступность действий по выделению и задачам."""
        ui = self.ui
        interface_ready = ui.interfaceBox.currentData() is not None
        setup_ready = (
            interface_ready
            and "interfaces" not in self.tasks
            and "load" not in self.tasks
        )
        ui.startScan.setEnabled(setup_ready and not self.monitor.busy)
        ui.refreshInterfaces.setEnabled("interfaces" not in self.tasks)
        ui.toggleMonitor.setEnabled(setup_ready or self.monitor.running)
        ui.deviceDetails.setEnabled(ui.deviceTable.currentRow() >= 0)
        has_history = ui.historyTable.currentRow() >= 0
        ui.openAudit.setEnabled(has_history)
        ui.exportReport.setEnabled(has_history and "export" not in self.tasks)
        ui.refreshFirewall.setEnabled("firewall" not in self.tasks)
        advice = self.selected_advice()
        ui.copyCommand.setEnabled(bool(advice and advice.command))
        ui.scopeCommand.setVisible(self.selected_firewall_port() is not None)
        ui.saveProfile.setEnabled("load" not in self.tasks)

    def load_data(self):
        """Прочитать настройки, историю и события в фоновом потоке.

        Returns:
            Настройки, история, события и список ошибок чтения.
        """
        settings = Settings()
        history, events, errors = [], [], []
        try:
            settings = self.storage.settings()
        except StorageError as error:
            errors.append(str(error))
        try:
            history, events = self.storage.snapshot()
        except StorageError as error:
            errors.append(str(error))
        return settings, history, events, errors

    @Slot(object)
    def data_loaded(self, result):
        """Показать загруженные настройки, историю и последний аудит.

        Args:
            result: Настройки, история, события и ошибки из фоновой задачи.
        """
        self.settings, self.history, self.events, errors = result
        combo = self.ui.intervalBox
        combo.setCurrentIndex(combo.findData(self.settings.interval))
        self.render_history()
        if self.history:
            self.display_audit(self.history[-1])
        else:
            self.refresh_profiles()
        if errors:
            self.statusBar().showMessage(" ".join(errors), 15000)

    @Slot()
    def refresh_interfaces(self):
        """Начать обновление списка интерфейсов в фоновом потоке."""
        if "interfaces" not in self.tasks:
            self.launch(
                "interfaces",
                list_interfaces,
                self.interfaces_loaded,
            )

    @Slot(object)
    def interfaces_loaded(self, interfaces):
        """Заполнить список активных интерфейсов.

        Args:
            interfaces: Список сетевых интерфейсов с IPv4-адресом.
        """
        combo = self.ui.interfaceBox
        previous = combo.currentData()
        with QSignalBlocker(combo):
            combo.clear()
            for item in interfaces:
                combo.addItem(
                    f"{item.name} — {item.address} ({item.network})", item
                )
            if previous in interfaces:
                combo.setCurrentIndex(interfaces.index(previous))
        if combo.currentData() != previous:
            self.interface_changed()
        if not interfaces:
            self.ui.scanState.setText(
                "Активных интерфейсов Ethernet с IPv4 не найдено."
            )
        self.update_buttons()

    @Slot()
    def interface_changed(self):
        """Подставить локальную сеть выбранного интерфейса."""
        interface = self.ui.interfaceBox.currentData()
        subnet = ""
        if interface is not None:
            prefix = max(24, IPv4Network(interface.network).prefixlen)
            subnet = str(
                IPv4Network(f"{interface.address}/{prefix}", strict=False)
            )
        self.ui.subnetEdit.setText(subnet)
        self.update_buttons()

    def make_plan(self, quick=False):
        """Проверить поля и собрать параметры аудита.

        Args:
            quick: Использовать быстрый список портов для мониторинга.

        Returns:
            Выбранный интерфейс, локальная подсеть и список портов.

        Raises:
            ValueError: Интерфейс, подсеть или диапазон портов некорректен.
        """
        ui = self.ui
        interface = ui.interfaceBox.currentData()
        if interface is None:
            raise ValueError("Выберите активный сетевой интерфейс.")
        try:
            network = IPv4Network(ui.subnetEdit.text().strip())
        except ValueError as error:
            raise ValueError(
                "Укажите подсеть IPv4, например 192.168.1.0/24."
            ) from error
        if network.num_addresses > 256 or not network.subnet_of(
            IPv4Network(interface.network)
        ):
            raise ValueError(
                "Укажите до 256 адресов в локальной сети "
                "выбранного интерфейса."
            )
        mode = "quick" if quick else ui.modeBox.currentData()
        ports = port_selection(mode, ui.firstPort.value(), ui.lastPort.value())
        return ScanPlan(interface, str(network), ports)

    @Slot()
    def start_scan(self):
        """Запустить ручную проверку, если другой аудит не выполняется."""
        try:
            plan = self.make_plan()
        except ValueError as error:
            self.ui.scanState.setText(str(error))
            return
        cancel = self.monitor.begin(force=True)
        if cancel is not None:
            self.launch_scan(plan, cancel)

    def launch_scan(self, plan, cancel):
        """Начать аудит и запись отчёта в отдельном потоке.

        Args:
            plan: Параметры проверки подсети.
            cancel: Событие, которое запрашивает отмену проверки.
        """
        self.ui.stopScan.setEnabled(True)
        self.ui.scanProgress.setValue(0)
        self.ui.scanState.setText(f"Поиск устройств в подсети {plan.subnet}…")
        history = self.history

        def execute(progress):
            """Выполнить проверку, сравнить аудит и сохранить отчёт.

            Args:
                progress: Обработчик прогресса сканирования.

            Returns:
                Аудит, выявленные изменения и сообщение об ошибке записи.

            Raises:
                ScanCancelled: Пользователь отменил проверку до записи отчёта.
                ValueError: Параметры сканирования перестали быть допустимыми.
                OSError: Низкоуровневая сетевая операция завершилась ошибкой.
            """
            audit = scan(plan, cancel, progress)
            changes = compare(audit, history)
            if cancel.is_set():
                raise ScanCancelled()
            try:
                self.storage.record(audit, changes)
            except StorageError as error:
                return audit, changes, str(error)
            return audit, changes, ""

        self.launch("scan", execute, self.scan_completed)

    @Slot()
    def stop_scan(self):
        """Запросить отмену текущей проверки и обновить её статус."""
        self.monitor.stop_scan()
        self.ui.stopScan.setEnabled(False)
        self.ui.scanState.setText("Остановка проверки…")

    @Slot(int, int)
    def show_progress(self, done, total):
        """Показать текущий ход проверки портов.

        Args:
            done: Количество завершённых проверок портов.
            total: Общее количество проверок или ноль во время обнаружения.
        """
        if not total or self.closing or not self.ui.stopScan.isEnabled():
            return
        self.ui.scanProgress.setValue(done * 100 // total)
        if done == total:
            self.ui.stopScan.setEnabled(False)
            self.ui.scanState.setText("Подготовка отчёта…")
        else:
            self.ui.scanState.setText(
                f"Проверка TCP-портов · {done} / {total}"
            )

    @Slot()
    def scan_cancelled(self):
        """Сбросить индикатор и сообщить об отмене проверки."""
        if not self.closing:
            self.ui.scanProgress.setValue(0)
            self.ui.scanState.setText(
                "Проверка остановлена. Отчёт не сохранён."
            )

    @Slot(object)
    def scan_completed(self, result):
        """Обновить открытую проверку после завершения задачи.

        Args:
            result: Аудит, изменения и сообщение об ошибке записи.
        """
        audit, changes, error = result
        self.ui.scanProgress.setValue(100)
        if not error:
            self.history = (self.history + [audit])[-20:]
            self.events.extend((audit.timestamp, change) for change in changes)
            self.render_history()
        self.display_audit(audit, changes)
        findings = f"Предупреждений: {len(self.warnings)}."
        summary = (
            f"Проверка {audit.subnet} завершена. "
            f"Устройств: {len(audit.devices)}. {findings}"
        )
        self.ui.scanState.setText(f"{summary} {error}".rstrip())
        if self.ui.tabs.currentWidget() is not self.ui.scanPage:
            self.statusBar().showMessage(
                f"Проверка {audit.subnet} завершена. {findings}", 8000
            )

    def display_audit(self, audit, changes=None):
        """Показать карту, устройства, профили и предупреждения.

        Args:
            audit: Результат проверки, который открывает пользователь.
            changes: Изменения аудита. Если не переданы, читаются из журнала.
        """
        if changes is None:
            changes = [
                change
                for timestamp, change in self.events
                if timestamp == audit.timestamp
            ]
        self.audit, self.changes = audit, changes
        self.map.show_audit(audit)
        fill_table(
            self.ui.deviceTable,
            [
                (
                    device.ip,
                    device.mac or "—",
                    device.hostname or "—",
                    "—"
                    if device.latency_ms is None
                    else f"{device.latency_ms:.1f}",
                    device.open_port_count(),
                )
                for device in audit.devices
            ],
        )
        self.refresh_profiles()
        self.refresh_warnings()
        self.update_buttons()

    def refresh_warnings(self):
        """Пересчитать предупреждения и показать их число на вкладке."""
        self.warnings = (
            analyze(self.audit, self.changes, self.settings.profiles)
            if self.audit
            else []
        )
        ui = self.ui
        count = len(self.warnings)
        title = f"Предупреждения · {count}" if count else "Предупреждения"
        ui.tabs.setTabText(ui.tabs.indexOf(ui.warningPage), title)
        self.render_warnings()

    @Slot()
    def render_warnings(self):
        """Заполнить таблицу по выбранному уровню предупреждений."""
        level = self.ui.severityBox.currentData()
        visible = [
            item
            for item in self.warnings
            if level is None or item.level == level
        ]
        fill_table(
            self.ui.warningTable,
            [
                (
                    LEVELS[item.level],
                    item.ip,
                    item.port if item.port is not None else "—",
                    item.message,
                )
                for item in visible
            ],
            wrap=True,
        )
        if self.audit:
            self.ui.warningState.setText(
                f"{self.audit.subnet} · {local_time(self.audit.timestamp)}"
                f" · Показано: {len(visible)}"
            )

    @Slot()
    def show_selected_device(self):
        """Открыть карточку выбранного устройства из таблицы."""
        row = self.ui.deviceTable.currentRow()
        if self.audit is not None and 0 <= row < len(self.audit.devices):
            self.show_device(self.audit.devices[row])

    def show_device(self, device):
        """Показать карточку устройства с портами и предупреждениями.

        Args:
            device: Устройство из текущего аудита.
        """
        audit = self.audit
        if audit is None:
            return
        warnings = [item for item in self.warnings if item.ip == device.ip]
        dialog = DeviceDialog(
            device,
            warnings,
            lambda port, kind: self.start_diagnosis(audit, device, port, kind),
            self,
            check_service=lambda name, port, server: self.run_diagnostic(
                f"{device.ip} · {name.strip()}",
                partial(check_service, audit, device, name, port, server),
            ),
        )
        dialog.show()

    def start_diagnosis(self, audit, device, port, kind):
        """Запустить ручную диагностику порта в фоновом потоке.

        Args:
            audit: Аудит, в котором найдено устройство.
            device: Устройство, выбранное пользователем.
            port: Номер открытого TCP-порта для проверки.
            kind: Код операции HTTP, TLS или SSH.
        """
        self.run_diagnostic(
            f"{device.ip}:{port}", partial(diagnose, audit, device, port, kind)
        )

    def run_diagnostic(self, target, operation):
        """Запускает одну ручную проверку в фоновом потоке.

        Args:
            target: Подпись адресата для строки состояния.
            operation: Функция, возвращающая текст результата.
        """
        if "diagnostic" in self.tasks:
            self.statusBar().showMessage("Диагностика уже запущена.", 5000)
            return
        self.statusBar().showMessage(f"Диагностика {target}…")
        self.launch("diagnostic", operation, self.show_diagnosis)

    @Slot(object)
    def show_diagnosis(self, result):
        """Открыть окно ответа ручной диагностики.

        Args:
            result: Текст ответа фоновой операции.
        """
        dialog = QDialog(self)
        dialog.setWindowTitle("Результат диагностики")
        dialog.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        dialog.resize(640, 380)
        text = QPlainTextEdit(result, dialog, readOnly=True)
        buttons = QDialogButtonBox(dialog)
        buttons.addButton("Закрыть", QDialogButtonBox.ButtonRole.RejectRole)
        buttons.rejected.connect(dialog.reject)

        layout = QVBoxLayout(dialog)
        add_dialog_close(dialog)
        layout.addWidget(text)
        layout.addWidget(buttons)
        dialog.show()
        self.statusBar().clearMessage()

    @Slot()
    def toggle_monitor(self):
        """Запустить или остановить периодическую проверку."""
        if self.monitor.running:
            self.monitor.disable()
            self.timer.stop()
            self.monitor_plan = None
            self.ui.toggleMonitor.setText("Включить мониторинг")
            self.ui.intervalBox.setEnabled(True)
            self.ui.monitorState.setText("Мониторинг выключен.")
            return
        try:
            self.monitor_plan = self.make_plan(quick=True)
        except ValueError as error:
            self.ui.monitorState.setText(str(error))
            return
        minutes = self.ui.intervalBox.currentData()
        self.settings.interval = minutes
        self.write_settings()
        self.monitor.enable(minutes)
        self.timer.start()
        self.ui.toggleMonitor.setText("Выключить мониторинг")
        self.ui.intervalBox.setEnabled(False)
        self.ui.monitorState.setText(
            f"{self.monitor_plan.subnet} · Быстрый аудит каждые "
            f"{minutes} мин после завершения проверки."
        )
        self.monitor_tick()

    @Slot()
    def monitor_tick(self):
        """Запустить очередной аудит, когда его разрешает планировщик."""
        if self.monitor_plan is None or self.closing:
            return
        cancel = self.monitor.begin()
        if cancel is not None:
            self.launch_scan(self.monitor_plan, cancel)

    def render_history(self):
        """Заполнить таблицы аудитов и событий от новых к старым."""
        fill_table(
            self.ui.historyTable,
            [
                (
                    local_time(audit.timestamp),
                    audit.interface,
                    audit.subnet,
                    len(audit.devices),
                    len(audit.ports),
                )
                for audit in reversed(self.history)
            ],
        )
        fill_table(
            self.ui.eventTable,
            [
                (local_time(timestamp), change.ip, change.message)
                for timestamp, change in reversed(self.events)
            ],
            wrap=True,
        )
        self.update_buttons()

    def selected_audit(self):
        """Найти аудит по выделенной строке в истории.

        Returns:
            Выбранный аудит или None, если строка не выбрана.
        """
        row = self.ui.historyTable.currentRow()
        return self.history[-row - 1] if 0 <= row < len(self.history) else None

    @Slot()
    def open_audit(self):
        """Открыть выбранный отчёт на вкладке сканирования."""
        audit = self.selected_audit()
        if audit is not None:
            self.display_audit(audit)
            self.ui.tabs.setCurrentWidget(self.ui.scanPage)
            self.ui.scanState.setText(
                f"Отчёт за {local_time(audit.timestamp)} · {audit.subnet}."
            )

    @Slot()
    def export_audit(self):
        """Выбрать файл и формат отчёта, затем сохранить его в фоне."""
        audit = self.selected_audit()
        if audit is None or "export" in self.tasks:
            return
        dialog = QFileDialog(self, "Сохранить отчёт")
        dialog.setOption(QFileDialog.Option.DontUseNativeDialog)
        add_dialog_close(dialog)
        dialog.setAcceptMode(QFileDialog.AcceptMode.AcceptSave)
        formats = {"JSON (*.json)": "json", "CSV (*.csv)": "csv"}
        dialog.setNameFilters(list(formats))
        dialog.setDefaultSuffix("json")
        dialog.filterSelected.connect(
            lambda selected: dialog.setDefaultSuffix(formats[selected])
        )
        dialog.selectFile("audit")
        if dialog.exec() == QDialog.DialogCode.Accepted:
            path = Path(dialog.selectedFiles()[0])
            self.launch(
                "export",
                partial(self.storage.export, audit, path),
                lambda _: self.statusBar().showMessage(
                    "Отчёт сохранён.", 5000
                ),
            )

    @Slot()
    def refresh_firewall(self):
        """Начать чтение правил файрвола и локальных сокетов."""
        if "firewall" not in self.tasks:
            self.ui.firewallState.setText("Чтение правил и сокетов…")
            self.advice = []
            self.firewall_report = None
            for table in (
                self.ui.ruleTable,
                self.ui.socketTable,
                self.ui.adviceTable,
            ):
                table.setRowCount(0)
            self.launch("firewall", inspect_firewall, self.firewall_loaded)

    @Slot(object)
    def firewall_loaded(self, report):
        """Показать статус файрвола, сокеты, правила и рекомендации.

        Args:
            report: Результат локальной проверки файрвола.
        """
        self.firewall_report = report
        self.ui.firewallState.setText(
            report.message or FIREWALL_STATUS.get(report.status, report.status)
        )
        fill_table(
            self.ui.ruleTable,
            [
                (item.destination, item.action, item.source)
                for item in report.rules
            ],
        )
        fill_table(
            self.ui.socketTable,
            [(item.address, item.port) for item in report.sockets],
        )
        self.advice = recommend(report)
        fill_table(
            self.ui.adviceTable,
            [(item.message, item.command) for item in self.advice],
            wrap=True,
        )
        self.update_buttons()

    def selected_advice(self) -> Advice | None:
        """Получить активную рекомендацию для выбранной строки.

        Returns:
            Рекомендация из текущего отчёта, если она выбрана.
        """
        row = self.ui.adviceTable.currentRow()
        if "firewall" not in self.tasks and 0 <= row < len(self.advice):
            return self.advice[row]
        return None

    def selected_firewall_port(self) -> int | None:
        """Получить порт для ограничения по выбранной строке сокетов.

        Returns:
            TCP-порт выбранного IPv4-сокета при активном UFW.
        """
        report = self.firewall_report
        row = self.ui.socketTable.currentRow()
        if (
            "firewall" in self.tasks
            or report is None
            or not 0 <= row < len(report.sockets)
        ):
            return None
        port = report.sockets[row].port
        return port if can_plan_local_block(report, port) else None

    @Slot()
    def copy_command(self):
        """Скопировать команду выбранной рекомендации в буфер обмена."""
        advice = self.selected_advice()
        if advice is not None and advice.command:
            QApplication.clipboard().setText(advice.command)
            self.statusBar().showMessage("Команда скопирована.", 5000)

    @Slot()
    def open_firewall_plan(self):
        """Открыть команды ограничения источника для выбранного порта."""
        report = self.firewall_report
        port = self.selected_firewall_port()
        if report is None or port is None:
            return
        try:
            subnet = self.make_plan(quick=True).subnet
        except ValueError as error:
            self.statusBar().showMessage(str(error), 10000)
            return
        FirewallPlanDialog(report, port, subnet, self).open()

    def refresh_profiles(self):
        """Обновить список адресов из аудита и сохранённых профилей."""
        box = self.ui.profileAddress
        current = box.currentText()
        addresses = set(self.settings.profiles)
        devices = self.audit.devices if self.audit else []
        addresses.update(
            device.mac.lower() for device in devices if device.mac
        )
        with QSignalBlocker(box):
            box.clear()
            box.addItems(sorted(addresses))
            if current:
                box.setCurrentText(current)
        if not current:
            self.load_profile(box.currentText())

    @Slot(str)
    def load_profile(self, mac):
        """Заполнить форму профилем устройства.

        Args:
            mac: MAC-адрес выбранного устройства.
        """
        profile = self.settings.profiles.get(mac.strip().lower(), Profile())
        index = self.ui.profileKind.findData(profile.kind)
        self.ui.profileKind.setCurrentIndex(max(0, index))
        self.ui.allowedEdit.setText(", ".join(map(str, profile.allowed_ports)))

    @Slot()
    def save_profile(self):
        """Проверить, сохранить профиль и пересчитать предупреждения."""
        try:
            mac, profile = parse_profile(
                self.ui.profileAddress.currentText(),
                self.ui.allowedEdit.text(),
                self.ui.profileKind.currentData(),
            )
        except ValueError as error:
            self.ui.settingsState.setText(str(error))
            return

        previous = self.settings.profiles.copy()
        self.settings.profiles[mac] = profile
        if not self.write_settings():
            self.settings.profiles = previous
            return
        self.ui.settingsState.setText("Профиль сохранён.")
        self.refresh_profiles()
        self.load_profile(mac)
        self.refresh_warnings()

    def write_settings(self):
        """Сохранить текущие настройки и обработать ошибки записи.

        Returns:
            True при успешной записи. False, если хранилище вернуло ошибку.
        """
        try:
            self.storage.save_settings(self.settings)
        except StorageError as error:
            self.ui.settingsState.setText(str(error))
            self.statusBar().showMessage(str(error), 15000)
            return False
        return True

    def closeEvent(self, event):
        """Закрыть окно после отмены аудита и завершения потоков.

        Args:
            event: Событие закрытия Qt.
        """
        if self.tasks:
            event.ignore()
            self.closing = True
            self.timer.stop()
            self.monitor.disable()
            self.monitor.stop_scan()
            self.ui.setEnabled(False)
            self.statusBar().showMessage("Остановка фоновых операций…")
        else:
            super().closeEvent(event)


def run_gui(
    storage: Storage | None = None, ui_path: Path | None = None
) -> int:
    """Запустить графическое приложение и дождаться его закрытия.

    Args:
        storage: Хранилище истории и настроек. При None используется
            хранилище с путями по умолчанию.
        ui_path: Путь к форме Qt Designer или None для штатной формы.

    Returns:
        Код завершения приложения Qt.

    Raises:
        RuntimeError: Форма не открылась или не содержит нужных элементов.
    """
    app = QApplication.instance() or QApplication([])
    app.setApplicationName("Анализатор сети")
    try:
        window = MainWindow(storage, ui_path=ui_path)
    except AttributeError as error:
        if ui_path is None:
            raise
        raise RuntimeError(
            f"Форма {ui_path} не содержит нужных элементов. {error}"
        ) from error
    window.show()
    return app.exec()
