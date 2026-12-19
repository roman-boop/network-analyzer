"""Карта подсети и карточка обнаруженного устройства."""

from functools import partial
from math import cos, pi, sin

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QPointF, Qt
from PySide6.QtGui import QBrush, QPen
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QGraphicsEllipseItem,
    QGraphicsScene,
    QGraphicsSimpleTextItem,
    QGraphicsView,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QSpinBox,
    QTableView,
    QVBoxLayout,
)

from .services import service_name
from .window import add_dialog_close

PORT_STATES = {"open": "Открыт", "closed": "Закрыт", "unknown": "Не определён"}


class Node(QGraphicsEllipseItem):
    """Метка шлюза или устройства на карте сети.

    Attributes:
        on_click: Действие при нажатии левой кнопкой, если оно назначено.
    """

    def __init__(self, point, title, gateway, on_click=None):
        """Добавить круг и подпись узла.

        Args:
            point: Координаты центра круга на сцене.
            title: Текст под кругом.
            gateway: Признак центрального узла.
            on_click: Действие при нажатии.
        """
        super().__init__(-9, -9, 18, 18)
        self.setPos(point)
        color = Qt.GlobalColor.darkGray if gateway else Qt.GlobalColor.gray
        self.setBrush(QBrush(color))
        self.setZValue(1)
        self.on_click = on_click
        if on_click:
            self.setCursor(Qt.CursorShape.PointingHandCursor)
        label = QGraphicsSimpleTextItem(title, self)
        label.setPos(-label.boundingRect().width() / 2, 12)
        label.setAcceptedMouseButtons(Qt.MouseButton.NoButton)

    def mousePressEvent(self, event):
        """Вызвать действие узла при нажатии левой кнопки мыши.

        Args:
            event: Событие мыши, полученное от сцены Qt.
        """
        if self.on_click and event.button() == Qt.MouseButton.LeftButton:
            event.accept()
            self.on_click()
        else:
            super().mousePressEvent(event)


class NetworkMap(QGraphicsScene):
    """Сцена карты с устройствами вокруг шлюза или обозначения подсети.

    Attributes:
        view: Область просмотра карты.
        show_device: Функция, открывающая карточку переданного устройства.
    """

    def __init__(self, view, show_device):
        """Подключить сцену к области просмотра.

        Args:
            view: Виджет QGraphicsView для отображения карты.
            show_device: Функция, открывающая карточку устройства.
        """
        super().__init__(view)
        self.view = view
        self.show_device = show_device
        view.setScene(self)
        view.setDragMode(QGraphicsView.DragMode.ScrollHandDrag)
        self.addSimpleText("Карта появится после сканирования.")

    def show_audit(self, audit):
        """Отобразить устройства аудита на концентрических окружностях.

        Args:
            audit: Снимок подсети с адресом шлюза и результатами поиска.
        """
        self.clear()
        gateway = next(
            (device for device in audit.devices if device.ip == audit.gateway),
            None,
        )
        title = (
            f"Шлюз {audit.gateway}"
            if audit.gateway
            else f"Подсеть {audit.subnet}"
        )
        callback = partial(self.show_device, gateway) if gateway else None
        self.addItem(Node(QPointF(), title, True, callback))
        devices = [device for device in audit.devices if device is not gateway]
        start, ring = 0, 1
        edge_pen = QPen(Qt.GlobalColor.lightGray)
        while start < len(devices):
            layer = devices[start : start + 6 * ring]
            radius = 145 + (ring - 1) * 90
            for index, device in enumerate(layer):
                angle = 2 * pi * index / len(layer) + pi / 6 * (ring % 2)
                point = QPointF(radius * cos(angle), radius * sin(angle))
                self.addLine(0, 0, point.x(), point.y(), edge_pen)
                callback = partial(self.show_device, device)
                self.addItem(Node(point, device.ip, False, callback))
            start += len(layer)
            ring += 1
        self.setSceneRect(self.itemsBoundingRect().adjusted(-20, -20, 20, 20))
        self.view.centerOn(0, 0)


class PortTableModel(QAbstractTableModel):
    """Модель таблицы проверенных TCP-портов в карточке устройства.

    Attributes:
        HEADERS: Заголовки столбцов в порядке их отображения.
        ports: Все порты, проверенные для устройства.
        open_ports: Порты, к которым удалось подключиться.
        visible: Порты, которые показывает таблица при текущем фильтре.
    """

    HEADERS = ("TCP-порт", "Состояние", "Типовой сервис")

    def __init__(self, device, parent=None):
        """Подготовить строки и включить фильтр открытых портов.

        Args:
            device: Устройство с результатами проверки его портов.
            parent: Родительский объект Qt.
        """
        super().__init__(parent)
        self.ports = device.ports
        self.open_ports = list(device.open_ports())
        self.visible = self.open_ports

    def show_open_only(self, enabled):
        """Обновить строки таблицы после смены фильтра.

        Args:
            enabled: Показывать только открытые порты при значении True.
        """
        self.beginResetModel()
        self.visible = self.open_ports if enabled else self.ports
        self.endResetModel()

    def rowCount(self, parent=QModelIndex()):
        """Вернуть число видимых строк.

        Args:
            parent: Родительский индекс Qt.

        Returns:
            Число портов или ноль для вложенного индекса.
        """
        return 0 if parent.isValid() else len(self.visible)

    def columnCount(self, parent=QModelIndex()):
        """Вернуть число столбцов для Qt.

        Args:
            parent: Родительский индекс Qt.

        Returns:
            Число столбцов или ноль для вложенного индекса.
        """
        return 0 if parent.isValid() else len(self.HEADERS)

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        """Вернуть значение ячейки для отображения.

        Args:
            index: Индекс ячейки в модели.
            role: Роль данных, запрошенная представлением Qt.

        Returns:
            Номер порта, его состояние или типовой сервис. Для неверного
            индекса и неподдерживаемой роли возвращает None.
        """
        if not index.isValid() or role != Qt.ItemDataRole.DisplayRole:
            return None
        port = self.visible[index.row()]
        return (
            port.number,
            PORT_STATES.get(port.state, port.state),
            service_name(port.number),
        )[index.column()]

    def headerData(
        self, section, orientation, role=Qt.ItemDataRole.DisplayRole
    ):
        """Вернуть подпись столбца для отображения.

        Args:
            section: Номер столбца или строки с нуля.
            orientation: Ориентация заголовка.
            role: Роль данных, запрошенная представлением Qt.

        Returns:
            Заголовок запрошенного столбца или None для остальных запросов.
        """
        if (
            role == Qt.ItemDataRole.DisplayRole
            and orientation == Qt.Orientation.Horizontal
            and 0 <= section < len(self.HEADERS)
        ):
            return self.HEADERS[section]
        return None


class DeviceDialog(QDialog):
    """Карточка устройства со сведениями об адресах, портах и рисках."""

    def __init__(
        self, device, warnings, diagnose, parent=None, *, check_service=None
    ):
        """Подготовить карточку и выбор ручной диагностики.

        Args:
            device: Результат аудита выбранного устройства.
            warnings: Предупреждения, относящиеся к устройству.
            diagnose: Функция диагностики с номером порта и видом проверки.
            check_service: Функция проверки имени, TLS-порта и DNS-сервера.
            parent: Родительский виджет Qt.
        """
        super().__init__(parent)
        self.setWindowTitle(f"Устройство {device.ip}")
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self.resize(690, 480)

        layout = QVBoxLayout(self)
        add_dialog_close(self)
        latency = (
            "нет данных"
            if device.latency_ms is None
            else f"{device.latency_ms:.1f} мс"
        )
        summary = QLabel(
            f"IP: {device.ip}     MAC: {device.mac or '—'}\n"
            f"Имя узла: {device.hostname or '—'}     Ответ ARP: {latency}"
        )
        summary.setTextFormat(Qt.TextFormat.PlainText)
        summary.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        layout.addWidget(summary)

        model = PortTableModel(device, self)
        open_only = QCheckBox("Только открытые порты")
        open_only.setChecked(True)
        open_only.toggled.connect(model.show_open_only)
        layout.addWidget(open_only)

        ports = QTableView()
        ports.setModel(model)
        ports.verticalHeader().hide()
        ports.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        layout.addWidget(ports, 2)

        details = [warning.message for warning in warnings]
        if device.alternate_macs:
            alternate_macs = ", ".join(device.alternate_macs)
            details.insert(
                0,
                f"Другие MAC в ответах ARP — {alternate_macs}.\n"
                "TCP-порты проверены по IP.",
            )
        if details:
            text = QPlainTextEdit("\n".join(details))
            text.setReadOnly(True)
            layout.addWidget(text, 1)

        diagnostics = QHBoxLayout()
        method = QComboBox()
        for title, key in (
            ("HTTP-заголовки", "http"),
            ("Срок TLS", "tls"),
            ("Строка SSH", "ssh"),
        ):
            method.addItem(title, key)
        target = QComboBox()
        target.addItems([str(port.number) for port in model.open_ports])
        check_port = QPushButton("Проверить порт")
        check_port.setEnabled(bool(model.open_ports))
        check_port.clicked.connect(
            lambda: diagnose(int(target.currentText()), method.currentData())
        )
        for control in (method, target, check_port):
            diagnostics.addWidget(control)
        layout.addLayout(diagnostics)
        if check_service is not None:
            service = QPushButton("Проверить сервис")
            service.clicked.connect(
                partial(self.ask_service, device, check_service)
            )
            layout.addWidget(service)

    def ask_service(self, device, check_service):
        """Запрашивает параметры DNS и TLS и передаёт их на проверку.

        Args:
            device: Устройство с известным именем и результатами сканирования.
            check_service: Функция, принимающая имя, порт и DNS-сервер.
        """
        dialog = QDialog(self)
        dialog.setWindowTitle("Проверка DNS и TLS")
        form = QFormLayout(dialog)
        add_dialog_close(dialog)
        name = QLineEdit(device.hostname or "")
        name.setObjectName("serviceName")
        name.setPlaceholderText("demo.test")
        server = QLineEdit()
        server.setObjectName("dnsServer")
        server.setPlaceholderText("Системный DNS")
        port = QSpinBox()
        port.setRange(0, 65535)
        port.setSpecialValueText("Только DNS")
        open_ports = {item.number for item in device.open_ports()}
        suggested_port = (
            8443 if 443 not in open_ports and 8443 in open_ports else 443
        )
        port.setValue(suggested_port)
        form.addRow("Имя сервиса", name)
        form.addRow("DNS-сервер IPv4", server)
        form.addRow("Порт TLS", port)
        buttons = QDialogButtonBox()
        start = buttons.addButton("Проверить", QDialogButtonBox.AcceptRole)
        buttons.addButton("Отмена", QDialogButtonBox.RejectRole)
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        form.addRow(buttons)
        start.setEnabled(bool(name.text().strip()))
        name.textChanged.connect(
            lambda value: start.setEnabled(bool(value.strip()))
        )
        name.setFocus()
        if dialog.exec() == QDialog.DialogCode.Accepted:
            check_service(name.text(), port.value(), server.text())
        dialog.deleteLater()
