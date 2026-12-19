"""Загрузка формы Qt Designer и общие функции отображения таблиц."""

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtUiTools import QUiLoader
from PySide6.QtWidgets import (
    QAbstractItemView,
    QDialog,
    QHBoxLayout,
    QHeaderView,
    QMainWindow,
    QTableWidgetItem,
    QToolButton,
    QWidget,
)


class Window(QMainWindow):
    """Главное окно с загружаемой формой Qt Designer.

    Attributes:
        ui: Корневой виджет формы с именованными полями и кнопками.
    """

    def __init__(self, ui_path: Path | None = None):
        """Загрузить форму и настроить таблицы и выбор портов.

        Args:
            ui_path: Путь к форме Qt Designer. По умолчанию используется
                форма, поставляемая с приложением.

        Raises:
            RuntimeError: Форма недоступна или загрузчик Qt её отклонил.
        """
        super().__init__()
        self.setWindowTitle("Анализатор сети")
        self.resize(840, 620)
        self.setMinimumSize(660, 480)

        form = Path(ui_path or Path(__file__).with_name("main_window.ui"))
        if not form.is_file():
            raise RuntimeError(f"Не удалось открыть форму {form}.")
        loader = QUiLoader()
        try:
            self.ui = loader.load(str(form), self)
        except RuntimeError as error:
            raise RuntimeError(loader.errorString() or str(error)) from error
        self.setCentralWidget(self.ui)

        tabs = self.ui.tabs.tabBar()
        tabs.setElideMode(Qt.TextElideMode.ElideRight)
        tabs.setUsesScrollButtons(False)
        if not hasattr(self.ui, "exportReport") and hasattr(
            self.ui, "exportJson"
        ):
            self.ui.exportReport = self.ui.exportJson
            self.ui.exportReport.setText("Экспорт…")
            if hasattr(self.ui, "exportCsv"):
                self.ui.exportCsv.hide()

        for table, stretch_column in (
            (self.ui.deviceTable, 2),
            (self.ui.warningTable, 3),
            (self.ui.eventTable, 2),
            (self.ui.historyTable, 2),
            (self.ui.ruleTable, 2),
            (self.ui.socketTable, 0),
            (self.ui.adviceTable, None),
        ):
            prepare_table(table, stretch_column)

        for title, mode in (
            ("Быстрый набор", "quick"),
            ("1–1024", "standard"),
            ("1–65535", "full"),
            ("Свой диапазон", "custom"),
        ):
            self.ui.modeBox.addItem(title, mode)
        self.ui.modeBox.currentIndexChanged.connect(self.update_port_inputs)
        self.update_port_inputs()

    def update_port_inputs(self):
        """Показать границы только при выборе своего диапазона."""
        custom = self.ui.modeBox.currentData() == "custom"
        for field in (
            self.ui.firstPortLabel,
            self.ui.firstPort,
            self.ui.lastPortLabel,
            self.ui.lastPort,
        ):
            field.setVisible(custom)

def add_dialog_close(dialog: QDialog) -> None:
    """Добавить крестик в правый верхний угол диалога.

    Args:
        dialog: Диалог с уже созданной раскладкой.
    """
    header = QWidget(dialog)
    row = QHBoxLayout(header)
    row.setContentsMargins(0, 0, 0, 0)
    row.addStretch()

    button = QToolButton(header)
    button.setObjectName("closeDialog")
    button.setText("×")
    button.setToolTip("Закрыть")
    button.setAccessibleName("Закрыть")
    button.setMinimumSize(26, 26)
    button.clicked.connect(dialog.reject)
    row.addWidget(button)
    dialog.layout().setMenuBar(header)


def prepare_table(table, stretch_column):
    """Настроить чтение таблицы и распределить ширину колонок.

    Args:
        table: Таблица Qt, в которой будут показаны результаты.
        stretch_column: Колонка для оставшегося места или None для всех.
    """
    table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    table.verticalHeader().hide()
    header = table.horizontalHeader()
    if stretch_column is None:
        header.setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
    else:
        header.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(
            stretch_column, QHeaderView.ResizeMode.Stretch
        )


def fill_table(table, rows, wrap=False):
    """Заменить строки таблицы и оставить ячейки только для чтения.

    Args:
        table: Таблица Qt с подготовленными колонками.
        rows: Последовательность строк со значениями для вывода.
        wrap: Подобрать высоту строк по содержимому при включении.
    """
    table.setUpdatesEnabled(False)
    try:
        table.setRowCount(0)
        table.setRowCount(len(rows))
        for row_index, row in enumerate(rows):
            for column, value in enumerate(row):
                item = QTableWidgetItem(str(value))
                item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
                table.setItem(row_index, column, item)
        if wrap:
            table.verticalHeader().setSectionResizeMode(
                QHeaderView.ResizeMode.ResizeToContents
            )
    finally:
        table.setUpdatesEnabled(True)
