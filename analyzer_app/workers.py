"""Выполнение блокирующих операций вне потока интерфейса."""

from PySide6.QtCore import QThread, Signal

from .scanner import ScanCancelled


class Task(QThread):
    """Фоновая операция с передачей результата через сигналы Qt.

    Attributes:
        name: Имя задачи, под которым её отслеживает окно программы.
        operation: Функция, получающая колбэк для сообщения о прогрессе.
        succeeded: Сигнал с результатом завершившейся операции.
        failed: Сигнал с текстом обработанной ошибки операции.
        cancelled: Сигнал отмены операции.
        progress: Сигнал с количеством выполненных и запланированных шагов.
    """

    succeeded = Signal(object)
    failed = Signal(str)
    cancelled = Signal()
    progress = Signal(int, int)

    def __init__(self, name, operation, parent=None):
        """Подготовить задачу к запуску в отдельном потоке.

        Args:
            name: Имя для отслеживания задачи.
            operation: Функция, принимающая колбэк прогресса и возвращающая
                результат задачи.
            parent: Родительский объект Qt.
        """
        super().__init__(parent)
        self.name = name
        self.operation = operation

    def run(self):
        """Выполнить операцию и отправить сигнал о её завершении."""
        try:
            result = self.operation(self.progress.emit)
        except ScanCancelled:
            self.cancelled.emit()
        except Exception as error:
            self.failed.emit(str(error) or type(error).__name__)
        else:
            self.succeeded.emit(result)
