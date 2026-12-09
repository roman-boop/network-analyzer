"""Планирование повторных аудитов из потока интерфейса."""

from collections.abc import Callable
from threading import Event
from time import monotonic

from .storage import INTERVALS


class Monitor:
    """Хранит состояние периодической проверки и её флаг отмены.

    Attributes:
        running: Разрешены ли автоматические проверки.
        busy: Выполняется ли аудит прямо сейчас.
    """

    def __init__(self, clock: Callable[[], float] = monotonic):
        """Создаёт выключенный мониторинг.

        Args:
            clock: Функция монотонного времени в секундах.
        """
        self._clock = clock
        self._interval = 0
        self._next_scan = 0.0
        self._cancel: Event | None = None
        self.running = False

    @property
    def busy(self) -> bool:
        """Показывает, идёт ли аудит.

        Returns:
            True, если начатый аудит ещё не завершён.
        """
        return self._cancel is not None

    def enable(self, interval: int) -> None:
        """Включает периодические проверки с заданным интервалом.

        Args:
            interval: Пауза между проверками в минутах.

        Raises:
            ValueError: Передан интервал вместо 1, 5, 15 или 30 минут.
        """
        if type(interval) is not int or interval not in INTERVALS:
            raise ValueError("Выберите интервал 1, 5, 15 или 30 минут.")
        self._interval = interval * 60
        self._next_scan = self._clock()
        self.running = True

    def disable(self) -> None:
        """Выключает планирование новых автоматических проверок."""
        self.running = False

    def begin(self, force: bool = False) -> Event | None:
        """Создаёт флаг отмены для новой проверки.

        Args:
            force: Запустить вручную без ожидания интервала мониторинга.

        Returns:
            Флаг отмены для новой проверки или None, если запуск недоступен.
        """
        if self.busy:
            return None
        if not force and (not self.running or self._clock() < self._next_scan):
            return None
        self._cancel = Event()
        return self._cancel

    def finish(self) -> None:
        """Отмечает окончание проверки и отсчитывает паузу с этого момента."""
        if self.busy:
            self._cancel = None
            self._next_scan = self._clock() + self._interval

    def stop_scan(self) -> None:
        """Подаёт сигнал отмены текущей проверке."""
        if self._cancel is not None:
            self._cancel.set()
