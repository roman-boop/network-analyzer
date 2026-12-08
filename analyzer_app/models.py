"""Данные, которыми обмениваются модули приложения."""

from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field

PORT_STATE_NAMES = {"o": "open", "c": "closed", "?": "unknown"}


@dataclass
class Interface:
    """Сетевой интерфейс с локальным адресом.

    Attributes:
        name: Системное имя интерфейса.
        address: IPv4-адрес интерфейса.
        network: Подключённая IPv4-подсеть в формате CIDR.
        gateway: IPv4-адрес шлюза или None, если он неизвестен.
    """

    name: str
    address: str
    network: str
    gateway: str | None = None


@dataclass
class ScanPlan:
    """Настройки одного аудита.

    Attributes:
        interface: Выбранный локальный сетевой интерфейс.
        subnet: Проверяемая IPv4-подсеть в формате CIDR.
        ports: Номера TCP-портов от 1 до 65535.
    """

    interface: Interface
    subnet: str
    ports: list[int]


@dataclass(slots=True)
class Port:
    """Результат проверки одного TCP-порта.

    Attributes:
        number: Номер проверенного порта.
        state: Состояние порта: open, closed или unknown.
    """

    number: int
    state: str


@dataclass(slots=True)
class PortResults(Sequence[Port]):
    """Хранит результаты проверки по одному символу на порт.

    Attributes:
        numbers: Общий для устройств список номеров TCP-портов аудита.
        states: Состояния портов по порядку: o — открыт, c — закрыт,
            ? — состояние не удалось определить.
    """

    numbers: list[int]
    states: str

    def __post_init__(self) -> None:
        """Проверяет соответствие состояний номерам портов.

        Raises:
            ValueError: На порт приходится неверное состояние или число
                состояний отличается от числа портов.
        """
        if len(self.numbers) != len(self.states) or self.states.strip("oc?"):
            raise ValueError("Некорректные состояния TCP-портов.")

    def __len__(self) -> int:
        """Определяет длину последовательности.

        Returns:
            Число проверенных портов.
        """
        return len(self.numbers)

    def __getitem__(self, index: int | slice) -> Port | list[Port]:
        """Читает результат по номеру позиции или диапазону позиций.

        Args:
            index: Индекс результата или срез последовательности.

        Returns:
            Результат проверки порта или список результатов для среза.

        Raises:
            IndexError: Индекс находится за пределами последовательности.
        """
        if isinstance(index, slice):
            return [
                Port(number, PORT_STATE_NAMES[state])
                for number, state in zip(
                    self.numbers[index], self.states[index]
                )
            ]
        return Port(self.numbers[index], PORT_STATE_NAMES[self.states[index]])

    def __iter__(self) -> Iterator[Port]:
        """Перебирает результаты в порядке номеров портов аудита.

        Yields:
            Результат проверки очередного TCP-порта.
        """
        for number, state in zip(self.numbers, self.states):
            yield Port(number, PORT_STATE_NAMES[state])


@dataclass
class Device:
    """Наблюдения об одном обнаруженном устройстве.

    Attributes:
        ip: IPv4-адрес устройства.
        mac: MAC-адрес из первого корректного ответа ARP на этот IP.
        hostname: Имя узла или None, если определить имя не удалось.
        latency_ms: Задержка первого ответа ARP в миллисекундах или None.
        ports: Результаты проверок TCP-портов устройства.
        alternate_macs: Другие MAC-адреса из ответов ARP на тот же IP
            за эту проверку.
    """

    ip: str
    mac: str
    hostname: str | None = None
    latency_ms: float | None = None
    ports: list[Port] | PortResults = field(default_factory=list)
    alternate_macs: list[str] = field(default_factory=list)

    def open_ports(self) -> Iterator[Port]:
        """Перебирает только открытые порты устройства.

        Yields:
            Результат проверки с успешным TCP-подключением.
        """
        if isinstance(self.ports, PortResults):
            states = self.ports.states
            index = states.find("o")
            while index >= 0:
                yield Port(self.ports.numbers[index], "open")
                index = states.find("o", index + 1)
        else:
            for port in self.ports:
                if port.state == "open":
                    yield port

    def open_port_count(self) -> int:
        """Считает открытые порты устройства.

        Returns:
            Число портов с успешным TCP-подключением.
        """
        if isinstance(self.ports, PortResults):
            return self.ports.states.count("o")
        return sum(port.state == "open" for port in self.ports)


@dataclass
class Audit:
    """Завершённый сетевой аудит.

    Attributes:
        timestamp: Дата и время завершения аудита в формате ISO 8601.
        interface: Системное имя проверенного интерфейса.
        subnet: Проверенная IPv4-подсеть в формате CIDR.
        gateway: IPv4-адрес шлюза в подсети или None.
        ports: Номера TCP-портов, выбранные для проверки.
        devices: Список обнаруженных устройств с результатами проверок.
    """

    timestamp: str
    interface: str
    subnet: str
    gateway: str | None
    ports: list[int]
    devices: list[Device]


@dataclass
class Profile:
    """Параметры анализа для конкретного устройства.

    Attributes:
        kind: Тип устройства: unknown, workstation, server или network.
        allowed_ports: TCP-порты, допустимые по политике профиля.
    """

    kind: str = "unknown"
    allowed_ports: list[int] = field(default_factory=list)


@dataclass
class Change:
    """Изменение, найденное при сравнении аудитов.

    Attributes:
        kind: Код события для дальнейшего анализа.
        mac: MAC-адрес затронутого устройства.
        ip: IPv4-адрес затронутого устройства на момент события.
        message: Понятное пользователю описание события.
        port: Затронутый TCP-порт или None для событий об устройстве.
    """

    kind: str
    mac: str
    ip: str
    message: str
    port: int | None = None


@dataclass
class Warning:
    """Предупреждение, сформированное по правилу анализа.

    Attributes:
        level: Уровень: low, medium или high.
        mac: MAC-адрес затронутого устройства.
        ip: IPv4-адрес затронутого устройства.
        message: Пояснение причины предупреждения.
        port: Номер затронутого TCP-порта или None.
    """

    level: str
    mac: str
    ip: str
    message: str
    port: int | None = None


@dataclass
class FirewallRule:
    """Одна строка таблицы локальных правил UFW.

    Attributes:
        destination: Значение колонки To из состояния UFW.
        action: Действие и направление фильтрации из колонки Action.
        source: Значение колонки From из состояния UFW.
    """

    destination: str
    action: str
    source: str


@dataclass
class ListeningSocket:
    """Локальный TCP-сокет в состоянии LISTEN.

    Attributes:
        address: IP-адрес, на котором сокет принимает подключения.
        port: Номер TCP-порта.
    """

    address: str
    port: int


@dataclass
class FirewallReport:
    """Результат локальной проверки UFW и TCP-сокетов.

    Attributes:
        status: Код состояния проверки UFW.
        rules: Правила, прочитанные из таблицы UFW.
        sockets: Список слушающих TCP-сокетов.
        message: Дополнительные детали состояния и возможных ошибок.
    """

    status: str
    rules: list[FirewallRule]
    sockets: list[ListeningSocket]
    message: str = ""


@dataclass
class Advice:
    """Пояснение к локальному аудиту с возможным действием.

    Attributes:
        message: Текст рекомендации пользователю.
        command: Команда для ручного запуска или пустая строка.
    """

    message: str
    command: str = ""
