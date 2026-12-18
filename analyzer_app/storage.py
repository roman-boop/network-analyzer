"""Локальная история аудитов, журнал событий и настройки."""

import csv
import fcntl
import json
import os
from collections.abc import Callable, Iterable
from contextlib import suppress
from dataclasses import dataclass, field, fields
from functools import partial
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import TextIO

from .models import Audit, Change, Device, Port, PortResults, Profile
from .services import PROFILE_NAMES

HISTORY_LIMIT = 20
INTERVALS = (1, 5, 15, 30)


class StorageError(RuntimeError):
    """Файл с данными не удалось прочитать или записать."""


@dataclass
class Settings:
    """Настройки мониторинга и профилей устройств.

    Attributes:
        interval: Интервал мониторинга в минутах.
        profiles: Профили устройств по MAC-адресу в нижнем регистре.
    """

    interval: int = 5
    profiles: dict[str, Profile] = field(default_factory=dict)


def _data_directory() -> Path:
    """Определяет каталог для файлов приложения по умолчанию.

    Returns:
        Каталог приложения в XDG_DATA_HOME или ~/.local/share.

    Raises:
        RuntimeError: Не найден домашний каталог для пути по умолчанию.
    """
    xdg_data = Path(os.environ.get("XDG_DATA_HOME", ""))
    base = (
        xdg_data
        if xdg_data.is_absolute()
        else Path.home() / ".local" / "share"
    )
    return base / "network-analyzer"


def _resolved_path(path: Path) -> Path:
    """Разрешает символические ссылки и сокращение домашнего каталога.

    Args:
        path: Путь, заданный пользователем или выбранный по умолчанию.

    Returns:
        Путь к файлу или каталогу, разрешённый относительно рабочего каталога.

    Raises:
        StorageError: Путь не удаётся разрешить.
    """
    try:
        return path.expanduser().resolve()
    except (OSError, RuntimeError, ValueError) as error:
        raise StorageError(f"Некорректный путь {path}: {error}") from error


def _read_json(path: Path, default: dict) -> dict:
    """Читает объект JSON в кодировке UTF-8.

    Args:
        path: Путь к файлу.
        default: Данные для отсутствующего файла.

    Returns:
        Словарь, прочитанный из файла или взятый из default.

    Raises:
        StorageError: Файл повреждён, недоступен или содержит не объект JSON.
    """
    try:
        with path.open(encoding="utf-8") as file:
            data = json.load(file)
    except FileNotFoundError:
        return default
    except (OSError, ValueError) as error:
        raise StorageError(f"Не удалось прочитать {path}: {error}") from error
    if not isinstance(data, dict):
        raise StorageError(f"Некорректный формат файла {path}.")
    return data


def _write(path: Path, write_content: Callable[[TextIO], None]) -> None:
    """Атомарно заменяет содержимое файла.

    Args:
        path: Путь к итоговому файлу.
        write_content: Функция, записывающая данные в открытый текстовый файл.

    Raises:
        StorageError: Каталог или файл недоступен либо данные неверного типа.
    """
    temporary = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="",
            dir=path.parent,
            delete=False,
        ) as file:
            temporary = Path(file.name)
            write_content(file)
            file.flush()
            os.fsync(file.fileno())
        temporary.replace(path)
    except (OSError, ValueError, TypeError, csv.Error) as error:
        raise StorageError(f"Не удалось записать {path}: {error}") from error
    finally:
        if temporary is not None:
            with suppress(OSError):
                temporary.unlink(missing_ok=True)


def _encode_dataclass(value: object, compact: bool) -> dict:
    """Преобразует поля модели в словарь для кодировщика JSON.

    Args:
        value: Экземпляр класса данных приложения.
        compact: Хранить состояния портов одной строкой в истории.

    Returns:
        Словарь полей. При экспорте порты разворачиваются по устройствам.

    Raises:
        TypeError: Значение не является экземпляром класса данных.
        ValueError: Номера портов устройства не совпадают с планом аудита.
    """
    data = {item.name: getattr(value, item.name) for item in fields(value)}
    if compact and isinstance(value, Audit):
        for device in value.devices:
            ports = device.ports
            if (
                isinstance(ports, PortResults)
                and ports.numbers is not value.ports
                and ports.numbers != value.ports
            ):
                raise ValueError("Порты устройства не совпадают с планом.")
    if isinstance(value, Device) and isinstance(value.ports, PortResults):
        if compact:
            data.pop("ports")
            data["port_states"] = value.ports.states
        else:
            data["ports"] = list(value.ports)
    return data


def _write_json(path: Path, data: object, compact: bool = False) -> None:
    """Записывает модель или контейнер в файл JSON.

    Args:
        path: Путь к файлу.
        data: Данные, поддерживаемые JSON или представленные классами данных.
        compact: Сжать формат внутренней истории вместо формата отчёта.

    Raises:
        StorageError: Файл недоступен или данные нельзя представить в JSON.
    """

    def write(file: TextIO) -> None:
        """Кодирует данные в открытый временный файл.

        Args:
            file: Открытый текстовый файл для записи.

        Raises:
            OSError: Невозможно записать данные.
            TypeError: В данных встретилось неподдерживаемое значение.
        """
        options = {"separators": (",", ":")} if compact else {"indent": 2}
        json.dump(
            data,
            file,
            ensure_ascii=False,
            default=partial(_encode_dataclass, compact=compact),
            **options,
        )

    _write(path, write)


def _decode_audit(data: dict) -> Audit:
    """Восстанавливает аудит с устройствами и результатами проверки портов.

    Args:
        data: Словарь с данными одного аудита.

    Returns:
        Аудит на основе полученных данных.

    Raises:
        KeyError: Отсутствует обязательное поле.
        TypeError: Структура одного из полей не подходит для модели.
        AttributeError: Устройство представлено не словарём.
        ValueError: Запись состояний портов содержит неверные коды.
    """
    ports = data["ports"]
    rows = data["devices"]
    if not isinstance(ports, list) or not isinstance(rows, list):
        raise TypeError("Порты и устройства должны быть списками.")
    if any(
        type(number) is not int or not 1 <= number <= 65535 for number in ports
    ):
        raise TypeError("Некорректный диапазон портов.")

    devices = []
    for item in rows:
        if "port_states" in item:
            states = item["port_states"]
            if not isinstance(states, str) or "ports" in item:
                raise TypeError("Некорректная запись состояний портов.")
            device_ports = PortResults(ports, states)
        else:
            port_rows = item.get("ports", [])
            if not isinstance(port_rows, list):
                raise TypeError("Результаты проверки должны быть списком.")
            device_ports = [Port(**port) for port in port_rows]
            if any(
                type(port.number) is not int
                or not 1 <= port.number <= 65535
                or port.state not in ("open", "closed", "unknown")
                for port in device_ports
            ):
                raise TypeError("Некорректный результат проверки порта.")
        alternate_macs = item.get("alternate_macs", [])
        if not isinstance(alternate_macs, list) or not all(
            isinstance(mac, str) for mac in alternate_macs
        ):
            raise TypeError("Некорректный список MAC-адресов.")
        device = Device(
            ip=item["ip"],
            mac=item["mac"],
            hostname=item.get("hostname"),
            latency_ms=item.get("latency_ms"),
            ports=device_ports,
            alternate_macs=alternate_macs,
        )
        if (
            not isinstance(device.ip, str)
            or not isinstance(device.mac, str)
            or not isinstance(device.hostname, (str, type(None)))
            or not isinstance(device.latency_ms, (int, float, type(None)))
        ):
            raise TypeError("Некорректные данные об устройстве.")
        devices.append(device)

    audit = Audit(
        timestamp=data["timestamp"],
        interface=data["interface"],
        subnet=data["subnet"],
        gateway=data.get("gateway"),
        ports=ports,
        devices=devices,
    )
    if not all(
        isinstance(value, str)
        for value in (audit.timestamp, audit.interface, audit.subnet)
    ) or not isinstance(audit.gateway, (str, type(None))):
        raise TypeError("Некорректные данные об аудите.")
    return audit


def _read_reports(path: Path) -> tuple[list[Audit], list[tuple[str, Change]]]:
    """Читает историю аудитов и связанный журнал событий.

    Args:
        path: Путь к общему файлу истории и журнала.

    Returns:
        Список аудитов и список пар из времени аудита и события.

    Raises:
        StorageError: Файл недоступен или содержимое не соответствует формату.
    """
    data = _read_json(path, {"audits": [], "events": []})
    try:
        if not all(
            isinstance(data[key], list) for key in ("audits", "events")
        ):
            raise TypeError("Аудиты и события должны быть списками.")
        audits = [_decode_audit(item) for item in data["audits"]]
        events = [
            (item["timestamp"], Change(**item["change"]))
            for item in data["events"]
        ]
        for timestamp, change in events:
            text = (
                timestamp,
                change.kind,
                change.mac,
                change.ip,
                change.message,
            )
            if not all(isinstance(value, str) for value in text) or (
                change.port is not None
                and (
                    type(change.port) is not int
                    or not 1 <= change.port <= 65535
                )
            ):
                raise TypeError("Некорректные данные о событии.")
    except (TypeError, KeyError, AttributeError, ValueError) as error:
        raise StorageError(f"Некорректный формат истории {path}.") from error
    return audits, events


def _csv_text(value: str | None) -> str:
    """Готовит текстовое значение для открытия CSV в электронной таблице.

    Args:
        value: Значение текстового поля или None.

    Returns:
        Текст с префиксом у потенциальной формулы или пустая строка.
    """
    text = value or ""
    if text.startswith(("\t", "\r", "\n")) or text.lstrip().startswith(
        ("=", "+", "-", "@")
    ):
        return "'" + text
    return text


def _write_csv(file: TextIO, audit: Audit) -> None:
    """Записывает по одной строке на порт, включая устройства без портов.

    Args:
        file: Открытый текстовый файл для записи CSV.
        audit: Отчёт для экспорта.

    Raises:
        OSError: Не удалось записать строку.
        csv.Error: Данные нельзя представить в формате CSV.
    """
    writer = csv.writer(file)
    writer.writerow(
        [
            "timestamp",
            "interface",
            "subnet",
            "gateway",
            "ip",
            "mac",
            "hostname",
            "latency_ms",
            "port",
            "state",
            "alternate_macs",
        ]
    )
    audit_columns = [
        audit.timestamp,
        _csv_text(audit.interface),
        audit.subnet,
        audit.gateway,
    ]
    if not audit.devices:
        writer.writerow(audit_columns + [""] * 7)
    for device in audit.devices:
        device_columns = audit_columns + [
            device.ip,
            device.mac,
            _csv_text(device.hostname),
            device.latency_ms,
        ]
        alternate_macs = _csv_text(" ".join(device.alternate_macs))
        for port in device.ports or [None]:
            port_columns = [port.number, port.state] if port else ["", ""]
            writer.writerow(device_columns + port_columns + [alternate_macs])


class Storage:
    """Локальное хранилище истории, журнала событий и настроек.

    Attributes:
        root: Каталог, в котором по умолчанию находятся файлы приложения.
        reports_path: Путь к единому файлу с аудитами и событиями.
        settings_path: Путь к настройкам.
        lock_path: Путь к файлу блокировки, соседнему с файлом истории.
    """

    def __init__(
        self,
        root: Path | None = None,
        *,
        reports_path: Path | None = None,
        settings_path: Path | None = None,
    ):
        """Выбирает пути без чтения или создания файлов.

        Args:
            root: Каталог данных. При None используется каталог приложения.
            reports_path: Путь к истории и журналу вместо reports.json.
            settings_path: Путь к настройкам вместо settings.json.

        Raises:
            StorageError: Путь недоступен или файлы имеют совпадающие пути.
        """
        if root is None:
            try:
                root = _data_directory()
            except RuntimeError as error:
                raise StorageError(str(error)) from error
        self.root = _resolved_path(Path(root))
        self.reports_path = _resolved_path(
            self.root / "reports.json"
            if reports_path is None
            else Path(reports_path)
        )
        self.settings_path = _resolved_path(
            self.root / "settings.json"
            if settings_path is None
            else Path(settings_path)
        )
        if self.reports_path.is_dir() or self.settings_path.is_dir():
            raise StorageError("Для истории и настроек нужно указать файлы.")
        self.lock_path = _resolved_path(
            self.reports_path.with_name(self.reports_path.name + ".lock")
        )
        if len({self.reports_path, self.settings_path, self.lock_path}) != 3:
            raise StorageError(
                "История, настройки и блокировка должны быть разными файлами."
            )

    def snapshot(self) -> tuple[list[Audit], list[tuple[str, Change]]]:
        """Читает историю и журнал из одной версии файла.

        Returns:
            Аудиты от старого к новому и пары из даты аудита и события.

        Raises:
            StorageError: История недоступна или повреждена.
        """
        return _read_reports(self.reports_path)

    def history(self) -> list[Audit]:
        """Читает доступную историю аудитов.

        Returns:
            Последние аудиты от самого старого к самому новому.

        Raises:
            StorageError: История недоступна или повреждена.
        """
        audits, _ = self.snapshot()
        return audits

    def events(self) -> list[tuple[str, Change]]:
        """Читает журнал изменений сети.

        Returns:
            Пары из времени аудита и зарегистрированного события.

        Raises:
            StorageError: Файл с журналом недоступен или повреждён.
        """
        _, events = self.snapshot()
        return events

    def record(self, audit: Audit, changes: Iterable[Change] = ()) -> None:
        """Сохраняет завершённый аудит вместе с событиями.

        Args:
            audit: Результат аудита, который следует добавить в историю.
            changes: События, обнаруженные в этом аудите.

        Raises:
            StorageError: История повреждена либо запись невозможна.
        """
        try:
            self.lock_path.parent.mkdir(parents=True, exist_ok=True)
            with self.lock_path.open("a", encoding="utf-8") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                audits, events = self.snapshot()
                key = (audit.timestamp, audit.interface, audit.subnet)
                if any(
                    (item.timestamp, item.interface, item.subnet) == key
                    for item in audits
                ):
                    return
                audits.append(audit)
                events.extend((audit.timestamp, change) for change in changes)
                reports = {
                    "audits": audits[-HISTORY_LIMIT:],
                    "events": [
                        {"timestamp": timestamp, "change": change}
                        for timestamp, change in events
                    ],
                }
                _write_json(self.reports_path, reports, compact=True)
        except OSError as error:
            raise StorageError(
                f"Не удалось сохранить аудит: {error}"
            ) from error

    def settings(self) -> Settings:
        """Загружает интервал мониторинга и профили устройств.

        Returns:
            Настройки из файла или значения по умолчанию.

        Raises:
            StorageError: Файл недоступен либо содержит неверные настройки.
        """
        data = _read_json(self.settings_path, {})
        try:
            interval = data.get("interval", 5)
            if type(interval) is not int or interval not in INTERVALS:
                raise ValueError("некорректный интервал")
            profiles = {
                mac.casefold(): Profile(**profile)
                for mac, profile in data.get("profiles", {}).items()
            }
            for profile in profiles.values():
                if profile.kind not in PROFILE_NAMES or not isinstance(
                    profile.allowed_ports, list
                ):
                    raise ValueError("некорректный профиль")
                if any(
                    type(port) is not int or not 1 <= port <= 65535
                    for port in profile.allowed_ports
                ):
                    raise ValueError("некорректный порт")
        except (TypeError, AttributeError, ValueError) as error:
            raise StorageError(
                f"Некорректный формат настроек {self.settings_path}: {error}"
            ) from error
        return Settings(interval=interval, profiles=profiles)

    def save_settings(self, settings: Settings) -> None:
        """Записывает настройки в файл приложения.

        Args:
            settings: Новые значения интервала и профилей устройств.

        Raises:
            StorageError: Не удалось записать файл настроек.
        """
        _write_json(self.settings_path, settings)

    def export(self, audit: Audit, path: Path) -> None:
        """Экспортирует аудит в JSON или CSV по расширению имени файла.

        Args:
            audit: Результат аудита для сохранения.
            path: Имя экспортируемого файла с расширением .json или .csv.

        Raises:
            StorageError: Путь недоступен, зарезервирован либо имеет другое
                расширение.
        """
        path = _resolved_path(Path(path))
        if path in {self.reports_path, self.settings_path, self.lock_path}:
            raise StorageError("Выберите отдельный файл для экспорта.")
        if path.suffix.casefold() == ".json":
            _write_json(path, audit)
        elif path.suffix.casefold() == ".csv":
            _write(path, lambda file: _write_csv(file, audit))
        else:
            raise StorageError("Укажите расширение .json или .csv.")
