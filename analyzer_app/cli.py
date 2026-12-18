"""Консольный режим для запуска и выгрузки аудитов."""

from ipaddress import ip_network
from pathlib import Path

from .changes import compare
from .models import Audit, ScanPlan
from .network import list_interfaces, port_selection
from .rules import analyze
from .scanner import ScanCancelled, scan
from .storage import Storage


def _ask_plan() -> ScanPlan:
    """Запрашивает сетевой интерфейс, подсеть и диапазон TCP-портов.

    Returns:
        Параметры нового аудита.

    Raises:
        ValueError: Нет подходящего интерфейса или неверны параметры проверки.
        RuntimeError: Не удалось получить список интерфейсов.
        EOFError: Поток ввода завершился.
        KeyboardInterrupt: Пользователь отменил ввод.
    """
    interfaces = list_interfaces()
    if not interfaces:
        raise ValueError("Активных интерфейсов с IPv4-адресом нет.")

    for number, interface in enumerate(interfaces, start=1):
        print(
            f"{number}. {interface.name} — "
            f"{interface.address} ({interface.network})"
        )
    response = input("Номер интерфейса [1]: ").strip() or "1"
    try:
        choice = int(response)
    except ValueError as error:
        raise ValueError("Введите номер интерфейса целым числом.") from error
    if not 1 <= choice <= len(interfaces):
        raise ValueError("Нет интерфейса с таким номером.")

    interface = interfaces[choice - 1]
    default = ip_network(interface.network)
    if default.num_addresses > 256:
        default = ip_network(f"{interface.address}/24", strict=False)
    subnet = input(f"Собственная локальная подсеть IPv4 [{default}]: ").strip()
    subnet = subnet or str(default)

    print("1. Быстрая  2. Порты 1–1024  3. Все порты  4. Свой диапазон")
    mode_choice = input("Режим [1]: ").strip() or "1"
    modes = {"1": "quick", "2": "standard", "3": "full", "4": "custom"}
    if mode_choice not in modes:
        raise ValueError("Выберите режим от 1 до 4.")
    mode = modes[mode_choice]
    if mode == "custom":
        try:
            first = int(input("Начальный порт: "))
            last = int(input("Конечный порт: "))
        except ValueError as error:
            raise ValueError(
                "Введите номера портов целыми числами."
            ) from error
        ports = port_selection(mode, first, last)
    else:
        ports = port_selection(mode)
    return ScanPlan(interface, subnet, ports)


def _show_audit(audit: Audit, history: list[Audit], storage: Storage) -> None:
    """Выводит устройства, события и предупреждения для аудита.

    Args:
        audit: Отчёт для вывода в консоль.
        history: Аудиты, выполненные до audit, от старого к новому.
        storage: Хранилище с текущими профилями устройств.

    Raises:
        StorageError: Не удалось прочитать настройки профилей.
    """
    print(f"Аудит {audit.timestamp} · {audit.interface} · {audit.subnet}")
    print(f"Устройств обнаружено: {len(audit.devices)}")
    for device in audit.devices:
        open_ports = ", ".join(
            str(port.number) for port in device.open_ports()
        )
        hostname = f" ({device.hostname})" if device.hostname else ""
        print(
            f"{device.ip} · {device.mac}{hostname} · "
            f"открытые TCP-порты: {open_ports or 'нет'}"
        )
    changes = compare(audit, history)
    for change in changes:
        print(f"Изменение · {change.ip} · {change.message}")
    levels = {"low": "низкий", "medium": "средний", "high": "высокий"}
    for warning in analyze(audit, changes, storage.settings().profiles):
        level = levels.get(warning.level, warning.level)
        print(f"Риск · {level} · {warning.ip} · {warning.message}")


def run_cli(storage: Storage | None = None) -> None:
    """Запускает меню и обрабатывает ошибки действий пользователя.

    Args:
        storage: Хранилище аудитов и настроек. При None используются пути
            приложения по умолчанию.

    Raises:
        StorageError: Не удалось определить пути хранилища при запуске.
    """
    if storage is None:
        storage = Storage()
    print("Анализатор сети")
    while True:
        try:
            print(
                "\n1. Новый аудит  2. Последний результат  "
                "3. Экспорт последнего результата  0. Выход"
            )
            choice = input("> ").strip()
            if choice == "0":
                return
            if choice == "1":
                plan = _ask_plan()
                history = storage.history()
                print("Выполняется сканирование. Для отмены нажмите Ctrl+C.")
                audit = scan(plan)
                storage.record(audit, compare(audit, history))
                _show_audit(audit, history, storage)
            elif choice in ("2", "3"):
                history = storage.history()
                if not history:
                    print("Сохранённых аудитов пока нет.")
                elif choice == "2":
                    _show_audit(history[-1], history[:-1], storage)
                else:
                    path = input("Путь к файлу .json или .csv: ").strip()
                    if path:
                        storage.export(history[-1], Path(path))
                        print(f"Файл сохранён: {path}")
            else:
                raise ValueError("Введите номер действия.")
        except (KeyboardInterrupt, ScanCancelled):
            print("\nДействие отменено.")
        except EOFError:
            print()
            return
        except (OSError, RuntimeError, ValueError) as error:
            print(f"Ошибка: {error}")
