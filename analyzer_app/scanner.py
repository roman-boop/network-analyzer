"""Один аудит: обнаружение устройств и параллельная проверка TCP."""

import errno
from collections.abc import Callable
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import datetime, timezone
from ipaddress import ip_address
from threading import Event
from time import monotonic

from .discovery import discover
from .models import (
    PORT_STATE_NAMES,
    Audit,
    Device,
    Interface,
    PortResults,
    ScanPlan,
)
from .network import audit_network, local_socket

MAX_CONNECTIONS = 64
CONNECT_TIMEOUT = 0.5
_STATE_CODES = {state: ord(code) for code, state in PORT_STATE_NAMES.items()}


class ScanCancelled(Exception):
    """Аудит прерван и не должен сохраняться в истории."""


def _connect(
    interface: Interface, address: str, port: int, cancel: Event
) -> str:
    """Проверяет доступность одного TCP-порта.

    Args:
        interface: Интерфейс, на котором выполняется подключение.
        address: IPv4-адрес обнаруженного устройства.
        port: Номер проверяемого TCP-порта.
        cancel: Событие, обозначающее отмену проверки.

    Returns:
        open при успешном соединении, closed при явном отказе или
        unknown при тайм-ауте, отмене или сетевой ошибке соединения.

    Raises:
        OSError: Не удалось настроить локальный сокет.
    """
    if cancel.is_set():
        return "unknown"
    with local_socket(interface, CONNECT_TIMEOUT) as sock:
        try:
            result = sock.connect_ex((address, port))
        except OSError:
            return "unknown"
    if result == 0:
        return "open"
    if result == errno.ECONNREFUSED:
        return "closed"
    return "unknown"


def _scan_ports(
    devices: list[Device],
    ports: list[int],
    interface: Interface,
    cancel: Event,
    progress: Callable[[int, int], None] | None,
) -> None:
    """Проверяет выбранные порты и добавляет результаты устройствам.

    Args:
        devices: Устройства для проверки. Их списки портов обновляются.
        ports: Номера TCP-портов для каждого устройства.
        interface: Локальный интерфейс для подключений.
        cancel: Событие для прекращения постановки новых задач в очередь.
        progress: Обработчик количества проверенных и всех пар
            устройство–порт или None.

    Raises:
        OSError: Не удалось настроить локальный сокет.
    """
    total = len(devices) * len(ports)
    if progress:
        progress(0, total or 1)
    if not total:
        if progress:
            progress(1, 1)
        return

    states = [bytearray(b"?" * len(ports)) for _ in devices]
    jobs = (
        (device_index, port_index)
        for device_index in range(len(devices))
        for port_index in range(len(ports))
    )
    pending = {}
    checked = 0
    last_update = monotonic()
    with ThreadPoolExecutor(max_workers=MAX_CONNECTIONS) as pool:
        while not cancel.is_set():
            # В очереди максимум 64 задачи, даже при проверке всех портов.
            while len(pending) < MAX_CONNECTIONS and not cancel.is_set():
                job = next(jobs, None)
                if job is None:
                    break
                device_index, port_index = job
                task = pool.submit(
                    _connect,
                    interface,
                    devices[device_index].ip,
                    ports[port_index],
                    cancel,
                )
                pending[task] = job
            if not pending or cancel.is_set():
                break

            finished, _ = wait(
                pending, timeout=0.1, return_when=FIRST_COMPLETED
            )
            for task in finished:
                device_index, port_index = pending.pop(task)
                states[device_index][port_index] = _STATE_CODES[task.result()]
                checked += 1
            now = monotonic()
            if progress and (checked == total or now - last_update >= 0.1):
                progress(checked, total)
                last_update = now

    if cancel.is_set():
        return
    for device, device_states in zip(devices, states):
        device.ports = PortResults(ports, device_states.decode("ascii"))


def scan(
    plan: ScanPlan,
    cancel: Event | None = None,
    progress: Callable[[int, int], None] | None = None,
) -> Audit:
    """Выполняет обнаружение устройств и проверку их TCP-портов.

    Args:
        plan: Параметры локального аудита.
        cancel: Событие отмены или None для запуска без внешней отмены.
        progress: Обработчик прогресса или None. Пара (0, 0) означает
            поиск устройств, затем передаются проверенные и все пары
            устройство–порт. При пустом списке устройств передаётся (1, 1).

    Returns:
        Завершённый аудит с уникальными отсортированными портами.

    Raises:
        ScanCancelled: Вызывающий код запросил отмену.
        ValueError: Недопустимая подсеть, интерфейс или список портов.
        RuntimeError: Не удалось прочитать конфигурацию сети или начать
            ARP-поиск.
        OSError: Не удалось настроить сокет для локальной проверки.
    """
    if cancel is None:
        cancel = Event()
    if cancel.is_set():
        raise ScanCancelled()
    network = audit_network(plan.interface, plan.subnet)
    if not plan.ports or any(
        type(port) is not int or not 1 <= port <= 65535 for port in plan.ports
    ):
        raise ValueError("Нужен список TCP-портов от 1 до 65535.")

    ports = sorted(set(plan.ports))
    if progress:
        progress(0, 0)
    devices = discover(plan.interface, network, cancel)
    if cancel.is_set():
        raise ScanCancelled()
    _scan_ports(devices, ports, plan.interface, cancel, progress)
    if cancel.is_set():
        raise ScanCancelled()

    gateway = plan.interface.gateway
    if gateway and ip_address(gateway) not in network:
        gateway = None
    return Audit(
        datetime.now(timezone.utc).isoformat(),
        plan.interface.name,
        str(network),
        gateway,
        ports,
        devices,
    )
