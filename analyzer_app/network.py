"""Локальные интерфейсы, границы аудита и режимы проверки портов."""

import json
import socket
import subprocess
from ipaddress import IPv4Network, ip_network

from .models import Interface

QUICK_PORTS = (
    21,
    22,
    23,
    25,
    53,
    80,
    110,
    135,
    139,
    143,
    443,
    445,
    3306,
    3389,
    5432,
    5900,
    6379,
    8000,
    8080,
    8443,
    9200,
)


def _ip_json(*arguments: str) -> list[dict]:
    """Запрашивает сведения у iproute2 в формате JSON.

    Args:
        *arguments: Подкоманда ip и её аргументы.

    Returns:
        Список объектов с результатом системной команды.

    Raises:
        RuntimeError: Команда недоступна, завершилась ошибкой или её
            результат имеет неожиданный формат.
    """
    try:
        result = subprocess.run(
            ["ip", "-j", "-4", *arguments],
            capture_output=True,
            text=True,
            timeout=3,
            check=True,
        )
        data = json.loads(result.stdout)
        if not isinstance(data, list) or not all(
            isinstance(item, dict) for item in data
        ):
            raise ValueError("Ожидался список объектов JSON.")
        return data
    except FileNotFoundError as error:
        raise RuntimeError(
            "Установите пакет iproute2 для поиска интерфейсов."
        ) from error
    except subprocess.CalledProcessError as error:
        detail = error.stderr.strip() or str(error)
        raise RuntimeError(
            f"Не удалось получить данные сети: {detail}"
        ) from error
    except (OSError, subprocess.TimeoutExpired, ValueError) as error:
        raise RuntimeError(
            f"Не удалось получить данные сети: {error}"
        ) from error


def list_interfaces() -> list[Interface]:
    """Получает активные Ethernet-интерфейсы с IPv4-адресом.

    Returns:
        Одна запись на IPv4-адрес. При нескольких маршрутах по умолчанию
        выбирается шлюз маршрута с наименьшей метрикой.

    Raises:
        RuntimeError: Не удалось прочитать интерфейсы или маршруты.
    """
    try:
        interfaces = _ip_json("addr", "show", "up")
        routes = _ip_json("route", "show", "default")
        gateways = {}
        for route in sorted(routes, key=lambda route: route.get("metric", 0)):
            if "dev" in route and "gateway" in route:
                gateways.setdefault(route["dev"], route["gateway"])

        result = []
        for interface in interfaces:
            if interface.get("link_type") != "ether":
                continue
            name = interface["ifname"]
            for info in interface.get("addr_info", []):
                if info.get("family") == "inet":
                    address = info["local"]
                    network = ip_network(
                        f"{address}/{info['prefixlen']}", strict=False
                    )
                    result.append(
                        Interface(
                            name, address, str(network), gateways.get(name)
                        )
                    )
        return result
    except (AttributeError, KeyError, TypeError, ValueError) as error:
        raise RuntimeError(
            f"Не удалось разобрать данные сети: {error}"
        ) from error


def audit_network(interface: Interface, subnet: str) -> IPv4Network:
    """Проверяет границы аудита по текущей конфигурации интерфейсов.

    Args:
        interface: Выбранный пользователем локальный интерфейс.
        subnet: IPv4-подсеть в формате CIDR, не больше 256 адресов.

    Returns:
        Подсеть, принадлежащая выбранному действующему интерфейсу.

    Raises:
        ValueError: Подсеть или интерфейс не подходят для аудита.
        RuntimeError: Не удалось прочитать текущие интерфейсы.
    """
    try:
        network = ip_network(subnet)
    except ValueError as error:
        raise ValueError(
            "Введите адрес IPv4-подсети в формате 192.168.1.0/24."
        ) from error
    if not isinstance(network, IPv4Network) or network.num_addresses > 256:
        raise ValueError(
            "Выберите локальную IPv4-подсеть размером до 256 адресов."
        )
    for current in list_interfaces():
        if (current.name, current.address, current.network) == (
            interface.name,
            interface.address,
            interface.network,
        ):
            if network.subnet_of(ip_network(current.network)):
                return network
            break
    raise ValueError(
        "Подсеть должна находиться в сети выбранного активного интерфейса."
    )


def port_selection(mode: str, start: int = 1, end: int = 1024) -> list[int]:
    """Строит список TCP-портов для режима проверки.

    Args:
        mode: Режим quick, standard, full или custom.
        start: Первый порт включительно в режиме custom.
        end: Последний порт включительно в режиме custom.

    Returns:
        Отсортированные номера проверяемых TCP-портов.

    Raises:
        ValueError: Неизвестный режим или неверные границы.
    """
    if mode == "quick":
        return list(QUICK_PORTS)
    if mode == "standard":
        return list(range(1, 1025))
    if mode == "full":
        return list(range(1, 65536))
    if mode != "custom":
        raise ValueError("Неизвестный режим проверки портов.")
    if not 1 <= start <= end <= 65535:
        raise ValueError("Укажите возрастающий диапазон портов от 1 до 65535.")
    return list(range(start, end + 1))


def local_socket(interface: Interface, timeout: float) -> socket.socket:
    """Создаёт сокет для локального TCP-соединения.

    Args:
        interface: Интерфейс и исходный IPv4-адрес для привязки сокета.
        timeout: Тайм-аут операций сокета в секундах.

    Returns:
        Сокет, привязанный к указанному интерфейсу и адресу. Вызывающий
        код отвечает за его закрытие.

    Raises:
        OSError: Не удалось открыть, настроить или привязать сокет.
        ValueError: Передан недопустимый тайм-аут.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.setsockopt(
            socket.SOL_SOCKET,
            socket.SO_BINDTODEVICE,
            interface.name.encode() + b"\0",
        )
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_DONTROUTE, 1)
        sock.bind((interface.address, 0))
    except BaseException:
        sock.close()
        raise
    return sock
