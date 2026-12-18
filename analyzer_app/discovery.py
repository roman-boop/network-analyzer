"""Обнаружение устройств по ARP и получение имён через системный резолвер."""

import re
import subprocess
from concurrent.futures import ThreadPoolExecutor
from ipaddress import IPv4Address, IPv4Network, ip_network
from threading import Event

from .models import Device, Interface


def _hostname(ip: str, cancel: Event) -> str | None:
    """Получает имя IPv4-узла из системного резолвера.

    Args:
        ip: IPv4-адрес из принятого ответа ARP.
        cancel: Событие, при котором резолвер не запускается.

    Returns:
        Первое полученное имя без псевдонимов или None при отмене,
        отсутствии записи, ошибке резолвера или тайм-ауте.
    """
    if cancel.is_set():
        return None
    try:
        result = subprocess.run(
            ["getent", "hosts", ip],
            capture_output=True,
            text=True,
            timeout=1,
        )
    except (OSError, UnicodeError, subprocess.TimeoutExpired):
        return None
    fields = result.stdout.split()
    if result.returncode == 0 and len(fields) >= 2 and fields[0] == ip:
        return fields[1]
    return None


def discover(
    interface: Interface, subnet: IPv4Network, cancel: Event
) -> list[Device]:
    """Ищет устройства через ARP на действующем интерфейсе.

    Args:
        interface: Локальный интерфейс, проверенный по конфигурации ОС.
        subnet: Часть его IPv4-сети размером не более 256 адресов.
        cancel: Событие отмены запроса.

    Returns:
        Устройства, отвечающие на ARP, отсортированные по IPv4-адресу.
        Первый корректный ответ задаёт MAC и задержку. Другие MAC-адреса
        для того же IP сохраняются в списке устройства.
        Без ответов или при ранней отмене возвращается пустой список.

    Raises:
        ValueError: Подсеть не помещается в локальную IPv4-сеть.
        RuntimeError: Нет Scapy или не удалось выполнить поиск ARP.
    """
    connected = ip_network(interface.network)
    if (
        not isinstance(connected, IPv4Network)
        or not isinstance(subnet, IPv4Network)
        or subnet.num_addresses > 256
        or not subnet.subnet_of(connected)
    ):
        raise ValueError("Поиск ARP возможен только в локальной IPv4-подсети.")
    # Края выбранной части сети могут принадлежать обычным устройствам.
    excluded = {IPv4Address(interface.address)}
    if connected.prefixlen <= 30:
        excluded.update(
            (connected.network_address, connected.broadcast_address)
        )
    targets = {str(ip) for ip in subnet if ip not in excluded}
    if not targets or cancel.is_set():
        return []

    try:
        from scapy.all import ARP, Ether, get_if_hwaddr, srp

        mac = get_if_hwaddr(interface.name)
        packets = Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / ARP(
            hwsrc=mac,
            psrc=interface.address,
            pdst=sorted(targets, key=IPv4Address),
        )
        answers, _ = srp(
            packets, iface=interface.name, timeout=1, multi=True, verbose=False
        )
    except ImportError as error:
        raise RuntimeError("Установите Scapy для поиска устройств.") from error
    except PermissionError as error:
        raise RuntimeError(
            "Для ARP-поиска нужны права на открытие raw-сокета."
        ) from error
    except OSError as error:
        raise RuntimeError(
            f"Не удалось выполнить поиск ARP: {error}"
        ) from error

    found: dict[str, Device] = {}
    for request, response in answers:
        ip = response.psrc
        if response.op != 2 or ip != request.pdst or ip not in targets:
            continue
        if not isinstance(response.hwsrc, str):
            continue
        mac = response.hwsrc.lower()
        if not re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", mac):
            continue
        if int(mac[:2], 16) & 1 or mac == "00:00:00:00:00:00":
            continue
        device = found.get(ip)
        if device is None:
            latency = float(response.time - request.sent_time) * 1000
            found[ip] = Device(ip, mac, latency_ms=round(max(0, latency), 1))
        elif mac != device.mac and mac not in device.alternate_macs:
            device.alternate_macs.append(mac)

    addresses = sorted(found, key=IPv4Address)
    if not addresses or cancel.is_set():
        return []
    with ThreadPoolExecutor(max_workers=16) as pool:
        hostnames = list(pool.map(lambda ip: _hostname(ip, cancel), addresses))

    for ip, hostname in zip(addresses, hostnames):
        found[ip].hostname = hostname
    return [found[ip] for ip in addresses]
