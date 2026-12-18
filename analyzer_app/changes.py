"""Сравнение завершённых аудитов одной подсети."""

from collections import Counter

from .models import Audit, Change, Device


def _index_devices(
    devices: list[Device], shared_macs: set[str]
) -> dict[tuple[str, str], Device]:
    """Сгруппировать устройства по ключам для сравнения.

    Args:
        devices: Список устройств из одного аудита.
        shared_macs: MAC-адреса, которым соответствуют несколько IP.

    Returns:
        Словарь устройств. При общем или пустом MAC ключ включает IP.
    """
    index = {}
    for device in devices:
        mac = device.mac.lower()
        # Один MAC может отвечать за несколько IP, например при Proxy ARP.
        key = (mac, "") if mac and mac not in shared_macs else (mac, device.ip)
        index[key] = device
    return index


def _port_changes(device: Device, previous: list[Device]) -> list[Change]:
    """Найти переходы между закрытым и открытым состояниями порта.

    Args:
        device: Устройство из текущего аудита.
        previous: То же устройство в прошлых аудитах от новых к старым.

    Returns:
        Изменения портов с однозначным текущим и последним результатом.
    """
    if previous and device.ports == previous[0].ports:
        return []
    unchecked = {
        port.number: port.state
        for port in device.ports
        if port.state != "unknown"
    }
    changes = {}
    for before in previous:
        if not unchecked:
            break
        for port in before.ports:
            current = unchecked.pop(port.number, None)
            if current is None or port.state in ("unknown", current):
                continue
            opened = current == "open"
            kind = "port_opened" if opened else "port_closed"
            status = "стал доступен" if opened else "закрылся"
            changes[port.number] = Change(
                kind,
                device.mac,
                device.ip,
                f"Порт {port.number}/TCP {status}.",
                port.number,
            )
    return [changes[number] for number in sorted(changes)]


def observed_macs(devices: list[Device]) -> dict[str, set[str]]:
    """Собрать все наблюдавшиеся связки IP и MAC в аудите.

    Args:
        devices: Список устройств из одного аудита.

    Returns:
        Множества известных MAC-адресов в нижнем регистре по IP.
    """
    by_ip: dict[str, set[str]] = {}
    for device in devices:
        by_ip.setdefault(device.ip, set()).update(
            mac.lower() for mac in (device.mac, *device.alternate_macs) if mac
        )
    return by_ip


def mac_conflict_message(macs: set[str]) -> str:
    """Описать наблюдение нескольких MAC-адресов у одного IP.

    Args:
        macs: Разные MAC-адреса, наблюдавшиеся для этого IP.

    Returns:
        Сообщение с отсортированным списком наблюдавшихся адресов.
    """
    addresses = ", ".join(sorted(macs))
    return f"На один IP ответили разные MAC-адреса ({addresses})."


def compare(audit: Audit, history: list[Audit]) -> list[Change]:
    """Сравнить результаты завершённых проверок одной подсети.

    Args:
        audit: Текущий аудит.
        history: Предыдущие аудиты от старых к новым. Сравнение учитывает
            проверки с тем же интерфейсом и диапазоном адресов.

    Returns:
        Новые и исчезнувшие устройства, изменения IP, MAC и портов, а также
        впервые наблюдавшиеся или изменившиеся группы MAC на одном IP.
        Смена MAC фиксируется по соседним аудитам с однозначными ответами.
        Исчезновение фиксируется после двух проверок без устройства.
    """
    previous_audits = [
        item
        for item in history
        if item.interface == audit.interface and item.subnet == audit.subnet
    ]
    previous_mac_sets = [
        observed_macs(item.devices) for item in previous_audits
    ]
    previous_macs = previous_mac_sets[-1] if previous_mac_sets else {}
    current_macs = observed_macs(audit.devices)
    primary_macs = {device.ip: device.mac for device in audit.devices}
    changes = [
        Change(
            "mac_conflict", primary_macs[ip], ip, mac_conflict_message(macs)
        )
        for ip, macs in current_macs.items()
        if len(macs) > 1 and macs != previous_macs.get(ip)
    ]
    if not previous_audits:
        return changes

    shared_macs = set()
    for macs_by_ip in [*previous_mac_sets, current_macs]:
        counts = Counter(mac for macs in macs_by_ip.values() for mac in macs)
        shared_macs.update(mac for mac, count in counts.items() if count > 1)

    previous_indexes = [
        _index_devices(item.devices, shared_macs) for item in previous_audits
    ]
    current_devices = _index_devices(audit.devices, shared_macs)
    previous_devices = previous_indexes[-1]
    earlier_devices = previous_indexes[-2] if len(previous_indexes) > 1 else {}
    earlier_macs = previous_mac_sets[-2] if len(previous_mac_sets) > 1 else {}

    for key, device in current_devices.items():
        old_macs = previous_macs.get(device.ip, set())
        new_macs = current_macs[device.ip]
        if len(old_macs) > 1 or len(new_macs) > 1:
            continue
        mac_changed = (
            len(old_macs) == len(new_macs) == 1 and old_macs != new_macs
        )
        if mac_changed:
            old_mac = next(iter(old_macs))
            new_mac = next(iter(new_macs))
            changes.append(
                Change(
                    "mac_changed",
                    device.mac,
                    device.ip,
                    f"MAC-адрес изменился с {old_mac} на {new_mac}.",
                )
            )

        before = previous_devices.get(key)
        if before is None:
            if not mac_changed and key not in earlier_devices:
                changes.append(
                    Change(
                        "new_device",
                        device.mac,
                        device.ip,
                        "Обнаружено новое устройство.",
                    )
                )
            continue

        if len(previous_macs[before.ip]) > 1:
            continue
        if before.ip != device.ip:
            changes.append(
                Change(
                    "ip_changed",
                    device.mac,
                    device.ip,
                    f"IP-адрес изменился с {before.ip} на {device.ip}.",
                )
            )
        past = []
        for index, macs in zip(
            reversed(previous_indexes), reversed(previous_mac_sets)
        ):
            past_device = index.get(key)
            if past_device is None:
                continue
            if len(macs[past_device.ip]) > 1:
                break
            past.append(past_device)
        changes.extend(_port_changes(device, past))

    recent_macs = {
        mac
        for by_ip in (previous_macs, current_macs)
        for macs in by_ip.values()
        for mac in macs
    }
    for key, device in earlier_devices.items():
        if key in previous_devices or key in current_devices:
            continue
        if not key[1] and key[0] in recent_macs:
            continue
        if len(earlier_macs[device.ip]) > 1 or any(
            device.mac.lower() in macs.get(device.ip, ())
            for macs in (previous_macs, current_macs)
        ):
            continue
        changes.append(
            Change(
                "device_missing",
                device.mac,
                device.ip,
                "Устройство не обнаружено в двух проверках подряд.",
            )
        )

    return changes
