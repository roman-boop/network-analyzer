"""Предупреждения по результатам проверки адресов и доступных портов."""

from .changes import mac_conflict_message, observed_macs
from .models import Audit, Change, Device, Profile, Warning
from .services import service_name

ADMIN_PORTS = {22, 2375, 2376, 3389, 5900, 5985, 5986}
LEGACY_PORTS = {21, 110, 139, 143}


def _port_warning(
    device: Device,
    number: int,
    kind: str,
    is_new: bool,
    outside_policy: bool,
) -> Warning | None:
    """Выбрать одно предупреждение для открытого порта.

    Args:
        device: Устройство, на котором доступен порт.
        number: Номер открытого TCP-порта вне разрешённого списка.
        kind: Тип устройства, заданный в профиле.
        is_new: Порт перешёл из закрытого в открытое состояние.
        outside_policy: В профиле есть список разрешённых портов.

    Returns:
        Предупреждение с пояснением или None, если правило не сработало.
    """
    label = f"{number}/TCP (типовое назначение — {service_name(number)})"
    if number == 23:
        level = "high"
        state = "стал доступен" if is_new else "доступен"
        message = (
            f"Порт {label} {state}. "
            "Если на нём работает Telnet, трафик не шифруется."
        )
    elif outside_policy:
        level = "medium"
        message = (
            f"Порт {label} открыт вне разрешённого списка профиля. "
            "Проверьте назначение сервиса и решите, кому нужен доступ."
        )
    elif number in ADMIN_PORTS and (
        kind in {"workstation", "unknown"} or is_new
    ):
        level = "medium"
        message = (
            f"Доступен порт {label}. "
            "Проверьте необходимость административного доступа."
        )
    elif number in LEGACY_PORTS:
        level = "medium"
        message = (
            f"Доступен порт {label}. "
            "Проверьте необходимость сервиса и защиту соединения."
        )
    elif is_new:
        level = "low"
        message = (
            f"Порт {label} стал доступен. Проверьте, ожидалось ли изменение."
        )
    else:
        return None

    return Warning(level, device.mac, device.ip, message, number)


def analyze(
    audit: Audit, changes: list[Change], profiles: dict[str, Profile]
) -> list[Warning]:
    """Сформировать предупреждения для устройств текущего аудита.

    Args:
        audit: Текущий аудит с состояниями портов.
        changes: Изменения устройств и портов с предыдущего аудита.
        profiles: Профили по MAC-адресу или IP, если MAC неизвестен. Непустой
            список разрешённых портов включает проверку остальных портов
            по профилю. Пустой список оставляет только общие правила.

    Returns:
        Предупреждения с уровнем риска, устройством и пояснением правила.
    """
    profiles = {key.lower(): profile for key, profile in profiles.items()}
    new_devices = {
        (item.mac.lower(), item.ip)
        for item in changes
        if item.kind == "new_device"
    }
    new_ports = {
        (item.mac.lower(), item.ip, item.port)
        for item in changes
        if item.kind == "port_opened"
    }
    changed_macs = {
        (item.mac.lower(), item.ip): item.message
        for item in changes
        if item.kind == "mac_changed"
    }

    warnings = []
    macs_by_ip = observed_macs(audit.devices)
    warned_conflicts = set()
    for device in audit.devices:
        mac = device.mac.lower()
        macs = macs_by_ip[device.ip]
        conflict = len(macs) > 1
        if conflict and device.ip in warned_conflicts:
            continue
        profile = None if conflict else profiles.get(mac or device.ip)
        kind = profile.kind if profile else "unknown"
        allowed_ports = set(profile.allowed_ports) if profile else set()

        identity = (mac, device.ip)
        if conflict:
            warned_conflicts.add(device.ip)
            warnings.append(
                Warning(
                    "medium",
                    device.mac,
                    device.ip,
                    f"{mac_conflict_message(macs)} "
                    "Сверьте выдачу DHCP и ARP-таблицу шлюза. "
                    "Проверьте, не назначен ли один IP двум устройствам.",
                )
            )
        elif identity in changed_macs:
            warnings.append(
                Warning(
                    "medium",
                    device.mac,
                    device.ip,
                    f"{changed_macs[identity]} "
                    "Сверьте аренду DHCP и MAC-адрес с инвентарём.",
                )
            )
        elif kind == "unknown" and identity in new_devices:
            warnings.append(
                Warning(
                    "low",
                    device.mac,
                    device.ip,
                    "Обнаружено неизвестное устройство. "
                    "Проверьте, должно ли оно быть в сети.",
                )
            )

        for port in device.open_ports():
            number = port.number
            if number in allowed_ports:
                continue

            warning = _port_warning(
                device,
                number,
                kind,
                (*identity, number) in new_ports,
                bool(allowed_ports),
            )
            if warning is not None:
                warnings.append(warning)

    return warnings
