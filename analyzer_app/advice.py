"""Рекомендации и ручные меры защиты для локального UFW."""

import re
from dataclasses import dataclass
from ipaddress import IPv4Network, IPv6Address, ip_address, ip_network

from .models import Advice, FirewallReport, FirewallRule

PORT_RANGE = r"[0-9]{1,5}(?::[0-9]{1,5})?"
PORT_PATTERN = re.compile(rf"{PORT_RANGE}(?:,{PORT_RANGE})*(?:/(tcp|udp))?")


@dataclass(frozen=True)
class AccessPlan:
    """Команды для ограничения доступа к одному локальному порту.

    Attributes:
        preview: Показ изменений UFW в режиме dry-run.
        apply: Добавление запрета на входящие TCP-подключения.
        undo: Удаление именно этого запрета после его добавления.
    """

    preview: str
    apply: str
    undo: str


def _listener_family(address: str) -> int | None:
    """Возвращает семейство IP-адреса сетевого сокета.

    Args:
        address: Локальный адрес из списка слушающих сокетов.

    Returns:
        Версия IP для сокета вне loopback или None.
        Адрес IPv4, представленный в IPv6, учитывается как IPv4.
    """
    try:
        parsed = ip_address(address)
    except ValueError:
        return None
    if isinstance(parsed, IPv6Address) and parsed.ipv4_mapped is not None:
        parsed = parsed.ipv4_mapped
    return None if parsed.is_loopback else parsed.version


def _matches(rule: FirewallRule, port: int, family: int) -> bool:
    """Проверить, распространяется ли правило на TCP-порт и все адреса.

    Args:
        rule: Правило UFW с назначением и источником трафика.
        port: Номер локального TCP-порта.
        family: Версия IP, 4 или 6.

    Returns:
        Признак совпадения порта, версии IP и любого адреса источника.
    """
    destination = rule.destination.strip()
    source = rule.source.strip()
    ipv6 = (
        destination.endswith(" (v6)")
        or source.endswith(" (v6)")
        or source == "::/0"
    )
    if family != (6 if ipv6 else 4):
        return False

    destination = destination.removesuffix(" (v6)")
    source = source.removesuffix(" (v6)")
    if source not in {"Anywhere", "0.0.0.0/0", "::/0"}:
        return False
    if destination == "Anywhere":
        return True

    match = PORT_PATTERN.fullmatch(destination)
    if not match or match[1] == "udp":
        return False
    for part in destination.split("/")[0].split(","):
        start, separator, end = part.partition(":")
        if int(start) <= port <= int(end if separator else start):
            return True
    return False


def _allows_any_source(
    rules: list[FirewallRule], port: int, family: int
) -> bool:
    """Определить действие первого подходящего входящего правила.

    Args:
        rules: Правила UFW в порядке применения.
        port: Номер локального TCP-порта.
        family: Версия IP, 4 или 6.

    Returns:
        True, если первое распознанное правило разрешает доступ со всех
        адресов. False, если такого разрешения не найдено.
    """
    for rule in rules:
        action, _, direction = rule.action.upper().partition(" ")
        if direction not in {"", "IN"} or not _matches(rule, port, family):
            continue
        if action in {"DENY", "REJECT", "LIMIT"}:
            return False
        if action == "ALLOW":
            return True
    return False


def can_plan_local_block(report: FirewallReport, port: int) -> bool:
    """Проверяет, можно ли ограничить доступ к видимому IPv4-сокету.

    Args:
        report: Последний отчёт о правилах и локальных сокетах.
        port: Номер TCP-порта, доступ к которому нужно ограничить.

    Returns:
        True при активном UFW и наличии локального сетевого IPv4-сокета.
    """
    return (
        report.status == "active"
        and type(port) is int
        and 1 <= port <= 65535
        and any(
            socket.port == port and _listener_family(socket.address) == 4
            for socket in report.sockets
        )
    )


def _has_exact_deny(
    report: FirewallReport, port: int, source: IPv4Network
) -> bool:
    """Ищет ранее добавленное правило с тем же портом и источником.

    Args:
        report: Правила локального UFW.
        port: Номер проверяемого TCP-порта.
        source: IPv4-адрес или сеть в нормализованном виде.

    Returns:
        True, если в таблице уже есть такой же входящий запрет UFW.
    """
    for rule in report.rules:
        if (
            rule.action.upper() not in {"DENY", "DENY IN"}
            or rule.destination.strip() != f"{port}/tcp"
        ):
            continue
        try:
            if ip_network(rule.source.strip()) == source:
                return True
        except ValueError:
            continue
    return False


def plan_local_block(
    report: FirewallReport, port: int, subnet: str, source: str
) -> AccessPlan:
    """Готовит команды ограничения входящего TCP для одного источника.

    Args:
        report: Последняя проверка локального UFW и слушающих сокетов.
        port: Номер слушающего локального TCP-порта.
        subnet: Подтверждённая IPv4-подсеть аудита до 256 адресов.
        source: IPv4-адрес или диапазон CIDR внутри этой подсети.

    Returns:
        Команды проверки, применения и отмены одного входящего запрета.

    Raises:
        ValueError: Нет подходящего сокета, подсеть или источник неверны
            либо в UFW уже существует такой запрет.
    """
    if not can_plan_local_block(report, port):
        raise ValueError("Нужны активный UFW и слушающий локальный порт IPv4.")
    try:
        scope = ip_network(subnet.strip())
    except ValueError as error:
        raise ValueError("Укажите подсеть аудита в формате CIDR.") from error
    if (
        not isinstance(scope, IPv4Network)
        or scope.num_addresses > 256
        or scope.is_loopback
        or scope.is_multicast
    ):
        raise ValueError("Укажите локальную подсеть IPv4 до 256 адресов.")

    try:
        restricted = ip_network(source.strip())
    except ValueError as error:
        raise ValueError("Укажите IPv4-адрес или начало сети CIDR.") from error
    if not isinstance(restricted, IPv4Network) or not restricted.subnet_of(
        scope
    ):
        raise ValueError("Источник должен находиться в подсети аудита.")
    if restricted.network_address.is_unspecified:
        raise ValueError("Укажите конкретный IPv4-адрес или сеть источника.")
    if _has_exact_deny(report, port, restricted):
        raise ValueError("Такой входящий запрет уже есть в правилах UFW.")

    address = (
        restricted.network_address
        if restricted.prefixlen == 32
        else restricted
    )
    rule = f"deny in proto tcp from {address} to any port {port}"
    return AccessPlan(
        preview=f"sudo ufw --dry-run insert 1 {rule}",
        apply=f"sudo ufw insert 1 {rule}",
        undo=f"sudo ufw delete {rule}",
    )


def recommend(report: FirewallReport) -> list[Advice]:
    """Предложить ограничение входящего доступа для видимых правил UFW.

    Args:
        report: Состояние UFW, правила и локальные слушающие сокеты.

    Returns:
        Пояснения и команды для ручного применения. Команды формируются
        только для портов с явным разрешением доступа со всех адресов.
    """
    if report.status == "inactive":
        return [
            Advice(
                "UFW неактивен. Проверьте, какая система фильтрует "
                "входящие подключения."
            )
        ]
    if report.status != "active":
        return []

    external_ports: dict[int, set[int]] = {}
    for socket in report.sockets:
        if type(socket.port) is not int or not 1 <= socket.port <= 65535:
            continue
        if socket.address == "*":
            families = {4, 6}
        else:
            family = _listener_family(socket.address)
            if family is None:
                continue
            families = {family}
        external_ports.setdefault(socket.port, set()).update(families)

    advice = []
    for port, families in sorted(external_ports.items()):
        if any(
            _allows_any_source(report.rules, port, family)
            for family in families
        ):
            advice.append(
                Advice(
                    f"Локальный порт {port}/TCP слушает сеть. "
                    "В UFW есть правило, которое разрешает входящий доступ "
                    "с любых адресов. "
                    "Применяйте запрет только после проверки, "
                    "что доступ к порту никому не нужен.",
                    f"sudo ufw insert 1 deny in {port}/tcp",
                )
            )

    if not advice:
        advice.append(
            Advice(
                "Среди распознанных правил нет явного разрешения "
                "со всех адресов для найденных слушающих TCP-портов."
            )
        )
    return advice
