"""Ручная проверка DNS и сертификата выбранного локального устройства."""

import re
import socket
import ssl
from datetime import datetime, timezone
from ipaddress import IPv4Address, ip_network
from time import monotonic

import dns.exception
import dns.resolver

from .diagnostics import (
    TIMEOUT,
    _certificate_expiry,
    _local_device,
    _peer_certificate,
)
from .models import Audit, Device, Interface
from .network import local_socket


def _dns_name(value: str) -> str:
    """Проверяет имя и переводит международные метки в ASCII для DNS и SNI.

    Args:
        value: Доменное имя из карточки сервиса.

    Returns:
        Нормализованное имя без завершающей точки.

    Raises:
        ValueError: Введён IP, URL или недопустимое доменное имя.
    """
    name = value.strip().removesuffix(".").encode("idna").decode("ascii")
    labels = name.split(".")
    if len(name) > 253 or not all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label, re.I)
        for label in labels
    ) or labels[-1].isdigit():
        raise ValueError("Введите имя сервиса, например demo.test.")
    return name.lower()


def _dns_result(
    name: str, expected: str, server: str, source: str | None
) -> str:
    """Запрашивает IPv4-записи A и сравнивает ответ с выбранным IP.

    Args:
        name: Нормализованное имя сервиса.
        expected: IP выбранного устройства.
        server: Явно заданный DNS-сервер или пустая строка.
        source: Исходный IPv4-адрес для запроса к явному серверу.

    Returns:
        Адрес ответившего сервера, время ответа и результат сравнения
        либо описание ошибки DNS.
    """
    try:
        resolver = dns.resolver.Resolver(configure=not server)
        if server:
            resolver.nameservers = [server]
        resolver.timeout = TIMEOUT
        started = monotonic()
        answer = resolver.resolve(
            f"{name}.", "A", lifetime=TIMEOUT, source=source,
            raise_on_no_answer=False,
        )
    except dns.resolver.NXDOMAIN:
        return "DNS: имя не существует (NXDOMAIN)."
    except dns.exception.Timeout:
        return "DNS: время ожидания ответа истекло."
    except dns.resolver.NoResolverConfiguration:
        return "DNS: системный сервер не настроен. Укажите его IPv4-адрес."
    except (dns.exception.DNSException, OSError) as error:
        return f"DNS: запрос не выполнен ({error})."

    elapsed = (monotonic() - started) * 1000
    prefix = f"DNS ({answer.nameserver}, {elapsed:.0f} мс)"
    if answer.rrset is None:
        return f"{prefix}: у имени нет IPv4-записей A."
    addresses = sorted({record.address for record in answer})
    result = f"{prefix}: {', '.join(addresses)}."
    if expected not in addresses:
        result += f" В ответе нет IP выбранного устройства ({expected})."
    return result


def _tls_result(
    interface: Interface, ip: str, port: int, name: str
) -> list[str]:
    """Проверяет доверие, имя и срок действия TLS-сертификата.

    Args:
        interface: Интерфейс, на котором найдено устройство.
        ip: IPv4-адрес устройства.
        port: TCP-порт HTTPS.
        name: Имя для SNI и проверки сертификата.

    Returns:
        Результат TCP-соединения и сведения о сертификате.
    """
    def connect() -> socket.socket:
        """Подключается к выбранному локальному адресу и отдаёт сокет."""
        sock = local_socket(interface, TIMEOUT)
        try:
            sock.connect((ip, port))
        except OSError:
            sock.close()
            raise
        return sock

    try:
        sock = connect()
    except OSError as error:
        return [f"Соединение {ip}:{port}: {error}."]

    result = [f"Соединение {ip}:{port}: установлено."]
    try:
        with sock:
            context = ssl.create_default_context()
            with context.wrap_socket(sock, server_hostname=name) as secure:
                certificate = secure.getpeercert(binary_form=True)
        result.append("TLS: имя и цепочка доверия подтверждены.")
    except ssl.SSLCertVerificationError as error:
        result.append(f"TLS: сертификат не прошёл проверку "
                      f"({error.verify_message}).")
        try:
            with connect() as sock:
                certificate = _peer_certificate(sock, name)
        except (OSError, ValueError) as error:
            return [*result, f"TLS: срок действия недоступен ({error})."]
    except OSError as error:
        return [*result, f"TLS: рукопожатие не завершилось ({error})."]

    try:
        expires = _certificate_expiry(certificate)
    except RuntimeError as error:
        return [*result, f"TLS: {error}"]
    date = f"{expires:%d.%m.%Y %H:%M UTC}"
    if expires <= datetime.now(timezone.utc):
        return [*result, f"TLS: срок действия истёк {date}."]
    return [*result, f"TLS: срок действия до {date}."]


def check_service(
    audit: Audit, device: Device, name: str, port: int, dns_server: str
) -> str:
    """Проверяет DNS и, по запросу, TLS одного устройства из аудита.

    Args:
        audit: Завершённый аудит локальной IPv4-подсети.
        device: Выбранное устройство из аудита.
        name: Доменное имя сервиса.
        port: Порт для TLS, либо 0, чтобы проверить только DNS.
        dns_server: IPv4 локального DNS-сервера или пустая строка для
            использования системной конфигурации.

    Returns:
        Текст диагностики с отдельными результатами каждого этапа.

    Raises:
        ValueError: Неверное имя, порт, сервер или область аудита.
        RuntimeError: Не удалось получить сведения об интерфейсах.
    """
    name = _dns_name(name)
    if not 0 <= port <= 65535:
        raise ValueError("Допустимый порт TLS — от 1 до 65535.")
    target, interface = _local_device(audit, device)
    server = dns_server.strip()
    if server and IPv4Address(server) not in ip_network(interface.network):
        raise ValueError("DNS-сервер должен быть в локальной подсети.")
    source = interface.address if server else None
    lines = [_dns_result(name, target.ip, server, source)]
    if port:
        lines.extend(_tls_result(interface, target.ip, port, name))
    return "\n".join(lines)
