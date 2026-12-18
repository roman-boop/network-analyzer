"""Ручная проверка ответа сервиса из последнего аудита."""

import socket
import ssl
import subprocess
from collections.abc import Callable
from datetime import datetime, timezone
from ipaddress import IPv4Network, ip_address, ip_network
from time import monotonic

from .models import Audit, Device, Interface
from .network import list_interfaces, local_socket

TIMEOUT = 2
MAX_REPLY = 16384


def _reply(
    sock: socket.socket,
    finished: Callable[[bytes], bool],
    deadline: float,
) -> bytes:
    """Читает ответ сервиса с общим тайм-аутом и ограничением размера.

    Args:
        sock: Подключённый TCP-сокет.
        finished: Предикат, проверяющий полноту полученного ответа.
        deadline: Предельное значение монотонных часов в секундах.

    Returns:
        Полученный ответ вместе с байтами последнего блока чтения.

    Raises:
        TimeoutError: Истёк тайм-аут чтения.
        ValueError: Ответ оборвался или превысил лимит.
        OSError: Ошибка сокета.
    """
    data = b""
    while len(data) < MAX_REPLY and not finished(data):
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise TimeoutError("Сервис не ответил вовремя.")
        sock.settimeout(remaining)
        chunk = sock.recv(min(4096, MAX_REPLY - len(data)))
        if not chunk:
            break
        data += chunk
    if not finished(data):
        raise ValueError("Сервис не прислал ожидаемый ответ.")
    return data


def _http(sock: socket.socket, device: Device, port: int) -> str:
    """Отправляет запрос HEAD и читает заголовки ответа.

    Args:
        sock: TCP-сокет, подключённый к проверяемому порту.
        device: Устройство, чей адрес нужен для заголовка Host.
        port: Номер проверяемого порта.

    Returns:
        Строка состояния и заголовки HTTP с переводами строк LF.

    Raises:
        TimeoutError: Сервер не ответил вовремя.
        ValueError: Сервер не вернул ожидаемые HTTP-заголовки.
        OSError: Ошибка сетевого соединения.
    """
    deadline = monotonic() + TIMEOUT
    request = (
        f"HEAD / HTTP/1.1\r\nHost: {device.ip}:{port}\r\n"
        "Connection: close\r\n\r\n"
    )
    sock.sendall(request.encode("ascii"))
    data = _reply(sock, lambda value: b"\r\n\r\n" in value, deadline)
    headers = data.split(b"\r\n\r\n", 1)[0]
    if not headers.startswith(b"HTTP/"):
        raise ValueError("Сервис ответил в формате, отличном от HTTP.")
    return headers.decode("iso-8859-1").replace("\r\n", "\n")


def _ssh_line(data: bytes) -> bytes:
    """Ищет завершённую строку идентификации SSH.

    Args:
        data: Уже прочитанная часть ответа сервера.

    Returns:
        Строка с префиксом SSH- без перевода строки или пустые байты.
    """
    # Сервер может прислать несколько строк перед SSH-идентификатором.
    for line in data.split(b"\n")[:-1]:
        if line.startswith(b"SSH-"):
            return line.rstrip(b"\r")
    return b""


def _ssh(sock: socket.socket) -> str:
    """Читает строку идентификации сервера SSH.

    Args:
        sock: TCP-сокет, подключённый к проверяемому порту.

    Returns:
        Строка идентификации без перевода строки.

    Raises:
        TimeoutError: Сервер не ответил вовремя.
        ValueError: В ответе нет завершённой строки идентификации.
        OSError: Ошибка сетевого соединения.
    """
    data = _reply(sock, _ssh_line, monotonic() + TIMEOUT)
    return _ssh_line(data).decode("ascii", errors="replace")


def _tls(sock: socket.socket, device: Device) -> str:
    """Читает дату окончания действия предъявленного сертификата.

    Args:
        sock: TCP-сокет, подключённый к проверяемому TLS-порту.
        device: Устройство, имя или адрес которого используется для SNI.

    Returns:
        Срок действия сертификата в UTC.

    Raises:
        OSError: Ошибка TLS-соединения.
        ValueError: Сервер не предъявил сертификат.
        RuntimeError: Срок действия не удалось прочитать через OpenSSL.
    """
    certificate = _peer_certificate(sock, device.hostname or device.ip)
    expires_at = _certificate_expiry(certificate)
    return f"Срок действия до {expires_at:%d.%m.%Y %H:%M:%S UTC}."


def _peer_certificate(sock: socket.socket, name: str) -> bytes:
    """Читает сертификат без проверки доверия и без передачи HTTP-данных.

    Args:
        sock: Подключённый TCP-сокет.
        name: Имя сервиса для SNI.

    Returns:
        Сертификат сервиса в DER.

    Raises:
        OSError: Не удалось выполнить TLS-рукопожатие.
        ValueError: Сервер не предъявил сертификат.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with context.wrap_socket(sock, server_hostname=name) as secure:
        certificate = secure.getpeercert(binary_form=True)
    if not certificate:
        raise ValueError("Сервис не прислал TLS-сертификат.")
    return certificate


def _certificate_expiry(certificate: bytes) -> datetime:
    """Возвращает срок действия DER-сертификата в UTC.

    Args:
        certificate: Сертификат в DER.

    Returns:
        Дата окончания действия.

    Raises:
        RuntimeError: OpenSSL недоступен или не смог прочитать дату.
    """
    try:
        result = subprocess.run(
            ["openssl", "x509", "-inform", "DER", "-noout", "-enddate"],
            input=certificate,
            capture_output=True,
            timeout=TIMEOUT,
            check=True,
        )
    except FileNotFoundError as error:
        raise RuntimeError(
            "Установите openssl для просмотра TLS-сертификатов."
        ) from error
    except (OSError, subprocess.SubprocessError) as error:
        raise RuntimeError(
            "Не удалось прочитать срок действия TLS-сертификата."
        ) from error
    try:
        _, expiry = result.stdout.decode("ascii").strip().split("=", 1)
        expires_at = datetime.fromtimestamp(
            ssl.cert_time_to_seconds(expiry), tz=timezone.utc
        )
    except (ValueError, OverflowError, OSError) as error:
        raise RuntimeError("Некорректная дата в сертификате.") from error
    return expires_at


def diagnose(audit: Audit, device: Device, port: int, kind: str) -> str:
    """Запрашивает диагностические сведения у найденного сервиса.

    Args:
        audit: Завершённый аудит локальной IPv4-подсети.
        device: Устройство из аудита.
        port: Номер TCP-порта, ранее отмеченного открытым.
        kind: Вид диагностики: http, tls или ssh.

    Returns:
        HTTP-заголовки, срок действия TLS-сертификата или строка SSH.

    Raises:
        ValueError: Неизвестный вид диагностики, недопустимое устройство
            или порт, неподходящая подсеть или неожиданный ответ сервиса.
        RuntimeError: Ошибка системной команды или сетевого соединения.
    """
    if kind not in {"http", "tls", "ssh"}:
        raise ValueError("Неизвестный вид диагностики.")
    scanned_device, interface = _local_device(audit, device, port)

    try:
        with local_socket(interface, TIMEOUT) as sock:
            sock.connect((scanned_device.ip, port))
            if kind == "http":
                result = _http(sock, scanned_device, port)
            elif kind == "tls":
                result = _tls(sock, scanned_device)
            else:
                result = _ssh(sock)
    except TimeoutError as error:
        raise RuntimeError("Сервис не ответил вовремя.") from error
    except OSError as error:
        raise RuntimeError(f"Ошибка соединения: {error}") from error

    return "".join(
        char for char in result if char.isprintable() or char in "\n\t"
    )


def _local_device(
    audit: Audit, device: Device, port: int | None = None
) -> tuple[Device, Interface]:
    """Находит устройство аудита и проверяет подключение его подсети.

    Args:
        audit: Завершённый локальный аудит.
        device: Выбранное устройство.
        port: Если задан, порт должен быть отмечен открытым в аудите.

    Returns:
        Устройство из аудита и соответствующий активный интерфейс.

    Raises:
        ValueError: Устройство отсутствует или подсеть недоступна.
        RuntimeError: Не удалось получить список интерфейсов.
    """
    scanned_device = next(
        (
            item
            for item in audit.devices
            if (item.ip, item.mac) == (device.ip, device.mac)
        ),
        None,
    )
    if scanned_device is None:
        raise ValueError(
            "Выберите устройство из результатов аудита."
        )

    if port is not None and not any(
        item.number == port for item in scanned_device.open_ports()
    ):
        raise ValueError("Выберите открытый порт из результатов аудита.")

    subnet = ip_network(audit.subnet)
    if not isinstance(subnet, IPv4Network) or subnet.num_addresses > 256:
        raise ValueError("Нужен результат аудита локальной IPv4-подсети.")
    if ip_address(scanned_device.ip) not in subnet:
        raise ValueError(
            "Адрес устройства находится за пределами подсети аудита."
        )
    interface = next(
        (
            item
            for item in list_interfaces()
            if item.name == audit.interface
            and subnet.subnet_of(ip_network(item.network))
        ),
        None,
    )
    if interface is None:
        raise ValueError(
            "Подсеть аудита больше не подключена к выбранному интерфейсу."
        )

    return scanned_device, interface
