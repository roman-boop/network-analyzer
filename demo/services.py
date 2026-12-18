"""Два учебных сервиса для изолированной сети из двух ВМ."""

import argparse
import socketserver
import ssl
from http.server import BaseHTTPRequestHandler, HTTPServer
from ipaddress import IPv4Address
from threading import Thread

import dns.exception
import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype
import dns.rrset


def dns_reply(packet: bytes, address: str, other_ip: str) -> bytes:
    """Формирует ответ учебной зоны demo.test.

    Args:
        packet: Один обычный DNS-запрос.
        address: IPv4 машины, на которой запущен HTTPS.
        other_ip: Учебное значение для проверки несовпадения адреса.

    Returns:
        DNS-ответ в сетевом формате.
    """
    query = dns.message.from_wire(packet)
    reply = dns.message.make_response(query)
    if len(query.question) != 1:
        reply.set_rcode(dns.rcode.FORMERR)
        return reply.to_wire()
    question = query.question[0]
    name = question.name.to_text().lower()
    addresses = {
        "demo.test.": address,
        "mismatch.demo.test.": address,
        "other.demo.test.": other_ip,
    }
    reply.flags |= dns.flags.AA
    if name not in addresses:
        reply.set_rcode(dns.rcode.NXDOMAIN)
    elif question.rdtype == dns.rdatatype.A:
        reply.answer.append(
            dns.rrset.from_text(name, 30, "IN", "A", addresses[name])
        )
    return reply.to_wire()


def local_ipv4(value: str) -> str:
    """Проверяет, что адрес относится к частной или петлевой сети.

    Args:
        value: Введённый IPv4-адрес.

    Returns:
        Каноническая запись IPv4.

    Raises:
        argparse.ArgumentTypeError: Некорректный или неподходящий адрес.
    """
    try:
        ip = IPv4Address(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("Нужен IPv4-адрес.") from error
    if not ip.is_private or ip.is_unspecified or ip.is_reserved:
        raise argparse.ArgumentTypeError("Используйте частный IPv4-адрес.")
    return str(ip)


def run(address, other_ip, dns_port, tls_port, certificate, key):
    """Запускает DNS и HTTPS на явно заданном адресе стенда.

    Args:
        address: IPv4 адрес тестовой ВМ.
        other_ip: Подставной ответ для имени other.demo.test.
        dns_port: UDP-порт учебного DNS.
        tls_port: TCP-порт HTTPS.
        certificate: Путь к сертификату стенда.
        key: Путь к ключу сертификата стенда.
    """
    class DNSHandler(socketserver.BaseRequestHandler):
        """Отвечает на один запрос из учебной зоны."""

        def handle(self):
            """Отправляет ответ клиенту, если входной запрос корректен."""
            packet, sock = self.request
            try:
                reply = dns_reply(packet, address, other_ip)
            except dns.exception.DNSException:
                return
            sock.sendto(reply, self.client_address)

    class HTTPSHandler(BaseHTTPRequestHandler):
        """Отдаёт фиксированный текст без доступа к файлам."""

        def do_GET(self):
            """Возвращает короткий ответ тестового HTTPS-сервиса."""
            body = b"Network Analyzer TLS demo\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, key)
    with (
        socketserver.UDPServer((address, dns_port), DNSHandler) as resolver,
        HTTPServer((address, tls_port), HTTPSHandler) as service,
    ):
        service.socket = context.wrap_socket(service.socket, server_side=True)
        worker = Thread(target=resolver.serve_forever)
        worker.start()
        print(
            f"DNS {address}:{dns_port}; HTTPS {address}:{tls_port}", flush=True
        )
        try:
            service.serve_forever()
        finally:
            resolver.shutdown()
            worker.join()


def main():
    """Читает параметры запуска стенда из командной строки."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", type=local_ipv4, required=True)
    parser.add_argument("--other-ip", type=local_ipv4, required=True)
    parser.add_argument("--dns-port", type=int, default=53)
    parser.add_argument("--tls-port", type=int, default=9443)
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    args = parser.parse_args()
    if args.bind == args.other_ip:
        parser.error("--other-ip должен отличаться от --bind")
    if not all(1 <= port <= 65535 for port in (args.dns_port, args.tls_port)):
        parser.error("Номер порта должен быть от 1 до 65535")
    try:
        run(
            args.bind, args.other_ip, args.dns_port, args.tls_port,
            args.cert, args.key,
        )
    except (OSError, ValueError) as error:
        parser.exit(1, f"Ошибка запуска стенда: {error}\n")
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
