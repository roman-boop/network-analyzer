"""Справочник портов и названия профилей устройств."""

PROFILE_NAMES = {
    "unknown": "Неизвестное устройство",
    "workstation": "Рабочая станция",
    "server": "Сервер",
    "network": "Сетевое оборудование",
}

SERVICES = {
    20: "FTP (данные)",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    111: "rpcbind",
    135: "MS RPC",
    139: "NetBIOS",
    143: "IMAP",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    587: "SMTP Submission",
    631: "IPP",
    636: "LDAPS",
    993: "IMAPS",
    995: "POP3S",
    1433: "MS SQL Server",
    2049: "NFS",
    2375: "Docker API",
    2376: "Docker API (TLS)",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    5985: "WinRM",
    5986: "WinRM (HTTPS)",
    6379: "Redis",
    8080: "HTTP (альтернативный)",
    8443: "HTTPS (альтернативный)",
    9200: "Elasticsearch",
    27017: "MongoDB",
}


def service_name(port: int) -> str:
    """Вернуть типовое назначение TCP-порта из справочника.

    Args:
        port: Номер TCP-порта.

    Returns:
        Название типового сервиса или строка «Неизвестный сервис».
    """
    return SERVICES.get(port, "Неизвестный сервис")
