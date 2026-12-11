"""Чтение локальных правил UFW и списка слушающих сокетов."""

import os
import re
import shutil
import subprocess

from .models import FirewallReport, FirewallRule, ListeningSocket

_RULE = re.compile(
    r"^\s*(.*?)\s{2,}((?:ALLOW|DENY|REJECT|LIMIT)(?: (?:IN|OUT|FWD))?)"
    r"\s{2,}(.*?)\s*$"
)


def _run(name: str, *args: str) -> subprocess.CompletedProcess:
    """Запускает системную команду чтения с предсказуемой локалью.

    Args:
        name: Имя утилиты для поиска в PATH.
        *args: Фиксированные аргументы команды чтения.

    Returns:
        Завершившийся процесс с stdout и stderr в виде строк.

    Raises:
        FileNotFoundError: Утилита отсутствует в PATH.
        OSError: Система не смогла запустить команду.
        subprocess.CalledProcessError: Команда сообщила об ошибке.
        subprocess.TimeoutExpired: Команда превысила лимит времени.
    """
    executable = shutil.which(name)
    if executable is None:
        raise FileNotFoundError(name)
    return subprocess.run(
        [executable, *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=4,
        env={**os.environ, "LC_ALL": "C"},
        check=True,
    )


def _parse_ufw(output: str) -> tuple[str, list[FirewallRule], str]:
    """Разбирает статус и таблицу правил из вывода UFW.

    Args:
        output: Стандартный вывод команды ufw status verbose.

    Returns:
        Код состояния, список распознанных правил и описание результата.
    """
    lines = output.splitlines()
    status = next(
        (
            line.partition(":")[2].strip()
            for line in lines
            if line.startswith("Status:")
        ),
        "",
    )
    if status == "inactive":
        return "inactive", [], "UFW выключен."
    if status != "active":
        return "unsupported", [], "Не удалось распознать формат ответа UFW."

    rules = []
    unparsed = False
    in_rules = False
    for line in lines:
        if line.strip().startswith("--"):
            in_rules = True
            continue
        if not in_rules or not line.strip():
            continue
        match = _RULE.fullmatch(line)
        if match is None:
            unparsed = True
            continue
        destination, action, source = match.groups()
        source = source.split(" #", 1)[0].strip()
        rules.append(FirewallRule(destination.strip(), action, source))
    if unparsed:
        return (
            "unsupported",
            rules,
            "Формат части правил UFW не удалось распознать.",
        )
    return "active", rules, "UFW включён."


def _ufw() -> tuple[str, list[FirewallRule], str]:
    """Читает доступное состояние UFW для создания отчёта.

    Returns:
        Код состояния, распознанные правила и пояснение результата.
    """
    try:
        result = _run("ufw", "status", "verbose")
    except FileNotFoundError:
        return "unavailable", [], "UFW не установлен."
    except PermissionError:
        return "denied", [], "Нет прав для запуска UFW."
    except subprocess.TimeoutExpired:
        return "error", [], "Превышено время ожидания ответа UFW."
    except subprocess.CalledProcessError as error:
        reason = " ".join((error.stderr or "", error.stdout or "")).strip()
        permission_errors = (
            "need to be root",
            "must be root",
            "permission denied",
            "operation not permitted",
        )
        if any(message in reason.casefold() for message in permission_errors):
            return "denied", [], "Для чтения UFW нужны права администратора."
        return "error", [], f"Ошибка UFW: {reason or error.returncode}"
    except OSError as error:
        return "error", [], f"Не удалось запустить UFW: {error}"
    return _parse_ufw(result.stdout)


def _parse_sockets(output: str) -> list[ListeningSocket]:
    """Извлекает уникальные адреса и порты слушающих TCP-сокетов.

    Args:
        output: Стандартный вывод команды ss -H -ltn.

    Returns:
        Сокеты, отсортированные по порту и адресу.
    """
    sockets = []
    seen = set()
    for line in output.splitlines():
        columns = line.split()
        if len(columns) < 5 or columns[0] != "LISTEN":
            continue
        address, _, port = columns[3].rpartition(":")
        if not port.isdecimal() or not 1 <= int(port) <= 65535:
            continue
        key = (address.strip("[]"), int(port))
        if key not in seen:
            sockets.append(ListeningSocket(*key))
            seen.add(key)
    return sorted(sockets, key=lambda socket: (socket.port, socket.address))


def inspect_firewall() -> FirewallReport:
    """Составляет локальный отчёт по правилам UFW и TCP-сокетам.

    Returns:
        Состояние UFW, доступные правила, сокеты и сообщения диагностики.
    """
    status, rules, note = _ufw()
    sockets = []
    try:
        result = _run("ss", "-H", "-ltn")
        sockets = _parse_sockets(result.stdout)
        if result.stderr.strip():
            note += f" Утилита ss сообщила: {result.stderr.strip()}"
    except FileNotFoundError:
        note += " Утилита ss не найдена."
    except subprocess.TimeoutExpired:
        note += " Превышено время ожидания ответа ss."
    except subprocess.CalledProcessError:
        note += " Утилита ss не смогла прочитать слушающие TCP-сокеты."
    except OSError as error:
        note += f" Не удалось прочитать слушающие TCP-сокеты: {error}"
    return FirewallReport(status, rules, sockets, note)
