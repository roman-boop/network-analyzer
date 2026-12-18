"""Команда запуска графического приложения или консольного меню."""

import argparse
import sys
from pathlib import Path

from .storage import Storage, StorageError


def main(argv: list[str] | None = None) -> int:
    """Запускает выбранный режим с заданными путями к данным и форме.

    Args:
        argv: Аргументы без имени программы. Если списка нет, читаются из
            командной строки.

    Returns:
        Код завершения приложения: 0 при успехе, 1 при ошибке запуска.

    Raises:
        SystemExit: Аргументы командной строки некорректны либо запрошена
            справка.
    """
    parser = argparse.ArgumentParser(description="Анализатор локальной сети")
    parser.add_argument("--cli", action="store_true", help="консольное меню")
    parser.add_argument("--data-dir", type=Path, help="каталог данных")
    parser.add_argument("--reports", type=Path, help="файл истории и журнала")
    parser.add_argument("--settings", type=Path, help="файл настроек")
    parser.add_argument("--ui", type=Path, help="файл формы Qt Designer")
    args = parser.parse_args(argv)
    if args.cli and args.ui is not None:
        parser.error("--ui используется только в графическом режиме")

    try:
        storage = Storage(
            args.data_dir,
            reports_path=args.reports,
            settings_path=args.settings,
        )
        if args.cli:
            from .cli import run_cli

            run_cli(storage)
            return 0

        from .gui import run_gui

        return run_gui(storage=storage, ui_path=args.ui)
    except (ImportError, OSError, StorageError, RuntimeError) as error:
        print(f"Ошибка запуска: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
