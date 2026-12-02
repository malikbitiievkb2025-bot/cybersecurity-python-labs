"""ЛР №2: точка входу з командами demo та analyze.

Приклади (з кореня репозиторію):
    python -m labs.lab02.main demo
    python -m labs.lab02.main analyze \
        --log-file labs/lab02/data/data_v01/access.log \
        --output labs/lab02/data/web_analysis_report.json
"""

import argparse
import logging
import sys
from pathlib import Path

from labs.lab02 import task1, task2
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

DEFAULT_LOG = Path("labs/lab02/data/data_v01/access.log")
DEFAULT_OUTPUT = Path("labs/lab02/data/web_analysis_report.json")


def positive_int(value: str) -> int:
    """Тип argparse: ціле число > 0."""
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("очікується ціле число > 0")
    return number


def http_status(value: str) -> int:
    """Тип argparse: код статусу HTTP 100-599."""
    number = int(value)
    if not 100 <= number <= 599:
        raise argparse.ArgumentTypeError("код статусу має бути 100-599")
    return number


def timestamp(value: str):
    """Тип argparse: дата й час у форматі 'YYYY-MM-DD HH:MM:SS'."""
    try:
        return task2.parse_time(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError(
            "формат часу: 'YYYY-MM-DD HH:MM:SS'"
        ) from error


def build_parser() -> argparse.ArgumentParser:
    """Створити розбирач аргументів командного рядка."""
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab02.main",
        description="ЛР №2, варіант 1: ООП-демо та аналізатор access.log",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("demo", help="демонстрація класів завдання 1")

    analyze = commands.add_parser(
        "analyze", help="аналіз журналу веб-сервера (завдання 2)"
    )
    analyze.add_argument(
        "--log-file", type=Path, default=DEFAULT_LOG, help="шлях до access.log"
    )
    analyze.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help="шлях до файлу звіту",
    )
    analyze.add_argument(
        "--min-status",
        type=http_status,
        default=400,
        help="мінімальний статус помилки (типово 400)",
    )
    analyze.add_argument(
        "--top",
        type=positive_int,
        default=5,
        help="кількість IP у рейтингу (типово 5)",
    )
    analyze.add_argument(
        "--format",
        choices=("json", "csv"),
        default="json",
        help="формат звіту",
    )
    analyze.add_argument(
        "--start",
        type=timestamp,
        help="початок інтервалу 'YYYY-MM-DD HH:MM:SS'",
    )
    analyze.add_argument(
        "--end", type=timestamp, help="кінець інтервалу 'YYYY-MM-DD HH:MM:SS'"
    )
    analyze.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="детальне логування (DEBUG)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Розібрати аргументи та виконати команду; повернути код виходу."""
    args = build_parser().parse_args(argv)
    level = logging.DEBUG if getattr(args, "verbose", False) else logging.INFO
    logging.basicConfig(level=level, format="[%(levelname)s] %(message)s")
    print(f"{STUDENT_NAME}, {GROUP_NAME}, варіант {VARIANT_NUMBER}")

    if args.command == "demo":
        task1.demo()
        return 0

    if args.start and args.end and args.start > args.end:
        logging.error("--start must not be later than --end")
        return 2
    try:
        task2.run_analysis(
            args.log_file,
            args.output,
            min_status=args.min_status,
            top=args.top,
            fmt=args.format,
            start=args.start,
            end=args.end,
        )
    except FileNotFoundError:
        logging.error("Log file not found: %s", args.log_file)
        return 1
    except PermissionError:
        logging.error("Permission denied: %s", args.log_file)
        return 1
    except UnicodeDecodeError:
        logging.error("Log file is not valid UTF-8 text: %s", args.log_file)
        return 1
    except IsADirectoryError:
        logging.error("Expected a file, got a directory: %s", args.log_file)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
