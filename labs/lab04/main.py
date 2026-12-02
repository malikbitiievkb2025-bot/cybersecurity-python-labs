"""CLI: перегляд запису CVE з NVD і формування JSON-звіту.

Приклади (з кореня репозиторію):
    python -m labs.lab04.main --cve CVE-2099-10001 \
        --input labs/lab04/data/nvd_sample.json
    python -m labs.lab04.main --cve CVE-2021-44228

Коди завершення: 0 - звіт сформовано; 1 - помилка отримання, читання
чи перевірки даних; 2 - неправильні аргументи або номер варіанта.
"""

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

import requests

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER

CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")

EXIT_OK = 0
EXIT_DATA_ERROR = 1
EXIT_USAGE_ERROR = 2


def cve_identifier(value: str) -> str:
    """Тип argparse: повний збіг із CVE-YYYY-NNNN (з урахуванням регістру)."""
    if not CVE_PATTERN.fullmatch(value):
        raise argparse.ArgumentTypeError(
            "очікується ідентифікатор у форматі CVE-YYYY-NNNN"
        )
    return value


def build_parser() -> argparse.ArgumentParser:
    """Створити розбирач аргументів."""
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab04.main",
        description="Звіт про вразливість із NVD CVE API 2.0",
    )
    parser.add_argument(
        "--cve",
        required=True,
        type=cve_identifier,
        help="ідентифікатор, наприклад CVE-2021-44228",
    )
    parser.add_argument(
        "--input",
        type=Path,
        help="локальна відповідь NVD у JSON (без мережевих запитів)",
    )
    return parser


def load_response(path: Path) -> Any:
    """Прочитати UTF-8 JSON-файл із відповіддю NVD."""
    return json.loads(path.read_text(encoding="utf-8"))


def error(message: str) -> None:
    """Вивести повідомлення про помилку у stderr."""
    print(f"Помилка: {message}", file=sys.stderr)


def obtain_payload(args: argparse.Namespace) -> Any:
    """Отримати відповідь із файла або з NVD."""
    if args.input is not None:
        return load_response(args.input)
    return api_client.fetch_response(args.cve)


def main(argv: list[str] | None = None) -> int:
    """Точка входу; повертає код завершення."""
    args = build_parser().parse_args(argv)
    if not analysis.is_valid_variant(VARIANT_NUMBER):
        error("VARIANT_NUMBER у shared/student.py має бути цілим 1-15")
        return EXIT_USAGE_ERROR

    try:
        payload = obtain_payload(args)
    except FileNotFoundError:
        error(f"файл не знайдено: {args.input}")
        return EXIT_DATA_ERROR
    except (PermissionError, IsADirectoryError):
        error(f"не вдалося прочитати файл: {args.input}")
        return EXIT_DATA_ERROR
    except UnicodeDecodeError:
        error("файл не є текстом у кодуванні UTF-8")
        return EXIT_DATA_ERROR
    except requests.exceptions.JSONDecodeError:
        error("відповідь NVD не є коректним JSON")
        return EXIT_DATA_ERROR
    except json.JSONDecodeError as exc:
        error(f"некоректний JSON у файлі (рядок {exc.lineno})")
        return EXIT_DATA_ERROR
    except requests.exceptions.Timeout:
        error("перевищено час очікування відповіді NVD")
        return EXIT_DATA_ERROR
    except requests.exceptions.ConnectionError:
        error("не вдалося з'єднатися з NVD")
        return EXIT_DATA_ERROR
    except requests.exceptions.HTTPError as exc:
        code = exc.response.status_code if exc.response is not None else "?"
        error(f"NVD повернув HTTP-помилку {code}")
        return EXIT_DATA_ERROR
    except api_client.UnexpectedStatusError as exc:
        error(f"неочікуваний статус відповіді NVD: {exc.status_code}")
        return EXIT_DATA_ERROR
    except requests.exceptions.RequestException:
        error("помилка мережевого запиту до NVD")
        return EXIT_DATA_ERROR

    try:
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, VARIANT_NUMBER)
    except ValueError as exc:
        error(f"некоректна структура даних: {exc}")
        return EXIT_DATA_ERROR

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
