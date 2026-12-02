"""Початкове заповнення бази з data/seed.json в одній транзакції.

Запуск із кореня репозиторію: python -m labs.lab03.seed
"""

import json
import logging
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from labs.lab03.database import get_connection, initialize_database
from labs.lab03.schemas import RecordCreate

SEED_PATH = Path(__file__).resolve().parent / "data" / "seed.json"
EXPECTED_CATEGORIES = 3
EXPECTED_RECORDS = 8

logger = logging.getLogger(__name__)


class SeedCategory(BaseModel):
    """Категорія з початкових даних (id задано явно)."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    id: int = Field(gt=0)
    name: str = Field(min_length=2, max_length=40)


class SeedData(BaseModel):
    """Структура seed.json: категорії та записи."""

    model_config = ConfigDict(extra="forbid")

    categories: list[SeedCategory] = Field(
        min_length=EXPECTED_CATEGORIES, max_length=EXPECTED_CATEGORIES
    )
    records: list[RecordCreate] = Field(
        min_length=EXPECTED_RECORDS, max_length=EXPECTED_RECORDS
    )


def load_seed(path: Path = SEED_PATH) -> SeedData:
    """Прочитати та перевірити seed.json."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    return SeedData.model_validate(raw)


def seed_database(data: SeedData) -> str:
    """Заповнити порожню базу; повернути повідомлення про результат."""
    initialize_database()
    with closing(get_connection()) as connection:
        existing = connection.execute(
            "SELECT (SELECT COUNT(*) FROM categories) + "
            "(SELECT COUNT(*) FROM records)"
        ).fetchone()[0]
        if existing:
            return "База вже містить дані - початкове заповнення пропущено."
        with connection:  # одна транзакція: усе або нічого
            connection.executemany(
                "INSERT INTO categories (id, name) VALUES (?, ?)",
                [(c.id, c.name) for c in data.categories],
            )
            connection.executemany(
                "INSERT INTO records "
                "(code, title, category_id, value, status) "
                "VALUES (?, ?, ?, ?, ?)",
                [
                    (r.code, r.title, r.category_id, r.value, r.status)
                    for r in data.records
                ],
            )
    return (
        f"Додано категорій: {len(data.categories)}, "
        f"записів: {len(data.records)}."
    )


def main() -> int:
    """Точка входу; повертає код завершення."""
    logging.basicConfig(
        level=logging.INFO, format="[%(levelname)s] %(message)s"
    )
    try:
        data = load_seed()
        print(seed_database(data))
    except FileNotFoundError:
        print(f"Помилка: не знайдено файл {SEED_PATH.name}", file=sys.stderr)
        return 1
    except json.JSONDecodeError as error:
        print(
            f"Помилка: некоректний JSON (рядок {error.lineno})",
            file=sys.stderr,
        )
        return 1
    except ValidationError as error:
        print(
            f"Помилка: некоректні початкові дані "
            f"({error.error_count()} помилок)",
            file=sys.stderr,
        )
        return 1
    except sqlite3.IntegrityError:
        logger.exception("Seed transaction rolled back")
        print(
            "Помилка: дані порушують обмеження бази; жоден запис не додано.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
