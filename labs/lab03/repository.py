"""Шар доступу до даних: параметризовані SQL-запити до SQLite.

Модуль не залежить від FastAPI. Очікувані ситуації повідомляються
винятками NotFoundError і ConflictError, які шар API перетворює на
HTTP-коди 404 і 409.
"""

import sqlite3
from collections.abc import Iterable
from contextlib import closing
from typing import Any

from labs.lab03.database import get_connection

RECORD_SELECT = """
    SELECT r.id, r.code, r.title, r.category_id, r.value, r.status,
           c.name AS category_name
    FROM records AS r
    JOIN categories AS c ON c.id = r.category_id
"""
RECORD_FIELDS = ("code", "title", "category_id", "value", "status")


class NotFoundError(Exception):
    """Запис або категорія не існує."""


class ConflictError(Exception):
    """Порушення унікальності або спроба видалити непорожню категорію."""


def _connect() -> sqlite3.Connection:
    connection = get_connection()
    connection.row_factory = sqlite3.Row
    return connection


def _record_values(data: dict[str, Any]) -> tuple:
    return tuple(data[name] for name in RECORD_FIELDS)


def _ensure_category(connection: sqlite3.Connection, category_id: int):
    row = connection.execute(
        "SELECT 1 FROM categories WHERE id = ?", (category_id,)
    ).fetchone()
    if row is None:
        raise NotFoundError(f"Категорію {category_id} не знайдено")


def _fetch_record(connection: sqlite3.Connection, record_id: int) -> dict:
    row = connection.execute(
        RECORD_SELECT + " WHERE r.id = ?", (record_id,)
    ).fetchone()
    if row is None:
        raise NotFoundError(f"Запис {record_id} не знайдено")
    return dict(row)


def _is_unique_error(error: sqlite3.IntegrityError) -> bool:
    return "UNIQUE" in str(error)


# --- Категорії --------------------------------------------------------


def list_categories() -> list[dict]:
    """Усі категорії за зростанням id."""
    with closing(_connect()) as connection:
        rows = connection.execute(
            "SELECT id, name FROM categories ORDER BY id"
        ).fetchall()
    return [dict(row) for row in rows]


def create_category(name: str) -> dict:
    """Створити категорію; дублікат назви - ConflictError."""
    with closing(_connect()) as connection:
        try:
            with connection:
                cursor = connection.execute(
                    "INSERT INTO categories (name) VALUES (?)", (name,)
                )
        except sqlite3.IntegrityError as error:
            if _is_unique_error(error):
                raise ConflictError(f"Категорія '{name}' вже існує") from error
            raise
        return {"id": cursor.lastrowid, "name": name}


def delete_category(category_id: int) -> None:
    """Видалити порожню категорію."""
    with closing(_connect()) as connection, connection:
        _ensure_category(connection, category_id)
        used = connection.execute(
            "SELECT COUNT(*) FROM records WHERE category_id = ?",
            (category_id,),
        ).fetchone()[0]
        if used:
            raise ConflictError(
                f"Категорія {category_id} містить записи ({used})"
            )
        connection.execute(
            "DELETE FROM categories WHERE id = ?", (category_id,)
        )


# --- Записи -----------------------------------------------------------


def get_record(record_id: int) -> dict:
    """Один запис разом із назвою категорії."""
    with closing(_connect()) as connection:
        return _fetch_record(connection, record_id)


def list_records(
    category_id: int | None = None,
    status: str | None = None,
    min_value: float | None = None,
    q: str | None = None,
    limit: int = 20,
    offset: int = 0,
) -> list[dict]:
    """Список записів із фільтрами (AND), сортування за id."""
    # SQL-фрагменти - лише фіксовані рядки з коду; значення - параметри.
    conditions: list[str] = []
    params: list[Any] = []
    if category_id is not None:
        conditions.append("r.category_id = ?")
        params.append(category_id)
    if status is not None:
        conditions.append("r.status = ?")
        params.append(status)
    if min_value is not None:
        conditions.append("r.value >= ?")
        params.append(min_value)
    if q is not None:
        conditions.append("instr(r.title, ?) > 0")
        params.append(q)
    sql = RECORD_SELECT
    if conditions:
        sql += " WHERE " + " AND ".join(conditions)
    sql += " ORDER BY r.id LIMIT ? OFFSET ?"
    params.extend([limit, offset])
    with closing(_connect()) as connection:
        rows = connection.execute(sql, params).fetchall()
    return [dict(row) for row in rows]


def create_record(data: dict[str, Any]) -> dict:
    """Додати запис; неіснуюча категорія - 404, дублікат code - 409."""
    with closing(_connect()) as connection:
        try:
            with connection:
                _ensure_category(connection, data["category_id"])
                cursor = connection.execute(
                    "INSERT INTO records "
                    "(code, title, category_id, value, status) "
                    "VALUES (?, ?, ?, ?, ?)",
                    _record_values(data),
                )
        except sqlite3.IntegrityError as error:
            if _is_unique_error(error):
                raise ConflictError(
                    f"Запис із code '{data['code']}' вже існує"
                ) from error
            raise
        return _fetch_record(connection, cursor.lastrowid)


def replace_record(record_id: int, data: dict[str, Any]) -> dict:
    """Повністю замінити змінювані поля запису; id не змінюється."""
    with closing(_connect()) as connection:
        try:
            with connection:
                _fetch_record(connection, record_id)
                _ensure_category(connection, data["category_id"])
                connection.execute(
                    "UPDATE records SET code = ?, title = ?, "
                    "category_id = ?, value = ?, status = ? WHERE id = ?",
                    (*_record_values(data), record_id),
                )
        except sqlite3.IntegrityError as error:
            if _is_unique_error(error):
                raise ConflictError(
                    f"Запис із code '{data['code']}' вже існує"
                ) from error
            raise
        return _fetch_record(connection, record_id)


def delete_record(record_id: int) -> None:
    """Видалити запис за id."""
    with closing(_connect()) as connection, connection:
        _fetch_record(connection, record_id)
        connection.execute("DELETE FROM records WHERE id = ?", (record_id,))


def create_records_bulk(items: Iterable[dict[str, Any]]) -> list[dict]:
    """Додати пакет записів атомарно: або всі, або жодного.

    Усі вставки виконуються в одній транзакції (with connection), без
    commit() після кожного елемента. Будь-яка помилка скасовує пакет.
    """
    items = list(items)
    codes = [item["code"] for item in items]
    duplicates = {code for code in codes if codes.count(code) > 1}
    if duplicates:
        raise ConflictError(
            f"Повторний code у пакеті: {', '.join(sorted(duplicates))}"
        )
    with closing(_connect()) as connection:
        created_ids: list[int] = []
        try:
            with connection:
                for item in items:
                    _ensure_category(connection, item["category_id"])
                    cursor = connection.execute(
                        "INSERT INTO records "
                        "(code, title, category_id, value, status) "
                        "VALUES (?, ?, ?, ?, ?)",
                        _record_values(item),
                    )
                    created_ids.append(cursor.lastrowid)
        except sqlite3.IntegrityError as error:
            if _is_unique_error(error):
                raise ConflictError(
                    "Пакет містить code, який уже є в базі"
                ) from error
            raise
        return [_fetch_record(connection, rid) for rid in created_ids]


def count_records() -> int:
    """Кількість записів (для перевірок атомарності)."""
    with closing(_connect()) as connection:
        return connection.execute("SELECT COUNT(*) FROM records").fetchone()[0]
