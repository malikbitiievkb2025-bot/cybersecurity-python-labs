"""Маршрути записів (знахідок вебаудиту)."""

from typing import Annotated

from fastapi import APIRouter, Body, HTTPException, Path, Query, status

from labs.lab03 import repository
from labs.lab03.config import (
    DEFAULT_LIMIT,
    MAX_BULK,
    MAX_LIMIT,
    VALUE_MAX,
    VALUE_MIN,
)
from labs.lab03.schemas import (
    ErrorMessage,
    RecordCreate,
    RecordRead,
    RecordReplace,
    Status,
)

router = APIRouter(prefix="/records", tags=["Записи"])

RecordId = Annotated[
    int, Path(gt=0, description="Ідентифікатор запису (ціле > 0)")
]
NOT_FOUND = {404: {"model": ErrorMessage, "description": "Не знайдено"}}
CONFLICT = {409: {"model": ErrorMessage, "description": "Конфлікт даних"}}


def _raise_http(error: Exception) -> None:
    """Перетворити виняток шару даних на HTTP-помилку."""
    if isinstance(error, repository.NotFoundError):
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(error)) from error
    if isinstance(error, repository.ConflictError):
        raise HTTPException(status.HTTP_409_CONFLICT, str(error)) from error
    raise error


@router.get(
    "",
    response_model=list[RecordRead],
    summary="Список записів із фільтрами",
    description="Фільтри поєднуються через AND, сортування за id.",
)
def list_records(
    category_id: Annotated[
        int | None, Query(gt=0, description="Лише записи категорії")
    ] = None,
    record_status: Annotated[
        Status | None, Query(alias="status", description="Статус запису")
    ] = None,
    min_value: Annotated[
        float | None,
        Query(
            ge=VALUE_MIN,
            le=VALUE_MAX,
            allow_inf_nan=False,
            description="value >= min_value",
        ),
    ] = None,
    q: Annotated[
        str | None,
        Query(min_length=1, max_length=120, description="Підрядок у title"),
    ] = None,
    limit: Annotated[
        int, Query(ge=1, le=MAX_LIMIT, description="Розмір сторінки")
    ] = DEFAULT_LIMIT,
    offset: Annotated[int, Query(ge=0, description="Пропустити записів")] = 0,
) -> list[dict]:
    """Повернути записи за фільтрами."""
    return repository.list_records(
        category_id, record_status, min_value, q, limit, offset
    )


@router.post(
    "/bulk",
    response_model=list[RecordRead],
    status_code=status.HTTP_201_CREATED,
    summary="Пакетне створення (атомарно)",
    description="Зберігаються або всі елементи пакета, або жоден.",
    responses={**NOT_FOUND, **CONFLICT},
)
def create_records_bulk(
    items: Annotated[
        list[RecordCreate], Body(min_length=1, max_length=MAX_BULK)
    ],
) -> list[dict]:
    """Створити кілька записів в одній транзакції."""
    try:
        return repository.create_records_bulk(
            item.model_dump() for item in items
        )
    except (repository.NotFoundError, repository.ConflictError) as error:
        _raise_http(error)


@router.get(
    "/{record_id}",
    response_model=RecordRead,
    summary="Отримати запис",
    responses=NOT_FOUND,
)
def get_record(record_id: RecordId) -> dict:
    """Повернути один запис."""
    try:
        return repository.get_record(record_id)
    except repository.NotFoundError as error:
        _raise_http(error)


@router.post(
    "",
    response_model=RecordRead,
    status_code=status.HTTP_201_CREATED,
    summary="Створити запис",
    responses={**NOT_FOUND, **CONFLICT},
)
def create_record(body: RecordCreate) -> dict:
    """Створити новий запис."""
    try:
        return repository.create_record(body.model_dump())
    except (repository.NotFoundError, repository.ConflictError) as error:
        _raise_http(error)


@router.put(
    "/{record_id}",
    response_model=RecordRead,
    summary="Повністю замінити запис",
    description="Передаються всі п'ять змінюваних полів; id не змінюється.",
    responses={**NOT_FOUND, **CONFLICT},
)
def replace_record(record_id: RecordId, body: RecordReplace) -> dict:
    """Замінити змінювані поля запису."""
    try:
        return repository.replace_record(record_id, body.model_dump())
    except (repository.NotFoundError, repository.ConflictError) as error:
        _raise_http(error)


@router.delete(
    "/{record_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Видалити запис",
    responses=NOT_FOUND,
)
def delete_record(record_id: RecordId) -> None:
    """Видалити запис."""
    try:
        repository.delete_record(record_id)
    except repository.NotFoundError as error:
        _raise_http(error)
