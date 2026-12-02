"""Маршрути категорій."""

from typing import Annotated

from fastapi import APIRouter, HTTPException, Path, status

from labs.lab03 import repository
from labs.lab03.schemas import CategoryCreate, CategoryRead, ErrorMessage

router = APIRouter(prefix="/categories", tags=["Категорії"])

CategoryId = Annotated[
    int, Path(gt=0, description="Ідентифікатор категорії (ціле > 0)")
]


@router.get(
    "",
    response_model=list[CategoryRead],
    summary="Список категорій",
    description="Усі категорії за зростанням id.",
)
def list_categories() -> list[dict]:
    """Повернути всі категорії."""
    return repository.list_categories()


@router.post(
    "",
    response_model=CategoryRead,
    status_code=status.HTTP_201_CREATED,
    summary="Створити категорію",
    responses={409: {"model": ErrorMessage, "description": "Дублікат назви"}},
)
def create_category(body: CategoryCreate) -> dict:
    """Створити нову категорію."""
    try:
        return repository.create_category(body.name)
    except repository.ConflictError as error:
        raise HTTPException(status.HTTP_409_CONFLICT, str(error)) from error


@router.delete(
    "/{category_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Видалити порожню категорію",
    responses={
        404: {"model": ErrorMessage, "description": "Категорії немає"},
        409: {"model": ErrorMessage, "description": "Категорія має записи"},
    },
)
def delete_category(category_id: CategoryId) -> None:
    """Видалити категорію без записів."""
    try:
        repository.delete_category(category_id)
    except repository.NotFoundError as error:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(error)) from error
    except repository.ConflictError as error:
        raise HTTPException(status.HTTP_409_CONFLICT, str(error)) from error
