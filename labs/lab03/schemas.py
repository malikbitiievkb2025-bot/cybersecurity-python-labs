"""Pydantic-моделі запитів і відповідей API."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from labs.lab03.config import VALUE_MAX, VALUE_MIN

Status = Literal["new", "in_progress", "done"]


class StrictInput(BaseModel):
    """Базова модель вхідних даних: обрізання пробілів, без зайвих полів."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")


class CategoryCreate(StrictInput):
    """Тіло запиту створення категорії."""

    name: str = Field(min_length=2, max_length=40, examples=["mobile"])


class CategoryRead(BaseModel):
    """Категорія у відповіді API."""

    id: int
    name: str


class RecordCreate(StrictInput):
    """Тіло запиту створення запису (id задає база)."""

    code: str = Field(min_length=3, max_length=40, examples=["V01-TEST"])
    title: str = Field(
        min_length=3, max_length=120, examples=["Навчальна знахідка"]
    )
    category_id: int = Field(gt=0, examples=[1])
    value: float = Field(
        ge=VALUE_MIN,
        le=VALUE_MAX,
        allow_inf_nan=False,
        description="Навчальна оцінка небезпеки, score 0-10",
        examples=[7.5],
    )
    status: Status = Field(examples=["new"])


class RecordReplace(RecordCreate):
    """Повна заміна змінюваних полів запису (PUT): усі поля обов'язкові."""


class RecordRead(BaseModel):
    """Запис у відповіді API разом із назвою категорії."""

    id: int
    code: str
    title: str
    category_id: int
    value: float
    status: Status
    category_name: str


class StudentRead(BaseModel):
    """Дані студента з shared/student.py."""

    student_name: str
    group_name: str
    variant_number: int


class ErrorMessage(BaseModel):
    """Опис помилки для документації Swagger."""

    detail: str
