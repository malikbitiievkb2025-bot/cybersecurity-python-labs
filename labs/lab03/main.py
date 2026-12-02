"""FastAPI-застосунок ЛР №3: реєстр вразливостей вебзастосунку.

Запуск із кореня репозиторію:
    uvicorn labs.lab03.main:app --reload --host 127.0.0.1 --port 8000
"""

import logging
import sqlite3
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from labs.lab03.config import DOMAIN_DESCRIPTION, DOMAIN_TITLE, UNIT
from labs.lab03.database import initialize_database
from labs.lab03.routers import categories, records
from labs.lab03.schemas import StudentRead
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

logger = logging.getLogger("lab03")


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Створити відсутні таблиці під час запуску (дані не змінюються)."""
    initialize_database()
    yield


app = FastAPI(
    title=f"ЛР №3 — {DOMAIN_TITLE}",
    description=f"{DOMAIN_DESCRIPTION} Одиниця вимірювання: {UNIT}.",
    version="1.0.0",
    lifespan=lifespan,
)
app.include_router(categories.router)
app.include_router(records.router)


@app.exception_handler(sqlite3.Error)
def database_error_handler(_request: Request, error: sqlite3.Error):
    """Технічна помилка бази: деталі - в журнал, клієнту - коротко."""
    logger.error("Database error: %s", error)
    return JSONResponse(
        status_code=500, content={"detail": "Внутрішня помилка сервера"}
    )


@app.get("/ping", tags=["Службові"], summary="Перевірка доступності API")
def ping() -> dict[str, str]:
    """Повернути статус ok."""
    return {"status": "ok"}


@app.get(
    "/student",
    response_model=StudentRead,
    tags=["Службові"],
    summary="Дані студента",
)
def student() -> dict:
    """ПІБ, група та варіант із shared/student.py."""
    return {
        "student_name": STUDENT_NAME,
        "group_name": GROUP_NAME,
        "variant_number": VARIANT_NUMBER,
    }
