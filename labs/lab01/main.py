"""ЛР №1: демонстрація роботи всіх трьох завдань.

Запуск із кореня репозиторію: python -m labs.lab01.main
"""

from labs.lab01 import task1, task2, task3
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER


def section(title: str) -> None:
    """Вивести заголовок розділу."""
    print(f"\n{'=' * 70}\n{title}\n{'=' * 70}")


def main() -> None:
    """Послідовно запустити завдання 1-3."""
    print(f"{STUDENT_NAME}, група {GROUP_NAME}, варіант {VARIANT_NUMBER}")
    section("Завдання 1. Аналізатор надійності паролів")
    task1.run()
    section("Завдання 2. Система контролю доступу")
    task2.run()
    section("Завдання 3. Хешування, CSV-база та JSON-логування")
    task3.main()


if __name__ == "__main__":
    main()
