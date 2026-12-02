"""Завдання 1: комплексний аналізатор надійності паролів (варіант 1)."""

import random
import string
from collections import Counter

from shared.student import STUDENT_NAME, VARIANT_NUMBER

# Вхідні дані варіанта 1
PASSWORDS = [
    "password123",
    "Qwerty!2023",
    "admin",
    "MyP@ssw0rd",
    "123456",
    "SecurePass!",
    "test",
    "P@ssw0rd123",
    "welcome",
    "StrongP@ss1",
]
CRITERIA = {
    "min_length": 8,
    "require_digits": True,
    "require_upper": True,
    "require_special": True,
}
FORBIDDEN_PASSWORDS = {
    "password",
    "123456",
    "admin",
    "test",
    "welcome",
    "qwerty",
}

DUPLICATES_COUNT = 3
SPECIAL_CHARS = set(string.punctuation)

FORBIDDEN = "Заборонений"
WEAK = "Слабкий"
MEDIUM = "Середній"
STRONG = "Сильний"
VERY_STRONG = "Дуже сильний"


def add_duplicates(
    passwords: list[str], count: int = DUPLICATES_COUNT
) -> list[str]:
    """Повернути новий список, доповнений дублікатами випадкових паролів.

    Індекси обираються модулем random без повторів, тому до кінця
    списку додаються три різні паролі (імітація повторного
    використання паролів).
    """
    indexes = random.sample(range(len(passwords)), count)
    return passwords + [passwords[i] for i in indexes]


def character_groups(password: str) -> dict[str, bool]:
    """Визначити, які групи символів містить пароль."""
    return {
        "digit": any(ch.isdigit() for ch in password),
        "upper": any(ch.isupper() for ch in password),
        "lower": any(ch.islower() for ch in password),
        "special": any(ch in SPECIAL_CHARS for ch in password),
    }


def meets_all_criteria(groups: dict[str, bool], criteria: dict) -> bool:
    """Перевірити обов'язкові критерії безпеки з варіанта."""
    checks = (
        (criteria["require_digits"], groups["digit"]),
        (criteria["require_upper"], groups["upper"]),
        (criteria["require_special"], groups["special"]),
    )
    return all(present for required, present in checks if required)


def rate_password(
    password: str,
    criteria: dict,
    forbidden: set[str],
    counts: Counter,
) -> str:
    """Оцінити надійність одного пароля за алгоритмом завдання.

    Порядок перевірки: заборонений -> дуже сильний -> сильний ->
    середній -> слабкий. Пароль, який відповідає всім критеріям,
    але повторюється у списку, не може бути «дуже сильним».
    """
    min_length = criteria["min_length"]
    if password.lower() in forbidden or len(password) < min_length:
        return FORBIDDEN

    groups = character_groups(password)
    if meets_all_criteria(groups, criteria):
        is_long = len(password) >= min_length + 4
        is_unique = counts[password] == 1
        return VERY_STRONG if is_long and is_unique else STRONG

    if sum(groups.values()) >= 2:
        return MEDIUM
    return WEAK


def analyze_passwords(
    passwords: list[str], criteria: dict, forbidden: set[str]
) -> list[dict]:
    """Оцінити кожен пароль і повернути список результатів."""
    counts = Counter(passwords)
    results = []
    for number, password in enumerate(passwords, start=1):
        groups = character_groups(password)
        results.append(
            {
                "number": number,
                "password": password,
                "length": len(password),
                "groups": groups,
                "repeats": counts[password],
                "rating": rate_password(password, criteria, forbidden, counts),
            }
        )
    return results


def print_table(results: list[dict]) -> None:
    """Вивести результати аналізу у вигляді таблиці."""
    header = (
        f"{'№':>2} | {'Пароль':<13} | {'Дов.':>4} | "
        f"{'Цифра':^5} | {'ВЕЛ':^3} | {'мал':^3} | {'Спец':^4} | "
        f"{'Повт.':^5} | Оцінка"
    )
    print(header)
    print("-" * len(header))
    for row in results:
        g = row["groups"]
        marks = [
            "+" if g[key] else "-"
            for key in ("digit", "upper", "lower", "special")
        ]
        print(
            f"{row['number']:>2} | {row['password']:<13} | "
            f"{row['length']:>4} | {marks[0]:^5} | {marks[1]:^3} | "
            f"{marks[2]:^3} | {marks[3]:^4} | {row['repeats']:^5} | "
            f"{row['rating']}"
        )


def run() -> None:
    """Запустити завдання 1."""
    print(f"Студент: {STUDENT_NAME}, варіант {VARIANT_NUMBER}")
    print(f"Критерії: {CRITERIA}")
    passwords = add_duplicates(PASSWORDS)
    added = passwords[len(PASSWORDS) :]
    print(f"Додано дублікати (повторне використання): {added}\n")
    results = analyze_passwords(passwords, CRITERIA, FORBIDDEN_PASSWORDS)
    print_table(results)
    summary = Counter(row["rating"] for row in results)
    print("\nПідсумок:", dict(summary))


if __name__ == "__main__":
    run()
