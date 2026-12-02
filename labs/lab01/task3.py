"""Завдання 3: хешування, CSV-база користувачів та JSON-логування.

Варіант 1: алгоритм sha3_512, мінімальна довжина пароля 12 символів.
"""

import csv
import functools
import hashlib
import json
from datetime import datetime
from pathlib import Path

from shared.student import VARIANT_NUMBER

HASH_ALGORITHM = "sha3_512"
MIN_PASSWORD_LENGTH = 12

DATA_DIR = Path(__file__).resolve().parent / "data"
USERS_FILE = DATA_DIR / "users.csv"
LOG_FILE = DATA_DIR / "log.json"

# Персональна сіль: номер варіанта, доповнений зліва нулями до 5 символів
PERSONAL_SALT = str(VARIANT_NUMBER).zfill(5)

# Навчальні облікові записи (логін, пароль)
users_to_register = (
    ("malik.b", "Kb22z!Variant01"),
    ("o.koval", "Sunrise#Lviv2026"),
    ("i.petrenko", "Blue-Harbor-77!"),
    ("a.shevchuk", "Correct#Horse9Battery"),
    ("d.melnyk", "Winter_Is_Coming_42"),
    ("n.bondar", "Cyb3r$ecurity!!"),
    ("s.tkachenko", "Polytech@Lab-01"),
    ("v.kravets", "Green.Tea.At.8pm"),
    ("y.lysenko", "Quantum&Coffee123"),
    ("r.hnatiuk", "Fortress#Gate2026"),
)

users_db: list[tuple[str, str]] = []


class ValidationError(Exception):
    """Пароль не відповідає вимогам безпеки варіанта."""


def generate_hash(password: str, salt: str = "00000") -> str:
    """Повернути шістнадцятковий хеш sha3_512 від пароля та солі."""
    if not password or not salt:
        raise ValueError("Пароль і сіль не можуть бути порожніми")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValidationError(
            f"Пароль коротший за {MIN_PASSWORD_LENGTH} символів"
        )
    data = (password + salt).encode("utf-8")
    return hashlib.new(HASH_ALGORITHM, data).hexdigest()


def create_user(username: str, password: str) -> tuple[str, str]:
    """Створити запис користувача з хешем пароля і персональною сіллю."""
    if not username:
        raise ValueError("Логін не може бути порожнім")
    return username, generate_hash(password, PERSONAL_SALT)


def create_users(users_list) -> int:
    """Записати користувачів у CSV-файл; повернути кількість записів."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    rows = []
    for username, password in users_list:
        try:
            rows.append(create_user(username, password))
        except (ValueError, ValidationError) as error:
            print(f"[SKIP] {username}: {error}")
    with USERS_FILE.open("w", encoding="utf-8", newline="") as file:
        writer = csv.writer(file)
        writer.writerows(rows)
    return len(rows)


def read_users() -> list[tuple[str, str]]:
    """Прочитати CSV-базу у список кортежів (логін, хеш)."""
    with USERS_FILE.open(encoding="utf-8", newline="") as file:
        return [(row[0], row[1]) for row in csv.reader(file) if row]


def print_users_table(rows: list[tuple[str, str]]) -> None:
    """Вивести базу користувачів у вигляді таблиці (хеш скорочено)."""
    print(f"{'№':>2} | {'Логін':<12} | Хеш {HASH_ALGORITHM} (початок)")
    print("-" * 60)
    for number, (username, hash_value) in enumerate(rows, start=1):
        print(f"{number:>2} | {username:<12} | {hash_value[:32]}...")


def write_log(entry: dict) -> None:
    """Додати запис до JSON-журналу (файл містить список подій)."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    events = []
    if LOG_FILE.exists():
        try:
            events = json.loads(LOG_FILE.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            events = []
    events.append(entry)
    LOG_FILE.write_text(
        json.dumps(events, ensure_ascii=False, indent=4), encoding="utf-8"
    )


def log_event(func):
    """Декоратор: записати кожну спробу входу в labs/lab01/data/log.json.

    Пароль у журнал не потрапляє: позиційні та іменовані аргументи
    зберігаються з маскою замість пароля.
    """

    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        username = args[0] if args else kwargs.get("username", "")
        result = "failure"
        try:
            success = func(*args, **kwargs)
            result = "success" if success else "failure"
            return success
        finally:
            masked_args = [username, "***"][: len(args)]
            masked_kwargs = {
                key: ("***" if key == "password" else value)
                for key, value in kwargs.items()
            }
            write_log(
                {
                    "event": "login",
                    "user": username,
                    "result": result,
                    "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "args": masked_args,
                    "kwargs": masked_kwargs,
                }
            )

    return wrapper


@log_event
def login(username: str, password: str) -> bool:
    """Перевірити логін і пароль за базою users_db."""
    if not username or not password:
        raise ValueError("Логін і пароль не можуть бути порожніми")
    stored = dict(users_db).get(username)
    if stored is None:
        return False
    try:
        return generate_hash(password, PERSONAL_SALT) == stored
    except ValidationError:
        # Закороткий пароль гарантовано не збігається зі збереженим
        return False


def demo_hash_errors() -> None:
    """Показати обробку некоректних вхідних даних generate_hash."""
    for password, salt in (("", PERSONAL_SALT), ("short", PERSONAL_SALT)):
        try:
            generate_hash(password, salt)
        except ValidationError as error:
            print(f"ValidationError: {error} (пароль {password!r})")
        except ValueError as error:
            print(f"ValueError: {error} (пароль {password!r})")


def main() -> None:
    """Реєстрація, читання бази, автентифікація та логування."""
    print(
        f"Алгоритм: {HASH_ALGORITHM}, мінімальна довжина: "
        f"{MIN_PASSWORD_LENGTH}, персональна сіль: {PERSONAL_SALT!r}"
    )
    demo_hash_errors()
    try:
        count = create_users(users_to_register)
        print(f"\nЗаписано користувачів: {count} -> {USERS_FILE.name}\n")
        users_db.clear()
        users_db.extend(read_users())
        print_users_table(users_db)
    except FileNotFoundError:
        print("Помилка: файл бази користувачів не знайдено")
        return
    except PermissionError:
        print("Помилка: немає прав на запис або читання бази")
        return
    except OSError as error:
        print(f"Помилка введення-виведення: {error.strerror}")
        return

    attempts = (
        ("malik.b", "Kb22z!Variant01"),
        ("o.koval", "WrongPassword!!"),
        ("ghost", "Sunrise#Lviv2026"),
        ("n.bondar", "short"),
        ("", "Kb22z!Variant01"),
    )
    print("\nСпроби входу:")
    for username, password in attempts:
        try:
            ok = login(username, password)
            print(f"  {username!r:<14} -> {'успіх' if ok else 'відмова'}")
        except ValueError as error:
            print(f"  {username!r:<14} -> ValueError: {error}")
        except (PermissionError, FileNotFoundError, OSError) as error:
            print(f"  журнал недоступний: {error.strerror}")
    print(f"\nЖурнал подій: {LOG_FILE.name}")


if __name__ == "__main__":
    main()
