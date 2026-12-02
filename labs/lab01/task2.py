"""Завдання 2: багаторівнева система контролю доступу (варіант 1)."""

# Вхідні дані варіанта 1
USERS = {
    "admin001": {
        "role": "administrator",
        "clearance": 4,
        "department": "IT",
        "active": True,
    },
    "user123": {
        "role": "analyst",
        "clearance": 2,
        "department": "Security",
        "active": True,
    },
    "guest789": {
        "role": "guest",
        "clearance": 1,
        "department": "External",
        "active": True,
    },
    "manager456": {
        "role": "manager",
        "clearance": 3,
        "department": "Operations",
        "active": True,
    },
    "contractor99": {
        "role": "contractor",
        "clearance": 1,
        "department": "External",
        "active": False,
    },
}
RESOURCES = [
    ("database_backup", 4),
    ("user_logs", 2),
    ("public_docs", 1),
    ("financial_reports", 3),
    ("system_config", 4),
    ("training_materials", 1),
    ("security_policies", 3),
    ("audit_logs", 4),
    ("employee_data", 3),
    ("temp_files", 1),
]
SECURITY_LEVELS = ("Public", "Internal", "Confidential", "Secret")
BLOCKED_USERS = {"contractor99", "temp_user", "suspended_acc"}

# Логін, якого немає в системі: показує гілку «User not found»
UNKNOWN_LOGIN = "temp_user"


def level_name(level: int, levels: tuple[str, ...]) -> str:
    """Перетворити числовий рівень 1..4 на текстову назву."""
    if not 1 <= level <= len(levels):
        raise ValueError(f"Недопустимий рівень безпеки: {level}")
    return levels[level - 1]


def print_resources(
    resources: list[tuple[str, int]], levels: tuple[str, ...]
) -> None:
    """Вивести ресурси з текстовими назвами рівнів безпеки."""
    print("Ресурси системи:")
    for name, level in resources:
        print(f"  {name:<20} {level_name(level, levels)}")


def check_access(
    username: str,
    resource_level: int,
    users: dict,
    blocked: set[str],
) -> tuple[bool, str]:
    """Перевірити доступ користувача до ресурсу.

    Повертає пару (дозволено, причина відмови). Порядок перевірок
    відповідає алгоритму із завдання.
    """
    user = users.get(username)
    if user is None:
        return False, "User not found"
    if username in blocked:
        return False, "User is blocked"
    if not user["active"]:
        return False, "Account inactive"
    if user["clearance"] >= resource_level:
        return True, ""
    return False, "Insufficient clearance"


def format_result(username: str, resource: str, allowed: bool, reason: str):
    """Сформувати рядок результату у потрібному форматі."""
    verdict = "ALLOW" if allowed else f"DENY ({reason})"
    return f"user={username} resource={resource} -> {verdict}"


def run() -> None:
    """Запустити завдання 2."""
    print_resources(RESOURCES, SECURITY_LEVELS)
    print("\nРезультати перевірки доступу:")
    logins = [*USERS, UNKNOWN_LOGIN]
    allowed_count = 0
    for username in logins:
        for resource, level in RESOURCES:
            allowed, reason = check_access(
                username, level, USERS, BLOCKED_USERS
            )
            allowed_count += allowed
            print(format_result(username, resource, allowed, reason))
    total = len(logins) * len(RESOURCES)
    print(
        f"\nУсього перевірок: {total}, ALLOW: {allowed_count}, "
        f"DENY: {total - allowed_count}"
    )


if __name__ == "__main__":
    run()
