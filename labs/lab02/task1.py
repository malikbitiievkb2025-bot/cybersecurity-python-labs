"""Завдання 1: модель користувача, сеансу та журналу аудиту (ООП).

Наслідування: Admin(User) - адміністратор «є» користувачем (Is-A).
Композиція: UserAccount «має» User, Session та AuditLog (Has-A).
"""

import hashlib
import hmac
import os
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

PBKDF2_ITERATIONS = 200_000
SALT_SIZE = 16
SESSION_TIMEOUT_SEC = 900

EMAIL_PATTERN = re.compile(
    r"[A-Za-z][A-Za-z0-9_]{2,63}"  # локальна частина: 3-64 символи
    r"@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}"  # домен з хоча б однією крапкою
)


def utc_now() -> datetime:
    """Поточний час UTC із часовим поясом."""
    return datetime.now(UTC)


class User:
    """Користувач системи з безпечним зберіганням пароля."""

    def __init__(
        self,
        username: str,
        email: str,
        role: str = "user",
        active: bool = True,
    ) -> None:
        self.username = username
        self.email = email  # перевірка виконується в сеттері
        self.role = role
        self.active = active
        self.__password_hash: bytes | None = None
        self.__password_salt: bytes | None = None

    @property
    def email(self) -> str:
        """Електронна адреса користувача."""
        return self._email

    @email.setter
    def email(self, value: str) -> None:
        if not isinstance(value, str) or not EMAIL_PATTERN.fullmatch(value):
            raise ValueError(f"Некоректний email: {value!r}")
        self._email = value

    def set_password(self, password: str) -> None:
        """Зберегти хеш PBKDF2-HMAC-SHA256 пароля з випадковою сіллю."""
        if not password:
            raise ValueError("Пароль не може бути порожнім")
        self.__password_salt = os.urandom(SALT_SIZE)
        self.__password_hash = self.__derive(password, self.__password_salt)

    def check_password(self, password: str) -> bool:
        """Перевірити пароль за збереженим хешем (порівняння сталого часу)."""
        if self.__password_hash is None or self.__password_salt is None:
            return False
        candidate = self.__derive(password, self.__password_salt)
        return hmac.compare_digest(candidate, self.__password_hash)

    def deactivate(self) -> None:
        """Заблокувати обліковий запис."""
        self.active = False

    @staticmethod
    def __derive(password: str, salt: bytes) -> bytes:
        return hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS
        )

    def __str__(self) -> str:
        state = "active" if self.active else "inactive"
        name = type(self).__name__
        return f"{name}({self.username}, {self.email}, {self.role}, {state})"


class Admin(User):
    """Адміністратор: користувач із набором дозволів."""

    def __init__(
        self,
        username: str,
        email: str,
        permissions: set[str] | None = None,
        active: bool = True,
    ) -> None:
        super().__init__(username, email, role="admin", active=active)
        # Нова множина для кожного об'єкта, а не спільний типовий аргумент
        self.permissions: set[str] = set(permissions or ())

    def grant_permission(self, permission: str) -> None:
        """Надати дозвіл."""
        self.permissions.add(permission)

    def revoke_permission(self, permission: str) -> None:
        """Відкликати дозвіл (без помилки, якщо його немає)."""
        self.permissions.discard(permission)

    def has_permission(self, permission: str) -> bool:
        """Перевірити наявність дозволу."""
        return permission in self.permissions

    def __str__(self) -> str:
        perms = ", ".join(sorted(self.permissions)) or "-"
        return f"{super().__str__()} permissions=[{perms}]"


class Session:
    """Сеанс користувача з контролем часу неактивності."""

    def __init__(self, ip: str, login_time: datetime | None = None) -> None:
        self.ip = ip
        self.login_time = login_time or utc_now()
        self.last_activity = self.login_time

    def touch(self) -> None:
        """Оновити час останньої активності."""
        self.last_activity = utc_now()

    def is_active(self, timeout_sec: int) -> bool:
        """Чи не минув таймаут з моменту останньої активності."""
        if timeout_sec <= 0:
            raise ValueError("timeout_sec має бути додатним")
        idle = utc_now() - self.last_activity
        return idle < timedelta(seconds=timeout_sec)


@dataclass(frozen=True)
class AuditRecord:
    """Один запис журналу аудиту (без паролів)."""

    username: str
    action: str
    timestamp: datetime = field(default_factory=utc_now)

    def __str__(self) -> str:
        time = self.timestamp.strftime("%Y-%m-%d %H:%M:%S %Z")
        return f"[{time}] {self.username}: {self.action}"


class AuditLog:
    """Журнал подій безпеки."""

    def __init__(self) -> None:
        self.records: list[AuditRecord] = []

    def add_log(self, username: str, action: str) -> AuditRecord:
        """Додати подію до журналу."""
        record = AuditRecord(username, action)
        self.records.append(record)
        return record

    def show_all(self) -> None:
        """Вивести всі події."""
        for record in self.records:
            print(f"  {record}")


class UserAccount:
    """Обліковий запис: композиція користувача, сеансу та аудиту."""

    _ALLOWED_KEYS = {"user": User, "session": Session, "audit": AuditLog}

    def __init__(self, user: User, audit: AuditLog | None = None) -> None:
        self.user = user
        self.session: Session | None = None
        self.audit = audit or AuditLog()

    def login(self, username: str, password: str, ip: str) -> bool:
        """Увійти: сеанс створюється лише після успішної перевірки."""
        ok = (
            username == self.user.username
            and self.user.active
            and self.user.check_password(password)
        )
        if not ok:
            self.audit.add_log(username, "login_failure")
            return False
        self.session = Session(ip)
        self.session.touch()
        self.audit.add_log(username, "login_success")
        return True

    def is_authenticated(self) -> bool:
        """Чи є сеанс і чи не минув його час дії."""
        if self.session is None:
            return False
        return self.session.is_active(SESSION_TIMEOUT_SEC)

    def logout(self) -> None:
        """Завершити сеанс і зафіксувати подію."""
        if self.session is not None:
            self.session = None
            self.audit.add_log(self.user.username, "logout")

    def __getitem__(self, key: str):
        if key not in self._ALLOWED_KEYS:
            raise KeyError(key)
        return getattr(self, key)

    def __setitem__(self, key: str, value) -> None:
        if key not in self._ALLOWED_KEYS:
            raise KeyError(key)
        expected = self._ALLOWED_KEYS[key]
        if not isinstance(value, expected):
            raise TypeError(
                f"{key} має бути {expected.__name__}, "
                f"отримано {type(value).__name__}"
            )
        setattr(self, key, value)


def demo() -> None:
    """Сценарій демонстрації класів завдання 1."""
    print("1) Створення користувача та адміністратора")
    user = User("malik", "malik_b@lpnu.ua", role="analyst")
    user.set_password("Kb22z!Variant01")
    admin = Admin("root_admin", "admin_01@lpnu.ua", {"read_logs"})
    admin.set_password("Adm1n#Strong!")
    print(f"   {user}\n   {admin}")

    account = UserAccount(user)
    print("\n2) Невдалий і успішний вхід")
    print(
        "   неправильний пароль ->", account.login("malik", "bad", "10.0.0.5")
    )
    print(
        "   правильний пароль   ->",
        account.login("malik", "Kb22z!Variant01", "10.0.0.5"),
    )
    print("   is_authenticated()  ->", account.is_authenticated())

    print("\n3) Зміна email із валідацією")
    user.email = "malik_new@example.com"
    print(f"   новий email: {user.email}")
    for bad in ("1abc@mail.com", "ab@mail.com", "malik@localhost"):
        try:
            user.email = bad
        except ValueError as error:
            print(f"   ValueError: {error}")

    print("\n4) Права адміністратора")
    admin.grant_permission("manage_users")
    admin.revoke_permission("read_logs")
    print(f"   {admin}")
    print(
        "   has_permission('manage_users') ->",
        admin.has_permission("manage_users"),
    )
    print(
        "   has_permission('read_logs')    ->",
        admin.has_permission("read_logs"),
    )

    print("\n5) Доступ через __getitem__/__setitem__")
    print(f"   account['user'] -> {account['user']}")
    for key, value in (("password_hash", "x"), ("user", "not a user")):
        try:
            account[key] = value
        except KeyError as error:
            print(f"   KeyError: {error}")
        except TypeError as error:
            print(f"   TypeError: {error}")

    print("\n6) Завершення сеансу за таймаутом")
    account.session.last_activity -= timedelta(seconds=SESSION_TIMEOUT_SEC)
    print(
        "   через 900 с неактивності is_authenticated() ->",
        account.is_authenticated(),
    )

    print("\n7) Новий вхід і вихід із системи")
    account.login("malik", "Kb22z!Variant01", "10.0.0.7")
    account.logout()
    print(
        "   після logout() is_authenticated() ->", account.is_authenticated()
    )

    print("\n8) Журнал AuditLog")
    account.audit.show_all()
