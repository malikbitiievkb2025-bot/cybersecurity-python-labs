"""Параметри предметної області варіанта 1."""

VARIANT = 1
DOMAIN_TITLE = "Реєстр вразливостей вебзастосунку"
DOMAIN_DESCRIPTION = (
    "Сервіс обліку знахідок перевірки вебзастосунку. Категорія визначає "
    "компонент (web, api, database), value - навчальну оцінку небезпеки "
    "від 0 до 10 (одиниця: score), status - стан опрацювання знахідки "
    "(new, in_progress, done). Поріг уваги: 7.0."
)
UNIT = "score"
VALUE_MIN = 0.0
VALUE_MAX = 10.0
THRESHOLD = 7.0
STATUSES = ("new", "in_progress", "done")
RECORD_TITLE = "Знахідка вебаудиту"
DEFAULT_LIMIT = 20
MAX_LIMIT = 100
MAX_BULK = 100
