# ЛР №2. Консольні утиліти для задач кібербезпеки

**Варіант 1 — Аналізатор журналів веб-сервера (Nginx/Apache Access Log).**
Студент: Бітієв Малік Асланович, КБ-22з.

## Встановлення

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Вхідні дані

З архіву `lab2_data.zip` використано каталог свого варіанта без змін назв:

```
labs/lab02/data/
└── data_v01/
    └── access.log      # 68 рядків у форматі Common Log Format
```

## Запуск

Завдання 1 (класи `User`, `Admin`, `Session`, `AuditLog`, `UserAccount`):

```bash
python -m labs.lab02.main demo
```

Завдання 2 (аналіз журналу):

```bash
python -m labs.lab02.main analyze \
    --log-file labs/lab02/data/data_v01/access.log \
    --output labs/lab02/data/web_analysis_report.json --top 3

# лише вечірні записи, звіт у CSV
python -m labs.lab02.main analyze \
    --start "2026-09-27 18:00:00" --end "2026-09-27 23:59:59" \
    --format csv --output labs/lab02/data/evening_report.csv
```

## Параметри CLI (`analyze`)

| Параметр | Опис | Типово |
|---|---|---|
| `--log-file` | шлях до access.log | `labs/lab02/data/data_v01/access.log` |
| `--output` | шлях до файлу звіту | `labs/lab02/data/web_analysis_report.json` |
| `--min-status` | мінімальний статус, що вважається помилкою (100–599) | `400` |
| `--top` | кількість IP у рейтингу (ціле > 0) | `5` |
| `--format` | `json` або `csv` | `json` |
| `--start`, `--end` | часовий інтервал `YYYY-MM-DD HH:MM:SS` | без обмежень |
| `-v` | детальне логування | вимкнено |

## Що аналізується

* Розбір рядків регулярним виразом: IP, дата/час, метод, URI, статус, розмір.
* Топ-N IP-адрес за кількістю відповідей 4xx/5xx (`collections.Counter`).
* Сигнатури атак у декодованому URI: SQLi, Directory Traversal, XSS.
* Фільтрація за часовим інтервалом (`datetime`).
* Логування (`logging`) та звіт у JSON або CSV.

## Поведінка при помилках

| Ситуація | Результат |
|---|---|
| файл журналу не існує / немає прав / не UTF-8 | `[ERROR] ...`, код виходу 1 |
| неправильні аргументи (`--top 0`, `--min-status 700`, неправильний час) | повідомлення argparse, код 2 |
| `--start` пізніше за `--end` | `[ERROR] ...`, код 2 |
| рядок журналу невідомого формату | `[WARNING] Line N ... skipped`, аналіз продовжується |

Згенеровані звіти (`*_report.json`, `*_report.csv`) не додаються до Git.
