# cybersecurity-python-labs

Лабораторні роботи з дисципліни «Програмування скриптовими мовами».

Студент: Бітієв Малік Асланович, група КБ-22з, варіант 1.

| ЛР | Тема | Каталог |
|----|------|---------|
| 1 | Основи Python, Git, PEP-8 і Ruff | `labs/lab01` |
| 2 | ООП і консольна утиліта аналізу access.log | `labs/lab02` |
| 3 | Web API на FastAPI та SQLite | `labs/lab03` |
| 4 | NVD API та автоматизовані тести pytest | `labs/lab04` |

## Підготовка середовища

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

Усі команди виконуються з кореня репозиторію, модулі запускаються як
пакети, наприклад `python -m labs.lab01.main`.

## Перевірка стилю

```bash
ruff check .
ruff format --check .
```
