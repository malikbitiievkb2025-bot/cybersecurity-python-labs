# ЛР №4. Інтеграція з NVD API та автоматизоване тестування

Студент: Бітієв Малік Асланович, КБ-22з. **Варіант 1** (з `shared/student.py`).

## Правило варіанта 1

Напрям відбору — мережевий вектор атаки:

```
decision = "review", якщо score >= 7.0 і cvssData.attackVector == "NETWORK"
```

Обидва значення беруться з однієї вибраної оцінки CVSS v3.1
(`metrics.cvssMetricV31`): перша з `type="Primary"`, інакше перша у списку.

## Встановлення

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Запуск

Локальний режим (без мережі, синтетична відповідь):

```bash
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
```

Запит до NVD CVE API 2.0 (поодинокий, вручну):

```bash
python -m labs.lab04.main --cve CVE-2021-44228
```

Необов'язковий ключ API передається через змінну середовища
`NVD_API_KEY` (заголовок `apiKey`); у файлах проєкту ключ не зберігається.

## Формат звіту

Один JSON-об'єкт у stdout з ключами `cve_id`, `variant`, `description`,
`vuln_status`, `cvss_version`, `score`, `score_source`, `vector`, `rule`
(`threshold`, `field`, `expected`), `observed`, `decision`.

`decision`: `not_found`, `rejected`, `insufficient_data`, `review`, `other`.

## Коди завершення

| Код | Значення |
|---|---|
| 0 | звіт сформовано (зокрема `not_found`, `insufficient_data`) |
| 1 | помилка мережі, HTTP, читання файла, JSON або структури даних |
| 2 | неправильні аргументи (`--cve`) або номер варіанта |

## Перевірка

```bash
python -m pytest labs/lab04/tests -q
ruff check labs/lab04
ruff format --check labs/lab04
```

Тести не звертаються до мережі: `tests/conftest.py` вимикає
`requests.sessions.Session.request` і видаляє `NVD_API_KEY` перед кожним тестом.
