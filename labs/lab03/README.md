# ЛР №3. Web API на FastAPI та SQLite

**Варіант 1 — Реєстр вразливостей вебзастосунку.**
Студент: Бітієв Малік Асланович, КБ-22з.

Сервіс обліку знахідок перевірки вебзастосунку. Категорія визначає
компонент (`web`, `api`, `database`), `value` — навчальну оцінку
небезпеки від 0 до 10 (одиниця `score`), `status` — стан опрацювання
(`new`, `in_progress`, `done`). Поріг уваги — 7.0.

## Встановлення

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## База даних і початкові дані

```bash
python -m labs.lab03.database      # створити таблиці (schema.sql)
python -m labs.lab03.seed          # 3 категорії та 8 записів з data/seed.json
```

Повторний запуск `seed` не змінює непорожню базу. Файл
`labs/lab03/data/lab3.sqlite3` створюється програмою і не зберігається в Git.

## Запуск API

```bash
uvicorn labs.lab03.main:app --reload --host 127.0.0.1 --port 8000
```

Документація Swagger UI: http://127.0.0.1:8000/docs,
OpenAPI-схема: http://127.0.0.1:8000/openapi.json.

## Маршрути

| Метод і маршрут | Призначення | Успіх |
|---|---|---|
| `GET /ping` | перевірка доступності | 200 |
| `GET /student` | ПІБ, група, варіант | 200 |
| `GET /categories` | список категорій | 200 |
| `POST /categories` | створити категорію | 201 |
| `DELETE /categories/{id}` | видалити порожню категорію | 204 |
| `GET /records` | список із фільтрами `category_id`, `status`, `min_value`, `q`, `limit`, `offset` | 200 |
| `GET /records/{id}` | один запис | 200 |
| `POST /records` | створити запис | 201 |
| `PUT /records/{id}` | повна заміна полів | 200 |
| `DELETE /records/{id}` | видалити запис | 204 |
| `POST /records/bulk` | атомарне пакетне створення (1–100) | 201 |

Помилки: 404 — немає запису чи категорії, 409 — дублікат `code` / назви
категорії або непорожня категорія, 422 — некоректні дані.

## Приклади запитів

```bash
curl -i "http://127.0.0.1:8000/ping"
curl -i "http://127.0.0.1:8000/records?category_id=1&status=new&limit=5&offset=0"

curl -i -X POST "http://127.0.0.1:8000/records" \
  -H "Content-Type: application/json" \
  -d '{"code":"V01-TEST","title":"Навчальна знахідка","category_id":1,"value":7.5,"status":"new"}'

# пакет скасовується повністю: другий code уже є в базі -> 409
curl -i -X POST "http://127.0.0.1:8000/records/bulk" \
  -H "Content-Type: application/json" \
  -d '[{"code":"V01-ROLLBACK","title":"Перший елемент","category_id":1,"value":4.0,"status":"new"},
       {"code":"V01-01","title":"Дублікат коду","category_id":2,"value":5.0,"status":"new"}]'
```
