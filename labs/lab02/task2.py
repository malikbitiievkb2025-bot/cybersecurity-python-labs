"""Завдання 2, варіант 1: аналізатор журналів веб-сервера (access.log).

Розбирає рядки формату Nginx/Apache (Common Log Format), рахує IP-адреси
з помилками 4xx/5xx, шукає сигнатури SQLi, Directory Traversal і XSS,
фільтрує записи за часовим інтервалом та зберігає звіт у JSON або CSV.
"""

import csv
import json
import logging
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from urllib.parse import unquote_plus

logger = logging.getLogger("access_analyzer")

LOG_TIME_FORMAT = "%d/%b/%Y:%H:%M:%S %z"
ARG_TIME_FORMAT = "%Y-%m-%d %H:%M:%S"

# URI може містити пробіли (наприклад, у даних атаки), тому шукаємо
# найкоротший фрагмент до останнього " HTTP/x.y" у лапках.
LINE_PATTERN = re.compile(
    r"(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "
    r'"(?P<method>[A-Z]+) (?P<uri>.+?) (?P<protocol>HTTP/[\d.]+)" '
    r"(?P<status>\d{3}) (?P<size>\d+|-)"
)

ATTACK_SIGNATURES = {
    "SQLi": re.compile(
        r"('|\")\s*(or|and)\s+('?\d|'[^']*'\s*=)"
        r"|union(\s+all)?\s+select|--\s*$|;\s*drop\s+table"
        r"|'\s*or\s*'1'\s*=\s*'1",
        re.IGNORECASE,
    ),
    "Directory Traversal": re.compile(r"(\.\./|\.\.\\)"),
    "XSS": re.compile(
        r"<\s*script|javascript:|on(error|load)\s*=", re.IGNORECASE
    ),
}


@dataclass(frozen=True)
class LogEntry:
    """Один розібраний рядок журналу."""

    ip: str
    time: datetime
    method: str
    uri: str
    protocol: str
    status: int
    size: int


def parse_line(line: str) -> LogEntry | None:
    """Розібрати рядок журналу; None для рядка невідомого формату."""
    match = LINE_PATTERN.match(line.strip())
    if not match:
        return None
    try:
        time = datetime.strptime(match["time"], LOG_TIME_FORMAT)
    except ValueError:
        return None
    size = 0 if match["size"] == "-" else int(match["size"])
    return LogEntry(
        ip=match["ip"],
        time=time,
        method=match["method"],
        uri=match["uri"],
        protocol=match["protocol"],
        status=int(match["status"]),
        size=size,
    )


def load_entries(path: Path) -> tuple[list[LogEntry], int]:
    """Прочитати файл журналу; повернути записи та кількість пропусків."""
    entries: list[LogEntry] = []
    skipped = 0
    with path.open(encoding="utf-8") as file:
        for number, line in enumerate(file, start=1):
            if not line.strip():
                continue
            entry = parse_line(line)
            if entry is None:
                skipped += 1
                logger.warning("Line %d has unknown format, skipped", number)
            else:
                entries.append(entry)
    return entries, skipped


def filter_by_time(
    entries: list[LogEntry],
    start: datetime | None,
    end: datetime | None,
) -> list[LogEntry]:
    """Залишити записи в інтервалі [start, end] (час без поясу - локальний
    час журналу)."""

    def naive(moment: datetime) -> datetime:
        return moment.replace(tzinfo=None)

    return [
        entry
        for entry in entries
        if (start is None or naive(entry.time) >= start)
        and (end is None or naive(entry.time) <= end)
    ]


def top_error_ips(
    entries: list[LogEntry], min_status: int, top: int
) -> list[dict]:
    """Топ-N IP-адрес за кількістю відповідей зі статусом >= min_status."""
    totals: Counter[str] = Counter()
    by_status: defaultdict[str, Counter[int]] = defaultdict(Counter)
    for entry in entries:
        if entry.status >= min_status:
            totals[entry.ip] += 1
            by_status[entry.ip][entry.status] += 1
    return [
        {
            "ip": ip,
            "errors": count,
            "statuses": dict(sorted(by_status[ip].items())),
        }
        for ip, count in totals.most_common(top)
    ]


def detect_attacks(entries: list[LogEntry]) -> list[dict]:
    """Знайти сигнатури атак у URI (з урахуванням URL-кодування)."""
    alerts = []
    for entry in entries:
        decoded = unquote_plus(entry.uri)
        for attack, pattern in ATTACK_SIGNATURES.items():
            if pattern.search(decoded):
                alerts.append(
                    {
                        "attack": attack,
                        "ip": entry.ip,
                        "time": entry.time.isoformat(),
                        "request": f"{entry.method} {entry.uri}",
                        "decoded": decoded,
                        "status": entry.status,
                    }
                )
    return alerts


def build_report(
    entries: list[LogEntry],
    skipped: int,
    min_status: int,
    top: int,
) -> dict:
    """Зібрати підсумковий звіт аналізу."""
    times = [entry.time for entry in entries]
    return {
        "processed_entries": len(entries),
        "skipped_lines": skipped,
        "period": {
            "from": min(times).isoformat() if times else None,
            "to": max(times).isoformat() if times else None,
        },
        "min_status": min_status,
        "status_counts": dict(
            sorted(Counter(entry.status for entry in entries).items())
        ),
        "top_error_ips": top_error_ips(entries, min_status, top),
        "attacks": detect_attacks(entries),
    }


def save_report(report: dict, output: Path, fmt: str) -> None:
    """Зберегти звіт у JSON (повністю) або CSV (таблиця сповіщень і IP)."""
    output.parent.mkdir(parents=True, exist_ok=True)
    if fmt == "json":
        output.write_text(
            json.dumps(report, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        return
    with output.open("w", encoding="utf-8", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(["section", "ip", "value", "details"])
        for row in report["top_error_ips"]:
            details = "; ".join(
                f"{code}: {n}" for code, n in row["statuses"].items()
            )
            writer.writerow(
                ["top_error_ip", row["ip"], row["errors"], details]
            )
        for alert in report["attacks"]:
            writer.writerow(
                ["attack", alert["ip"], alert["attack"], alert["request"]]
            )


def print_summary(report: dict, top: int) -> None:
    """Вивести підсумок аналізу в консоль."""
    errors = report["top_error_ips"]
    print(
        f"\n=== Top-{top} IP Addresses with Error Statuses "
        f"(>= {report['min_status']}) ==="
    )
    if not errors:
        print("No error responses found.")
    for row in errors:
        details = ", ".join(
            f"{code}: {n}" for code, n in row["statuses"].items()
        )
        print(f"{row['ip']:<15} - {row['errors']:>3} errors ({details})")

    print("\n=== Detected Attack Signatures ===")
    if not report["attacks"]:
        print("No attack signatures found.")
    for alert in report["attacks"]:
        print(
            f"[ALERT] Potential {alert['attack']} from {alert['ip']}: "
            f'"{alert["request"]}" -> {alert["status"]}'
        )


def parse_time(value: str) -> datetime:
    """Перетворити аргумент 'YYYY-MM-DD HH:MM:SS' на datetime."""
    return datetime.strptime(value, ARG_TIME_FORMAT)


def run_analysis(
    log_file: Path,
    output: Path,
    min_status: int = 400,
    top: int = 5,
    fmt: str = "json",
    start: datetime | None = None,
    end: datetime | None = None,
) -> dict:
    """Повний цикл: читання, фільтрація, аналіз, вивід і збереження."""
    logger.info("Loading access log from %s...", log_file)
    entries, skipped = load_entries(log_file)
    if start or end:
        before = len(entries)
        entries = filter_by_time(entries, start, end)
        logger.info("Time filter kept %d of %d entries", len(entries), before)
    report = build_report(entries, skipped, min_status, top)
    period = report["period"]
    logger.info(
        "Processed %d log entries from %s to %s.",
        report["processed_entries"],
        period["from"],
        period["to"],
    )
    print_summary(report, top)
    save_report(report, output, fmt)
    logger.info("Analysis report saved to %s", output)
    return report
