"""Перевірка відповіді NVD та правило відбору за варіантом.

Функції працюють лише з аргументами: не читають файлів і змінних
середовища, не виконують HTTP-запитів, нічого не друкують і не
змінюють отриманий payload. Порушення контракту - ValueError.
"""

import math
from typing import Any

ALLOWED_VALUES = {
    "attackVector": {"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"},
    "attackComplexity": {"LOW", "HIGH"},
    "privilegesRequired": {"NONE", "LOW", "HIGH"},
    "userInteraction": {"NONE", "REQUIRED"},
    "scope": {"UNCHANGED", "CHANGED"},
    "confidentialityImpact": {"NONE", "LOW", "HIGH"},
    "integrityImpact": {"NONE", "LOW", "HIGH"},
    "availabilityImpact": {"NONE", "LOW", "HIGH"},
}

# Варіант -> (поріг T, поле cvssData, очікуване значення)
VARIANT_RULES: dict[int, tuple[float, str, str]] = {
    1: (7.0, "attackVector", "NETWORK"),
    2: (8.0, "attackComplexity", "LOW"),
    3: (7.0, "privilegesRequired", "NONE"),
    4: (8.0, "userInteraction", "NONE"),
    5: (7.0, "confidentialityImpact", "HIGH"),
    6: (7.0, "integrityImpact", "HIGH"),
    7: (7.0, "availabilityImpact", "HIGH"),
    8: (9.0, "scope", "CHANGED"),
    9: (5.0, "attackVector", "LOCAL"),
    10: (6.0, "privilegesRequired", "LOW"),
    11: (6.0, "userInteraction", "REQUIRED"),
    12: (6.0, "confidentialityImpact", "LOW"),
    13: (6.0, "integrityImpact", "LOW"),
    14: (6.0, "availabilityImpact", "LOW"),
    15: (8.0, "attackComplexity", "HIGH"),
}

REJECTED = "Rejected"
_MISSING = object()


def is_valid_variant(variant: object) -> bool:
    """Ціле число 1-15, яке не є bool."""
    return (
        isinstance(variant, int)
        and not isinstance(variant, bool)
        and variant in VARIANT_RULES
    )


def _optional_string(container: dict, key: str, where: str) -> str | None:
    """Відсутнє поле -> None; наявне має бути непорожнім рядком."""
    value = container.get(key, _MISSING)
    if value is _MISSING:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{where}.{key} must be a non-empty string")
    return value


def _english_description(cve: dict) -> str | None:
    descriptions = cve.get("descriptions", _MISSING)
    if descriptions is _MISSING:
        return None
    if not isinstance(descriptions, list):
        raise ValueError("cve.descriptions must be a list")
    found = None
    for item in descriptions:
        if not isinstance(item, dict):
            raise ValueError("cve.descriptions items must be objects")
        lang, value = item.get("lang"), item.get("value")
        if not isinstance(lang, str) or not isinstance(value, str):
            raise ValueError("description lang and value must be strings")
        if found is None and lang == "en" and value.strip():
            found = value
    return found


def _select_metric(cve: dict) -> dict | None:
    """Вибрати першу оцінку Primary, інакше першу оцінку списку."""
    metrics = cve.get("metrics", _MISSING)
    if metrics is _MISSING:
        return None
    if not isinstance(metrics, dict):
        raise ValueError("cve.metrics must be an object")
    items = metrics.get("cvssMetricV31", _MISSING)
    if items is _MISSING:
        return None
    if not isinstance(items, list):
        raise ValueError("metrics.cvssMetricV31 must be a list")
    if not items:
        return None
    if not all(isinstance(item, dict) for item in items):
        raise ValueError("cvssMetricV31 items must be objects")
    for item in items:
        if item.get("type") == "Primary":
            return item
    return items[0]


def _parse_metric(metric: dict) -> dict:
    """Перевірити вибрану оцінку й повернути її внутрішнє подання."""
    cvss_data = metric.get("cvssData")
    if not isinstance(cvss_data, dict):
        raise ValueError("cvssData must be an object")
    score = cvss_data.get("baseScore")
    if (
        isinstance(score, bool)
        or not isinstance(score, (int, float))
        or not math.isfinite(score)
        or not 0 <= score <= 10
    ):
        raise ValueError("baseScore must be a finite number from 0 to 10")
    version = _optional_string(cvss_data, "version", "cvssData")
    if version is not None and version != "3.1":
        raise ValueError("cvssData.version must be '3.1'")
    return {
        "score": score,
        "version": version,
        "vector": _optional_string(cvss_data, "vectorString", "cvssData"),
        "source": _optional_string(metric, "source", "metric"),
        "cvss_data": dict(cvss_data),  # копія, payload не змінюється
    }


def extract_record(payload: Any, cve_id: str) -> dict | None:
    """Перевірити відповідь NVD і повернути внутрішній запис або None.

    Формат запису::

        {
            "cve_id": str,
            "vuln_status": str | None,
            "description": str | None,
            "metric": None | {
                "score": float, "version": str | None,
                "vector": str | None, "source": str | None,
                "cvss_data": dict,
            },
        }

    None повертається, якщо список vulnerabilities порожній. Для
    відсутнього статусу або статусу Rejected оцінки не аналізуються
    (metric = None).
    """
    if not isinstance(payload, dict):
        raise ValueError("response must be a JSON object")
    vulnerabilities = payload.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        raise ValueError("vulnerabilities must be a list")
    if not vulnerabilities:
        return None
    if len(vulnerabilities) > 1:
        raise ValueError("expected at most one vulnerability")
    item = vulnerabilities[0]
    if not isinstance(item, dict) or not isinstance(item.get("cve"), dict):
        raise ValueError("vulnerability must contain object 'cve'")
    cve = item["cve"]
    if cve.get("id") != cve_id:
        raise ValueError("cve.id does not match the requested identifier")

    status = _optional_string(cve, "vulnStatus", "cve")
    record = {
        "cve_id": cve_id,
        "vuln_status": status,
        "description": _english_description(cve),
        "metric": None,
    }
    if status is None or status == REJECTED:
        return record
    selected = _select_metric(cve)
    if selected is not None:
        record["metric"] = _parse_metric(selected)
    return record


def build_report(record: dict | None, cve_id: str, variant: int) -> dict:
    """Застосувати правило варіанта й повернути словник звіту."""
    if not is_valid_variant(variant):
        raise ValueError("variant must be an integer from 1 to 15")
    threshold, field, expected = VARIANT_RULES[variant]
    report: dict[str, Any] = {
        "cve_id": cve_id,
        "variant": variant,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {"threshold": threshold, "field": field, "expected": expected},
        "observed": None,
        "decision": "not_found",
    }
    if record is None:
        return report

    report["description"] = record.get("description")
    report["vuln_status"] = status = record.get("vuln_status")
    if status == REJECTED:
        report["decision"] = "rejected"
        return report
    metric = record.get("metric")
    if status is None or metric is None:
        report["decision"] = "insufficient_data"
        return report

    report.update(
        cvss_version=metric["version"],
        score=metric["score"],
        score_source=metric["source"],
        vector=metric["vector"],
    )
    observed = metric["cvss_data"].get(field, _MISSING)
    if observed is _MISSING:
        report["decision"] = "insufficient_data"
        return report
    if not isinstance(observed, str) or observed not in ALLOWED_VALUES[field]:
        raise ValueError(f"cvssData.{field} has an invalid value")
    report["observed"] = observed
    matches = metric["score"] >= threshold and observed == expected
    report["decision"] = "review" if matches else "other"
    return report
