"""Спільні фікстури тестів ЛР №4."""

import copy
import json
from pathlib import Path

import pytest

SAMPLE_PATH = Path(__file__).resolve().parents[1] / "data" / "nvd_sample.json"
CVE_ID = "CVE-2099-10001"


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch):
    """Заборонити справжні запити Requests і прибрати успадкований ключ."""
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.delattr("requests.sessions.Session.request")


@pytest.fixture(scope="session")
def _sample_original() -> dict:
    return json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))


@pytest.fixture
def sample(_sample_original) -> dict:
    """Нова глибока копія синтетичної відповіді для кожного тесту."""
    return copy.deepcopy(_sample_original)


def make_payload(
    score=9.8,
    attack_vector="NETWORK",
    status="Analyzed",
    metric_type="Primary",
) -> dict:
    """Мінімальна коректна відповідь NVD для тестів правила."""
    cvss_data = {
        "version": "3.1",
        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "baseScore": score,
    }
    if attack_vector is not None:
        cvss_data["attackVector"] = attack_vector
    cve = {
        "id": CVE_ID,
        "descriptions": [{"lang": "en", "value": "Test record."}],
        "metrics": {
            "cvssMetricV31": [
                {
                    "source": "nvd@nist.gov",
                    "type": metric_type,
                    "cvssData": cvss_data,
                }
            ]
        },
    }
    if status is not None:
        cve["vulnStatus"] = status
    return {"vulnerabilities": [{"cve": cve}]}
