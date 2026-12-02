"""Модульні тести перевірки даних і правила варіанта 1."""

import copy
import math

import pytest

from labs.lab04 import analysis
from labs.lab04.tests.conftest import CVE_ID, make_payload

VARIANT = 1


def decide(payload: dict) -> str:
    record = analysis.extract_record(payload, CVE_ID)
    return analysis.build_report(record, CVE_ID, VARIANT)["decision"]


@pytest.mark.parametrize(
    ("score", "expected"),
    [(6.9, "other"), (7.0, "review"), (7.1, "review"), (10, "review")],
)
def test_threshold_boundary_network(score, expected):
    # Змінено лише baseScore: перевірка порівняння, а не перерахунок CVSS
    assert decide(make_payload(score=score)) == expected


@pytest.mark.parametrize("vector", ["ADJACENT_NETWORK", "LOCAL", "PHYSICAL"])
def test_other_vector_with_high_score_is_other(vector):
    assert decide(make_payload(score=9.8, attack_vector=vector)) == "other"


def test_sample_gives_review(sample):
    record = analysis.extract_record(sample, CVE_ID)
    report = analysis.build_report(record, CVE_ID, VARIANT)
    assert report == {
        "cve_id": CVE_ID,
        "variant": 1,
        "description": "Synthetic vulnerability for offline API testing.",
        "vuln_status": "Analyzed",
        "cvss_version": "3.1",
        "score": 9.8,
        "score_source": "nvd@nist.gov",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "rule": {
            "threshold": 7.0,
            "field": "attackVector",
            "expected": "NETWORK",
        },
        "observed": "NETWORK",
        "decision": "review",
    }


def test_not_found_keeps_only_request_fields():
    report = analysis.build_report(
        analysis.extract_record({"vulnerabilities": []}, CVE_ID),
        CVE_ID,
        VARIANT,
    )
    assert report["decision"] == "not_found"
    assert report["cve_id"] == CVE_ID and report["variant"] == 1
    assert report["rule"]["field"] == "attackVector"
    for key in ("description", "vuln_status", "score", "observed", "vector"):
        assert report[key] is None


def test_rejected_ignores_high_score():
    payload = make_payload(score=9.8, status="Rejected")
    report = analysis.build_report(
        analysis.extract_record(payload, CVE_ID), CVE_ID, VARIANT
    )
    assert report["decision"] == "rejected"
    assert report["vuln_status"] == "Rejected"
    assert report["description"] == "Test record."
    assert report["score"] is None and report["observed"] is None


def test_missing_status_is_insufficient_data():
    assert decide(make_payload(status=None)) == "insufficient_data"


def test_missing_scores_is_insufficient_data():
    payload = make_payload()
    del payload["vulnerabilities"][0]["cve"]["metrics"]
    assert decide(payload) == "insufficient_data"


def test_empty_cvss_list_is_insufficient_data():
    payload = make_payload()
    payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"] = []
    assert decide(payload) == "insufficient_data"


def test_missing_rule_field_is_insufficient_data():
    report = analysis.build_report(
        analysis.extract_record(make_payload(attack_vector=None), CVE_ID),
        CVE_ID,
        VARIANT,
    )
    assert report["decision"] == "insufficient_data"
    assert report["score"] == 9.8
    assert report["observed"] is None


@pytest.mark.parametrize("bad_value", [None, "network", "SATELLITE", 1])
def test_invalid_rule_field_raises(bad_value):
    payload = make_payload()
    cvss = payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"]
    cvss[0]["cvssData"]["attackVector"] = bad_value
    record = analysis.extract_record(payload, CVE_ID)
    with pytest.raises(ValueError):
        analysis.build_report(record, CVE_ID, VARIANT)


@pytest.mark.parametrize(
    "bad_score", ["9.8", True, None, -0.1, 10.1, math.inf, math.nan]
)
def test_invalid_base_score_raises(bad_score):
    with pytest.raises(ValueError):
        analysis.extract_record(make_payload(score=bad_score), CVE_ID)


def test_null_metrics_raises():
    payload = make_payload()
    payload["vulnerabilities"][0]["cve"]["metrics"] = None
    with pytest.raises(ValueError):
        analysis.extract_record(payload, CVE_ID)


def test_mismatched_id_raises():
    with pytest.raises(ValueError):
        analysis.extract_record(make_payload(), "CVE-2099-99999")


def test_primary_has_priority_over_previous_secondary(sample):
    record = analysis.extract_record(sample, CVE_ID)
    assert record["metric"]["source"] == "nvd@nist.gov"
    assert record["metric"]["score"] == 9.8


def test_first_metric_is_used_without_primary(sample):
    metrics = sample["vulnerabilities"][0]["cve"]["metrics"]
    for item in metrics["cvssMetricV31"]:
        item["type"] = "Secondary"
    record = analysis.extract_record(sample, CVE_ID)
    assert record["metric"]["source"] == "secalert@example.org"
    report = analysis.build_report(record, CVE_ID, VARIANT)
    assert report["observed"] == "LOCAL"
    assert report["decision"] == "other"


def test_payload_is_not_modified(sample):
    original = copy.deepcopy(sample)
    analysis.build_report(
        analysis.extract_record(sample, CVE_ID), CVE_ID, VARIANT
    )
    assert sample == original


@pytest.mark.parametrize("variant", [0, 16, True, "1", 1.0])
def test_invalid_variant_raises(variant):
    with pytest.raises(ValueError):
        analysis.build_report(None, CVE_ID, variant)
