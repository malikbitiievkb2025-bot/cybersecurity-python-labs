"""Тести командного інтерфейсу та інтеграційні тести локального режиму."""

import json
from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client, main
from labs.lab04.tests.conftest import CVE_ID, SAMPLE_PATH, make_payload


def test_local_run_builds_report_without_network(monkeypatch, capsys):
    fetch = Mock(side_effect=AssertionError("network must not be used"))
    monkeypatch.setattr(main.api_client, "fetch_response", fetch)

    code = main.main(["--cve", CVE_ID, "--input", str(SAMPLE_PATH)])
    out, err = capsys.readouterr()

    assert code == 0
    assert err == ""
    report = json.loads(out)
    assert report["decision"] == "review"
    assert report["observed"] == "NETWORK"
    fetch.assert_not_called()


def test_online_mode_uses_client(monkeypatch, capsys):
    fetch = Mock(return_value=make_payload(score=5.0))
    monkeypatch.setattr(main.api_client, "fetch_response", fetch)

    assert main.main(["--cve", CVE_ID]) == 0
    fetch.assert_called_once_with(CVE_ID)
    assert json.loads(capsys.readouterr().out)["decision"] == "other"


def test_not_found_report_exit_zero(tmp_path, capsys):
    path = tmp_path / "empty.json"
    path.write_text('{"vulnerabilities": []}', encoding="utf-8")
    assert main.main(["--cve", CVE_ID, "--input", str(path)]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "not_found"


def test_missing_file(tmp_path, capsys):
    path = tmp_path / "missing.json"
    assert main.main(["--cve", CVE_ID, "--input", str(path)]) == 1
    out, err = capsys.readouterr()
    assert out == ""
    assert "не знайдено" in err
    assert "Traceback" not in err


def test_invalid_json_file(tmp_path, capsys):
    path = tmp_path / "broken.json"
    path.write_text("{not json", encoding="utf-8")
    assert main.main(["--cve", CVE_ID, "--input", str(path)]) == 1
    out, err = capsys.readouterr()
    assert out == "" and "JSON" in err


def test_structure_error_exit_one(tmp_path, capsys):
    path = tmp_path / "bad.json"
    path.write_text('{"vulnerabilities": {}}', encoding="utf-8")
    assert main.main(["--cve", CVE_ID, "--input", str(path)]) == 1
    assert "структура" in capsys.readouterr().err


def test_http_error_message(monkeypatch, capsys):
    response = Mock(spec=requests.Response)
    response.status_code = 404
    error = requests.exceptions.HTTPError("404", response=response)
    monkeypatch.setattr(
        main.api_client, "fetch_response", Mock(side_effect=error)
    )
    assert main.main(["--cve", CVE_ID]) == 1
    out, err = capsys.readouterr()
    assert out == "" and "404" in err


def test_timeout_message(monkeypatch, capsys):
    monkeypatch.setattr(
        api_client.requests,
        "get",
        Mock(side_effect=requests.exceptions.Timeout()),
    )
    assert main.main(["--cve", CVE_ID]) == 1
    assert "час очікування" in capsys.readouterr().err


@pytest.mark.parametrize(
    "cve", ["cve-2021-44228", "CVE-21-44228", "CVE-2021-123", "CVE-2021-1x"]
)
def test_invalid_cve_argument(cve, capsys):
    with pytest.raises(SystemExit) as exc_info:
        main.main(["--cve", cve])
    assert exc_info.value.code == 2
    assert "CVE-YYYY-NNNN" in capsys.readouterr().err


def test_cve_is_required():
    with pytest.raises(SystemExit) as exc_info:
        main.main([])
    assert exc_info.value.code == 2


@pytest.mark.parametrize("variant", [0, 16, True, "1"])
def test_invalid_variant_number(monkeypatch, capsys, variant):
    monkeypatch.setattr(main, "VARIANT_NUMBER", variant)
    code = main.main(["--cve", CVE_ID, "--input", str(SAMPLE_PATH)])
    assert code == 2
    assert "VARIANT_NUMBER" in capsys.readouterr().err
