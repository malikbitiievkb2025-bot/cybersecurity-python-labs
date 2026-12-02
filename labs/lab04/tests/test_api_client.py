"""Тести HTTP-клієнта з підміною requests.get."""

from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client

CVE_ID = "CVE-2099-10001"
EXPECTED_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def make_response(payload=None, status_code=200) -> Mock:
    response = Mock(spec=requests.Response)
    response.status_code = status_code
    response.headers = {"Content-Type": "application/json; charset=utf-8"}
    response.json.return_value = payload
    return response


def test_fetch_uses_expected_request(monkeypatch):
    payload = {"startIndex": 0, "totalResults": 0, "vulnerabilities": []}
    response = make_response(payload)
    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    assert api_client.fetch_response(CVE_ID) == payload
    fake_get.assert_called_once_with(
        EXPECTED_URL,
        params={"cveId": CVE_ID},
        headers={"Accept": "application/json"},
        timeout=(3.05, 10),
        allow_redirects=False,
    )
    response.raise_for_status.assert_called_once_with()


def test_headers_without_key():
    assert api_client.build_headers() == {"Accept": "application/json"}


@pytest.mark.parametrize("value", ["", "   "])
def test_blank_key_is_ignored(monkeypatch, value):
    monkeypatch.setenv("NVD_API_KEY", value)
    assert api_client.build_headers() == {"Accept": "application/json"}


def test_headers_with_fake_key_are_sent(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "  fake-test-key  ")
    fake_get = Mock(return_value=make_response({"vulnerabilities": []}))
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    api_client.fetch_response(CVE_ID)
    _, kwargs = fake_get.call_args
    assert kwargs["headers"] == {
        "Accept": "application/json",
        "apiKey": "fake-test-key",
    }
    assert "fake-test-key" not in str(fake_get.call_args.args)
    assert kwargs["params"] == {"cveId": CVE_ID}


def test_http_error_is_raised(monkeypatch):
    response = make_response(status_code=503)
    response.raise_for_status.side_effect = requests.exceptions.HTTPError(
        "503 Server Error", response=response
    )
    monkeypatch.setattr(
        api_client.requests, "get", Mock(return_value=response)
    )
    with pytest.raises(requests.exceptions.HTTPError):
        api_client.fetch_response(CVE_ID)
    response.json.assert_not_called()


@pytest.mark.parametrize(
    "exc",
    [requests.exceptions.ConnectionError, requests.exceptions.Timeout],
)
def test_network_errors_are_raised(monkeypatch, exc):
    monkeypatch.setattr(api_client.requests, "get", Mock(side_effect=exc()))
    with pytest.raises(exc):
        api_client.fetch_response(CVE_ID)


def test_redirect_status_is_rejected(monkeypatch):
    response = make_response(status_code=302)
    monkeypatch.setattr(
        api_client.requests, "get", Mock(return_value=response)
    )
    with pytest.raises(api_client.UnexpectedStatusError):
        api_client.fetch_response(CVE_ID)


def test_invalid_json_is_raised(monkeypatch):
    response = make_response()
    response.json.side_effect = requests.exceptions.JSONDecodeError(
        "Invalid JSON", "{", 1
    )
    monkeypatch.setattr(
        api_client.requests, "get", Mock(return_value=response)
    )
    with pytest.raises(requests.exceptions.JSONDecodeError):
        api_client.fetch_response(CVE_ID)


def test_real_network_is_blocked():
    with pytest.raises(AttributeError):
        requests.get(EXPECTED_URL, timeout=1)
