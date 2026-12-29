"""Run from the backend folder with: python -m pytest"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'app'))

import security_check
from app import app


class FakeResponse:
    def __init__(self, url, headers=None, is_redirect=False):
        self.url, self.headers, self.is_redirect = url, headers or {}, is_redirect

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass


@pytest.mark.parametrize('url', [
    'http://127.0.0.1', 'http://localhost', 'http://10.0.0.1',
    'http://192.168.1.1', 'http://169.254.169.254', 'http://[::1]',
    'ftp://1.1.1.1', 'file:///etc/passwd',
])
def test_unsafe_addresses_are_refused(url):
    with pytest.raises(security_check.InvalidURL):
        security_check.check_public(url)


def test_redirect_to_private_address_is_refused(monkeypatch):
    redirect = FakeResponse('http://1.1.1.1', {'Location': 'http://127.0.0.1/admin'}, True)
    monkeypatch.setattr(security_check.requests, 'get', lambda *a, **k: redirect)
    with pytest.raises(security_check.InvalidURL):
        security_check.fetch('http://1.1.1.1')


def test_counts_passed_checks(monkeypatch):
    page = FakeResponse('https://1.1.1.1/', {'X-Frame-Options': 'DENY'})
    monkeypatch.setattr(security_check, 'fetch', lambda url: page)
    monkeypatch.setattr(security_check, 'certificate_days_left', lambda host: 40)
    result = security_check.check_website_security('1.1.1.1')
    assert (result['passed'], result['total']) == (3, 7)


def test_empty_url():
    assert app.test_client().get('/api/check-security').status_code == 400
