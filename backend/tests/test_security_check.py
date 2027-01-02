"""Run from the backend folder with: python -m pytest. Nothing here uses the internet."""
import sys
from pathlib import Path

import pytest
from urllib3 import HTTPHeaderDict

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'app'))

import reputation
import security_check
from address import check_address
from app import app
from page import check_page

ALL_HEADERS = {
    'Strict-Transport-Security': 'max-age=31536000', 'Content-Security-Policy': "default-src 'self'", 'X-Frame-Options': 'DENY',
    'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer',
}


def state(checks, name):
    return next(c['state'] for c in checks if c['name'] == name)


class FakeResponse:
    def __init__(self, headers=None, location=None):
        self.headers, self.location = HTTPHeaderDict(headers or {}), location

    def get_redirect_location(self):
        return self.location


@pytest.fixture
def site(monkeypatch):
    """A pretend website. Change its settings in a test before checking it."""
    settings = {'headers': ALL_HEADERS, 'body': '<title>Hello</title>', 'age': 4000, 'listed': False, 'certificate': (60, 'TLSv1.3', '')}

    def fetch(url):
        if settings.get('down'):
            raise security_check.Unreachable('The website didn’t answer')
        return [(url, '1.1.1.1')], FakeResponse(settings['headers']), settings['body'].encode()

    monkeypatch.setattr(security_check, 'fetch', fetch)
    monkeypatch.setattr(security_check, 'read_certificate', lambda *a: settings['certificate'])
    monkeypatch.setattr(reputation, 'is_listed', lambda *a: settings['listed'])
    monkeypatch.setattr(reputation, 'domain_age', lambda d: settings['age'])
    monkeypatch.setattr(reputation, 'dns', lambda *a: (0, ['v=DMARC1; p=reject']))
    return settings


# Staying safe while checking

@pytest.mark.parametrize('url', [
    'http://127.0.0.1', 'http://localhost', 'http://10.0.0.1', 'http://192.168.1.1', 'http://169.254.169.254', 'http://[::1]',
    'http://[::ffff:127.0.0.1]', 'http://2130706433.', 'ftp://1.1.1.1', 'file:///etc/passwd', 'http://a b.com', 'javascript:alert(1)', 'word',
])
def test_unsafe_addresses_are_refused(url):
    with pytest.raises((security_check.InvalidURL, security_check.Unreachable)):
        security_check.check_public(url)


def test_redirect_to_private_address_is_refused(monkeypatch):
    monkeypatch.setattr(security_check, 'request', lambda *a, **k: (FakeResponse(location='http://127.0.0.1/admin'), b''))
    with pytest.raises(security_check.InvalidURL):
        security_check.fetch('http://1.1.1.1')


def test_connects_to_the_address_it_checked(monkeypatch):
    """A second lookup could give a private address (DNS rebinding)"""
    used = []
    monkeypatch.setattr(security_check.socket, 'getaddrinfo', lambda *a, **k: [(0, 0, 0, '', ('1.1.1.1', 80))])
    monkeypatch.setattr(security_check, 'request', lambda url, ip, **k: used.append(ip) or (FakeResponse(), b''))
    security_check.fetch('http://example.com')
    assert used == ['1.1.1.1']


def test_endless_redirects_stop(monkeypatch):
    monkeypatch.setattr(security_check, 'check_public', lambda url: '1.1.1.1')
    monkeypatch.setattr(security_check, 'request', lambda *a, **k: (FakeResponse(location='/again'), b''))
    with pytest.raises(security_check.Unreachable):
        security_check.fetch('http://example.com')


# The address

@pytest.mark.parametrize('url,name', [
    ('https://paypa1.com', 'Lookalike name'), ('https://arnazon.com', 'Lookalike name'), ('https://secure-hdfcbank.in', 'Lookalike name'),
    ('https://paypal-login.pages.dev', 'Lookalike name'), ('https://micorsoft.com', 'Lookalike name'), ('https://netflix.login-update.com', 'Lookalike name'),
    ('https://xn--80ak6aa92e.com', 'Disguised letters'), ('https://google.com@evil.example', 'Hidden destination'), ('http://1.1.1.1', 'Named website'),
    ('https://verify-account.com', 'Pressure words'), ('https://someone.github.io/netflix/', 'Own website'),
])
def test_scam_addresses_fail(url, name):
    assert state(check_address(url), name) == 'fail'


@pytest.mark.parametrize('url', [
    'https://example.com', 'https://www.google.co.in/search?q=login', 'https://amazon.in', 'https://login.microsoftonline.com', 'https://www.onlinesbi.sbi',
    'https://sbi.bank.in', 'https://uidai.gov.in', 'https://apply.com', 'https://cloud.com', 'https://en.wikipedia.org/wiki/PayPal', 'https://developer.apple.com',
])
def test_honest_addresses_pass(url):
    assert [c['name'] for c in check_address(url) if c['state'] != 'pass'] == []


@pytest.mark.parametrize('url,name', [('https://bit.ly/abc', 'Short link'), ('https://thing.top', 'Website ending'), ('https://me.pages.dev', 'Own website'), ('https://a.example.com:8443', 'Normal shape')])
def test_smaller_warnings(url, name):
    assert state(check_address(url), name) == 'warn'


# The page

@pytest.mark.parametrize('url,body,name,expected', [
    ('https://x.com.example', '<title>PayPal: log in</title><input type=password>', 'Honest identity', 'fail'),
    ('https://paypal.com', '<title>PayPal: log in</title><input type=password>', 'Honest identity', 'pass'),
    ('https://blog.example', '<title>How PayPal works</title>', 'Honest identity', 'pass'),
    ('http://x.example', '<input type=password>', 'Password safety', 'fail'),
    ('https://x.example', '<form action="https://evil.test/in"><input type=password></form>', 'Password safety', 'fail'),
    ('https://x.example', '<form action="/in"><input type=password></form>', 'Password safety', 'pass'),
    ('https://x.example', '<textarea placeholder="Enter your recovery phrase"></textarea>', 'Private details', 'fail'),
    ('https://x.example', '<input name="cvv">', 'Private details', 'warn'),
    ('https://x.example', '<meta http-equiv="refresh" content="0; url=https://evil.test">', 'Stays put', 'warn'),
    ('https://x.example', '<script>eval(atob("YQ=="))</script>', 'Readable code', 'warn'),
    ('https://x.example', '<iframe src="https://evil.test" style="display: none"></iframe>', 'Nothing hidden', 'warn'),
    ('https://x.example', '<noscript><iframe src="https://t.test" width=0></iframe></noscript>', 'Nothing hidden', 'pass'),
    ('https://x.example', '<<<form <input type=', 'Honest identity', 'pass'),
])
def test_page(url, body, name, expected):
    assert state(check_page(url, {}, body), name) == expected


def test_password_on_a_new_site_is_a_warning():
    assert state(check_page('https://x.example', {}, '<input type=password>', 'very new site'), 'Password safety') == 'warn'


def test_download():
    assert state(check_page('https://x.example/setup.exe', {'Content-Type': 'application/octet-stream'}, ''), 'No surprise download') == 'fail'


# The score

def test_good_site(site):
    result = security_check.check_website_security('example.com')
    assert (result['score'], result['verdict'], result['passed']) == (100, 'safe', result['total'])


def test_missing_headers_alone_dont_make_a_site_dangerous(site):
    site['headers'] = {}
    result = security_check.check_website_security('example.com')
    assert result['verdict'] == 'safe' and result['score'] == 90


@pytest.mark.parametrize('change,most', [({'listed': True}, 10), ({'age': 5, 'body': '<input type=password>'}, 40), ({'certificate': (None, 'TLSv1.3', 'It has expired')}, 70)])
def test_strong_signs_lower_the_score(site, change, most):
    site.update(change)
    assert security_check.check_website_security('example.com')['score'] <= most


def test_old_site_with_a_similar_name_is_only_a_warning(site):
    assert state(security_check.check_website_security('arnazon.com')['checks'], 'Lookalike name') == 'warn'
    site['age'] = 20
    assert security_check.check_website_security('arnazon.com')['verdict'] == 'danger'


def test_site_that_is_down_is_never_called_safe(site):
    site['down'] = True
    result = security_check.check_website_security('example.com')
    assert result['verdict'] == 'careful' and result['problem']


def test_slow_lookups_dont_hold_up_the_answer(site, monkeypatch):
    monkeypatch.setattr(security_check, 'LOOKUP_LIMIT', .2)
    monkeypatch.setattr(reputation, 'is_listed', lambda *a: security_check.time.sleep(1))
    assert state(security_check.check_website_security('example.com')['checks'], 'Quad9 blocklist') == 'unknown'


def test_every_check_is_explained(site):
    found = {(c['group'], c['name']) for c in security_check.check_website_security('example.com')['checks']}
    assert found == {(group, name) for group, checks in security_check.ABOUT.items() for name in checks}


# The web app

def test_bad_requests():
    client = app.test_client()
    assert client.get('/api/check-security').status_code == 400
    assert client.get('/api/check-security?url=http://127.0.0.1').status_code == 400


def test_the_app_protects_its_own_visitors():
    response = app.test_client().get('/')
    assert response.status_code == 200 and all(name in response.headers for name in ALL_HEADERS if name != 'Strict-Transport-Security')
