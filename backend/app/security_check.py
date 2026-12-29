import ipaddress
import socket
import ssl
import time
from urllib.parse import urljoin, urlparse

import certifi
import requests

TIMEOUT = 10
MAX_REDIRECTS = 5

SECURITY_HEADERS = {
    'Strict-Transport-Security': 'Makes browsers always use HTTPS',
    'Content-Security-Policy': 'Limits which scripts and content can load',
    'X-Content-Type-Options': 'Stops browsers guessing file types',
    'X-Frame-Options': 'Stops other sites embedding this one (clickjacking)',
    'Referrer-Policy': 'Controls what is shared with other sites',
}


class InvalidURL(ValueError):
    """The address can't or shouldn't be checked."""


def normalise(url):
    url = url.strip()
    return url if '://' in url else f'https://{url}'


def check_public(url):
    """Refuse private addresses, so the tool can't be used to reach internal systems (SSRF)."""
    parts = urlparse(url)
    if parts.scheme not in ('http', 'https') or not parts.hostname:
        raise InvalidURL('Enter a web address such as https://example.com')
    try:
        found = socket.getaddrinfo(parts.hostname, None)
    except (socket.gaierror, UnicodeError):
        raise InvalidURL('That website could not be found')
    if not all(ipaddress.ip_address(entry[4][0].split('%')[0]).is_global for entry in found):
        raise InvalidURL('Private and local addresses are not allowed')


def fetch(url):
    """Follow redirects one at a time, checking each address."""
    for _ in range(MAX_REDIRECTS + 1):
        check_public(url)
        with requests.get(url, timeout=TIMEOUT, allow_redirects=False, stream=True) as response:
            if not response.is_redirect:
                return response
            url = urljoin(url, response.headers['Location'])
    raise InvalidURL('The website redirects too many times')


def certificate_days_left(hostname):
    """Days until the certificate expires, or None if it isn't valid."""
    try:
        context = ssl.create_default_context(cafile=certifi.where())
        with socket.create_connection((hostname, 443), timeout=TIMEOUT) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as tls:
                expires = ssl.cert_time_to_seconds(tls.getpeercert()['notAfter'])
        return int((expires - time.time()) // 86400)
    except OSError:
        return None


def check_website_security(url):
    try:
        response = fetch(normalise(url))
    except requests.RequestException:
        raise InvalidURL('Could not connect to that website')

    final = urlparse(response.url)
    days_left = certificate_days_left(final.hostname)
    checks = [
        {'name': 'HTTPS', 'passed': final.scheme == 'https',
         'detail': 'Visitors end up on an encrypted page'},
        {'name': 'Certificate', 'passed': days_left is not None,
         'detail': 'No valid certificate found' if days_left is None else f'Valid for {days_left} more days'},
    ]
    for name, purpose in SECURITY_HEADERS.items():
        checks.append({'name': name, 'passed': name in response.headers, 'detail': purpose})

    return {
        'url': response.url,
        'passed': sum(check['passed'] for check in checks),
        'total': len(checks),
        'checks': checks,
    }
