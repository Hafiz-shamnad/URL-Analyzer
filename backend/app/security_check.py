import ipaddress
import re
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as TooSlow
from urllib.parse import urljoin, urlsplit

import certifi
import urllib3

import reputation
from address import check_address, find_copied_brand, free_host, is_official, readable, result, site_of
from page import check_page

TIMEOUT = 8
LOOKUP_LIMIT = 9  # Seconds to wait for all outside lookups together
MAX_REDIRECTS = 8
MAX_BYTES = 1_500_000
GROUPS = {'address': 'Address', 'reputation': 'Reputation', 'connection': 'Connection', 'redirects': 'Redirects', 'page': 'Page', 'headers': 'Protection'}
# What each check looks for, shown on the "All checks" page
ABOUT = {
    'address': {'Lookalike name': 'Copies or misspells a well-known name, such as paypa1 or arnazon', 'Own website': 'Free hosting, where anyone can publish in minutes',
                'Disguised letters': 'Foreign letters that look like ordinary ones', 'Hidden destination': 'An @ sign that hides where the link really goes',
                'Named website': 'A bare number instead of a name', 'Pressure words': 'Words such as verify, login or reward', 'Website ending': 'Endings that scams use often, such as .top or .icu',
                'Short link': 'Shorteners such as bit.ly that hide the address', 'Normal shape': 'Very long, random or oddly built addresses'},
    'reputation': {'Cloudflare blocklist': 'Known malware and phishing sites', 'Control D blocklist': 'Known malware and phishing sites', 'DNS4EU blocklist': 'The EU’s public protection service',
                   'Quad9 blocklist': 'Threat reports from security companies', 'Website age': 'Most scam sites are only days or weeks old', 'Fake email protection': 'A DMARC rule that blocks emails faking its name'},
    'connection': {'HTTPS': 'Others can’t read what you send', 'Certificate': 'Trusted and made for this website', 'Certificate date': 'Not about to expire', 'Modern encryption': 'TLS 1.2 or newer'},
    'redirects': {'Same website': 'The link leads where it says', 'Few redirects': 'Long chains are used to hide a destination', 'Stays encrypted': 'No step turns encryption off'},
    'page': {'Honest identity': 'A login page that copies another company', 'Password safety': 'Passwords sent unencrypted, to another site, or asked for on a new site', 'Private details': 'Asks for cards, codes, IDs or wallet phrases',
             'No surprise download': 'Starts a download instead of opening a page', 'Stays put': 'Moves you to another site after loading', 'Readable code': 'Scrambled code that hides what it does', 'Nothing hidden': 'Invisible frames or unencrypted code'},
    'headers': {'Always HTTPS': 'Strict-Transport-Security', 'Script rules': 'Content-Security-Policy', 'No clickjacking': 'X-Frame-Options or frame-ancestors', 'File types': 'X-Content-Type-Options',
                'Visitor privacy': 'Referrer-Policy', 'Cookies': 'Secure and HttpOnly cookies', 'Quiet server': 'Doesn’t reveal software versions'},
}
AGENT = 'Mozilla/5.0 (compatible; URL-Analyzer; +https://github.com/Hafiz-shamnad/URL-Analyzer)'


# Broken certificates are opened on purpose, and reported by the certificate check
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class InvalidURL(ValueError):
    """The address can't or shouldn't be checked."""


class Unreachable(Exception):
    """The address is fine to check, but the website didn't answer."""


def normalise(url):
    url = url.strip()
    url = url if re.match(r'[a-z][a-z0-9+.-]*://', url, re.I) else f'https://{url}'
    return url


def parse(url):
    """Split an address and refuse anything that isn't a normal web link"""
    try:
        parts = urlsplit(url)
        host = (parts.hostname or '').rstrip('.').encode('idna').decode().lower()
        port = parts.port
    except (ValueError, UnicodeError):
        raise InvalidURL('That doesn’t look like a web address')
    if parts.scheme not in ('http', 'https') or not host or len(url) > 2000 or re.search(r'[\s\\<>"]', url):
        raise InvalidURL('Enter a web address such as example.com')
    if '.' not in host and ':' not in host and host != 'localhost':
        raise InvalidURL('Enter a web address such as example.com')
    return parts, host, port or (443 if parts.scheme == 'https' else 80)


def check_public(url):
    """Refuse private addresses, so the tool can't be used to reach internal systems (SSRF).

    Returns the IP address to connect to. Using that same address for the request means
    a site can't pass this check and then point its name somewhere private.
    """
    _, host, port = parse(url)
    try:
        found = {entry[4][0].split('%')[0] for entry in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)}
    except (socket.gaierror, UnicodeError):
        raise Unreachable('This website doesn’t exist, or was taken down')
    for ip in map(ipaddress.ip_address, found):
        inner = getattr(ip, 'ipv4_mapped', None) or getattr(ip, 'sixtofour', None) or ip
        if not ip.is_global or not inner.is_global or ip.is_multicast:
            raise InvalidURL('Private and local addresses are not allowed')
    return min(found, key=lambda ip: ':' in ip)


def request(url, ip, verify=True):
    """One GET to a checked IP address, without following redirects"""
    parts, host, port = parse(url)
    options = {'timeout': urllib3.Timeout(connect=5, read=TIMEOUT), 'retries': False}
    if parts.scheme == 'https':
        pool = urllib3.HTTPSConnectionPool(ip, port, server_hostname=host, assert_hostname=host if verify else False,
                                           cert_reqs='CERT_REQUIRED' if verify else 'CERT_NONE', ca_certs=certifi.where(), **options)
    else:
        pool = urllib3.HTTPConnectionPool(ip, port, **options)
    name = host if port in (80, 443) else f'{host}:{port}'
    path = urllib3.util.parse_url(url).request_uri
    headers = {'Host': name, 'User-Agent': AGENT, 'Accept': 'text/html,*/*;q=0.8', 'Accept-Language': 'en', 'Accept-Encoding': 'gzip, deflate'}
    started = time.monotonic()
    with pool:
        response = pool.request('GET', path, headers=headers, redirect=False, preload_content=False)
        body = b''
        if not response.get_redirect_location():
            for chunk in response.stream(65536, decode_content=True):
                body += chunk
                if len(body) > MAX_BYTES or time.monotonic() - started > TIMEOUT * 1.5:
                    break
        response.close()
    return response, body


def fetch(url):
    """Follow redirects one at a time, checking each address. Returns every step and the last response."""
    steps = []
    for _ in range(MAX_REDIRECTS + 1):
        ip = check_public(url)
        steps.append((url, ip))
        try:
            try:
                response, body = request(url, ip)
            except urllib3.exceptions.SSLError:
                # Still look at the page, which helps with scam sites. The certificate check reports the problem.
                response, body = request(url, ip, verify=False)
        except (urllib3.exceptions.HTTPError, OSError, ValueError):
            raise Unreachable('The website didn’t answer')
        location = response.get_redirect_location()
        if not location:
            return steps, response, body
        url = urljoin(url, location)
    raise Unreachable('The website redirects too many times')


def read_certificate(host, ip, port=443):
    """(days left or None, TLS version or None, what is wrong)"""
    problem = ''
    for verify in (True, False):
        context = ssl.create_default_context(cafile=certifi.where())
        if not verify:
            context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        try:
            with socket.create_connection((ip, port), timeout=5) as sock, context.wrap_socket(sock, server_hostname=host) as tls:
                if not verify:
                    return None, tls.version(), problem
                expires = ssl.cert_time_to_seconds(tls.getpeercert()['notAfter'])
                return int((expires - time.time()) // 86400), tls.version(), ''
        except ssl.SSLCertVerificationError as error:
            reason = error.verify_message.lower()
            problem = 'It has expired' if 'expired' in reason else 'It belongs to another website' if 'match' in reason or 'mismatch' in reason \
                else 'It isn’t from a trusted issuer'
        except OSError:
            break
    return None, None, problem


def check_connection(url, ip):
    parts, host, port = parse(url)
    secure = parts.scheme == 'https'
    days, version, problem = read_certificate(host, ip, port if secure else 443)
    out = [result('connection', 'HTTPS', 'pass' if secure else 'fail', 'The connection is encrypted' if secure else 'Others on the network can read what you send', 0 if secure else 25, 4)]
    if days is not None:
        out.append(result('connection', 'Certificate', 'pass', 'Trusted and made for this website', weight=4))
        soon = days < 14
        out.append(result('connection', 'Certificate date', 'warn' if soon else 'pass', f'Valid for {days} more day{"" if days == 1 else "s"}', 3 if soon else 0))
    elif problem or not secure:
        out.append(result('connection', 'Certificate', 'fail', problem or 'The site doesn’t have one', 30 if secure else 5, 4))
    else:
        out.append(result('connection', 'Certificate', 'unknown', 'Couldn’t read it this time'))
    if version:
        modern = version in ('TLSv1.2', 'TLSv1.3')
        out.append(result('connection', 'Modern encryption', 'pass' if modern else 'warn', version.replace('v', ' '), 0 if modern else 10))
    return out, days


def check_redirects(steps):
    urls = [url for url, _ in steps]
    sites = [site_of(urlsplit(u).hostname or '') for u in urls]
    count = len(urls) - 1
    out = []
    if sites[0] != sites[-1] and not (is_official(sites[0]) and is_official(sites[-1])):
        # Short links are supposed to lead elsewhere, and they are already marked in the address checks
        out.append(result('redirects', 'Same website', 'warn', f'You end up on {sites[-1]}, not {sites[0]}', 6, 3))
    else:
        out.append(result('redirects', 'Same website', 'pass', 'You stay on the website in the link', weight=3))
    many = count > 3
    out.append(result('redirects', 'Few redirects', 'warn' if many else 'pass', 'Opens directly' if not count else f'{count} redirect{"" if count == 1 else "s"} before the page opens', 8 if many else 0, 2))
    dropped = any(a.startswith('https:') and b.startswith('http:') for a, b in zip(urls, urls[1:]))
    out.append(result('redirects', 'Stays encrypted', 'fail' if dropped else 'pass', 'A redirect turns encryption off' if dropped else 'No redirect turns encryption off', 20 if dropped else 0, 3))
    return out


def check_headers(headers, cookies, secure):
    """These protect visitors of an honest site. Missing ones are common, so they cost little."""
    out = []

    def add(name, ok, good, bad, risk=2, weight=1):
        out.append(result('headers', name, 'pass' if ok else 'warn', good if ok else bad, 0 if ok else risk, weight))

    get = lambda name: headers.get(name, '').lower()
    hsts = re.search(r'max-age\s*=\s*"?(\d+)', get('Strict-Transport-Security'))
    add('Always HTTPS', bool(hsts and secure and int(hsts.group(1)) >= 15552000), 'Browsers always use encryption here',
        'Strict-Transport-Security is missing' if not hsts else 'Strict-Transport-Security is set for too short a time', 3, 2)
    csp = get('Content-Security-Policy')
    rules = dict(rule.strip().partition(' ')[::2] for rule in csp.split(';') if rule.strip())
    scripts = rules.get('script-src', rules.get('default-src'))
    loose = scripts is None or ("'unsafe-inline'" in scripts and 'nonce-' not in scripts and 'sha256-' not in scripts) or '*' in scripts.split()
    add('Script rules', bool(csp) and not loose, 'Only approved code can run', 'Content-Security-Policy is missing' if not csp else 'Content-Security-Policy lets any inline code run', 3, 2)
    add('No clickjacking', get('X-Frame-Options') in ('deny', 'sameorigin') or 'frame-ancestors' in rules, 'Other sites can’t embed it',
        'Other sites can embed it and trick clicks')
    add('File types', get('X-Content-Type-Options') == 'nosniff', 'Browsers won’t guess file types', 'X-Content-Type-Options is missing', 1)
    policy = get('Referrer-Policy')
    add('Visitor privacy', bool(policy) and 'unsafe-url' not in policy, 'Limits what other sites learn about you', 'Referrer-Policy is missing', 1)
    weak = [c for c in cookies if 'secure' not in c.lower() or ('httponly' not in c.lower() and re.search('sess|auth|token', c.split('=')[0], re.I))]
    add('Cookies', not weak, 'Cookies are protected' if cookies else 'Sets no cookies on this page', 'Some cookies aren’t fully protected', 2)
    version = next((headers[h] for h in ('Server', 'X-Powered-By') if re.search(r'\d+\.\d+', headers.get(h, ''))), None)
    add('Quiet server', not version, 'Doesn’t reveal its software version', f'Reveals its software: {(version or "")[:40]}', 1)
    return out


def worst_of(first, second):
    """Merge two lists of the same checks, keeping the more serious result of each"""
    order = {'fail': 3, 'warn': 2, 'unknown': 1, 'pass': 0}
    return [max(pair, key=lambda c: (order[c['state']], c['risk'])) for pair in zip(first, second)]


def score(checks):
    lost = sum(c['risk'] for c in checks if c['group'] != 'headers')
    lost += min(12, sum(c['risk'] for c in checks if c['group'] == 'headers'))
    return max(1, 100 - lost)


def group_scores(checks):
    value = {'pass': 1, 'warn': .5, 'fail': 0}
    out = []
    for key, label in GROUPS.items():
        known = [c for c in checks if c['group'] == key and c['state'] != 'unknown']
        total = sum(c['weight'] for c in known)
        out.append({'key': key, 'label': label, 'score': round(100 * sum(c['weight'] * value[c['state']] for c in known) / total) if total else None})
    return out


def check_website_security(url):
    url = normalise(url)
    _, host, _ = parse(url)
    checks = check_address(url)
    problem, steps, age, days = None, [(url, None)], None, None
    try:
        steps, response, body = fetch(url)
    except Unreachable as error:
        problem = str(error)
    final = steps[-1][0]
    last_host = parse(final)[1]
    if site_of(last_host) != site_of(host):
        checks = worst_of(checks, check_address(final))
    hosts = list(dict.fromkeys(parse(u)[1] for u, _ in steps))[:5]

    named = not re.fullmatch(r'[\d.]+|.*:.*', last_host)
    jobs = {name: (reputation.check_blocklist, name, hosts) for name in reputation.BLOCKLISTS}
    if named:
        jobs |= {'Website age': (reputation.check_age, last_host), 'Fake email protection': (reputation.check_email_rules, last_host)}
    if not problem:
        jobs['Certificate'] = (check_connection, *steps[-1])
    pool = ThreadPoolExecutor(len(jobs))
    running = {name: pool.submit(*job) for name, job in jobs.items()}
    ends = time.monotonic() + LOOKUP_LIMIT
    for name, job in running.items():
        try:
            found = job.result(max(0, ends - time.monotonic()))
        except TooSlow:
            group = 'connection' if name == 'Certificate' else 'reputation'
            checks.append(result(group, name, 'unknown', 'Took too long to answer'))
            continue
        if name == 'Website age':
            found, age = found
        elif name == 'Certificate':
            found, days = found
        checks += found if isinstance(found, list) else [found]
    pool.shutdown(wait=False, cancel_futures=True)

    # A similar name that has been around for years is more likely a real business
    copied = find_copied_brand(last_host)
    if copied and copied[1] != 'subdomain' and age and age > 3 * 365:
        for check in checks:
            if check['name'] == 'Lookalike name' and check['risk'] > 20:
                check.update(state='warn', risk=20)

    if not problem:
        text = body.decode('utf-8', 'replace')
        checks += check_redirects(steps)
        new = age is not None and age < 90
        checks += check_page(final, response.headers, text, 'very new site' if new else 'free-hosted site' if free_host(last_host) and not is_official(last_host) else None)
        checks += check_headers(response.headers, response.headers.getlist('Set-Cookie'), final.startswith('https:'))

    points = score(checks)
    if problem:
        points = min(points, 70)  # Half the checks couldn't run, so never call it safe
    verdict = 'safe' if points >= 80 else 'careful' if points >= 50 else 'danger'
    known = [c for c in checks if c['state'] != 'unknown']
    return {
        'url': final, 'asked': url, 'host': readable(last_host), 'score': points, 'verdict': verdict, 'problem': problem,
        'passed': sum(c['passed'] for c in checks), 'total': len(known),
        'age_days': age, 'age': reputation.in_words(age) if age is not None else None, 'certificate_days': days,
        'steps': [u for u, _ in steps], 'groups': group_scores(checks),
        'checks': sorted(checks, key=lambda c: -c['risk']),
    }
