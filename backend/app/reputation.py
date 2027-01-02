"""What public services know about a website. Only its name is sent, never the full link."""
import datetime
import functools
import json
import secrets
import socket

import certifi
import urllib3

from address import registered_domain, result

BLOCKLISTS = {'Cloudflare blocklist': '1.1.1.2', 'Control D blocklist': '76.76.2.1', 'DNS4EU blocklist': '86.54.11.1', 'Quad9 blocklist': '9.9.9.9'}

http = urllib3.PoolManager(ca_certs=certifi.where(), timeout=urllib3.Timeout(connect=3, read=5), retries=False, maxsize=8)


def get_json(url, accept='application/dns-json'):
    response = http.request('GET', url, headers={'Accept': accept}, redirect=True, retries=urllib3.Retry(total=4, connect=1, read=0, redirect=4))
    return response.status, json.loads(response.data) if response.data.lstrip()[:1] == b'{' else {}


def dns(server, name, kind='A'):
    _, data = get_json(f'https://{server}/dns-query?name={name}&type={kind}')
    return data.get('Status'), [a['data'].strip('"') for a in data.get('Answer', [])]


def blocked_by_cloudflare(name):
    """Cloudflare's security DNS answers 0.0.0.0 for malware and phishing sites"""
    return '0.0.0.0' in dns('security.cloudflare-dns.com', name)[1]


def ask(server, name):
    """Ask over ordinary DNS. Returns the answer code (0 found, 3 no such name) and the addresses."""
    query = secrets.token_bytes(2) + bytes.fromhex('01000001000000000000')
    query += b''.join(bytes([len(part)]) + part.encode() for part in name.split('.')) + bytes.fromhex('0000010001')
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2.5)
        sock.connect((server, 53))
        for _ in range(2):
            try:
                sock.send(query)
                answer = sock.recv(4096)
            except TimeoutError:
                continue
            if answer[:2] == query[:2]:
                return answer[3] & 15, addresses(answer, len(query))
    raise TimeoutError('No answer')


def addresses(answer, at):
    found = []
    for _ in range(int.from_bytes(answer[6:8], 'big')):
        while answer[at] and answer[at] < 192:
            at += answer[at] + 1
        at += 2 if answer[at] >= 192 else 1
        kind, size = int.from_bytes(answer[at:at + 2], 'big'), int.from_bytes(answer[at + 8:at + 10], 'big')
        if kind == 1:
            found.append('.'.join(map(str, answer[at + 10:at + 14])))
        at += 10 + size
    return found


def is_listed(server, name):
    """These DNS services hide dangerous sites: they answer 0.0.0.0, or say a working site doesn't exist"""
    code, found = ask(server, name)
    if '0.0.0.0' in found:
        return True
    return code == 3 and bool(dns('cloudflare-dns.com', name)[1])


def check_blocklist(title, hosts):
    try:
        for host in hosts:
            if is_listed(BLOCKLISTS[title], host):
                return result('reputation', title, 'fail', f'Lists {host} as dangerous', 60, 5)
        return result('reputation', title, 'pass', 'Not listed as dangerous', weight=5)
    except (urllib3.exceptions.HTTPError, OSError, ValueError, IndexError):
        return result('reputation', title, 'unknown', 'Didn’t answer')


@functools.lru_cache(maxsize=1)
def registries():
    """Which registry answers for each ending, from IANA"""
    status, data = get_json('https://data.iana.org/rdap/dns.json', 'application/json')
    if status != 200:
        raise ValueError('No registry list')
    return {ending: urls[0] for endings, urls in data['services'] for ending in endings}


def domain_age(domain):
    """Days since the domain was registered, or None if the registry doesn't say"""
    registry = registries().get(domain.rsplit('.', 1)[-1])
    if not registry:
        return None
    status, data = get_json(f'{registry.rstrip("/")}/domain/{domain}', 'application/rdap+json')
    for event in data.get('events', []) if status == 200 else []:
        if event.get('eventAction') == 'registration':
            start = datetime.date.fromisoformat(event['eventDate'][:10])
            return (datetime.date.today() - start).days
    return None


def in_words(days):
    if days < 60:
        return f'{days} day{"" if days == 1 else "s"}'
    if days < 730:
        return f'{days // 30} months'
    return f'{days // 365} years'


def check_age(host):
    """Returns the check and the age in days"""
    name = 'Website age'
    domain = registered_domain(host)
    if not domain:
        return result('reputation', name, 'unknown', 'On shared hosting, so its own age isn’t public'), None
    try:
        days = domain_age(domain)
    except (urllib3.exceptions.HTTPError, OSError, ValueError, KeyError):
        days = None
    if days is None:
        return result('reputation', name, 'unknown', 'The registry doesn’t publish it'), None
    if days < 30:
        return result('reputation', name, 'fail', f'Registered only {in_words(days)} ago. Most scam sites are new', 35, 4), days
    if days < 180:
        return result('reputation', name, 'warn', f'Registered {in_words(days)} ago, which is fairly new', 15, 4), days
    return result('reputation', name, 'pass', f'Registered {in_words(days)} ago', weight=4), days


def check_email_rules(host):
    name = 'Fake email protection'
    domain = registered_domain(host)
    if not domain:
        return result('reputation', name, 'unknown', 'Not available on shared hosting')
    try:
        records = [r for r in dns('cloudflare-dns.com', f'_dmarc.{domain}', 'TXT')[1] if r.lower().startswith('v=dmarc1')]
    except (urllib3.exceptions.HTTPError, OSError, ValueError, KeyError):
        return result('reputation', name, 'unknown', 'Couldn’t look it up')
    if records and 'p=none' not in records[0].replace(' ', '').lower():
        return result('reputation', name, 'pass', 'Blocks emails that pretend to be from this site (DMARC)')
    return result('reputation', name, 'warn', 'Others could send email in its name (no strict DMARC rule)', 2)
