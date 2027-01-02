"""Checks on the page itself: what it asks for and what it does."""
import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from address import is_official, plain, real_site, result, site_of
from brands import BRANDS

SECRET = re.compile(r'(seed|recovery|secret|mnemonic)[ _-]?phrase|private[ _-]?key', re.I)
PERSONAL = {'card details': r'card[ _-]?(number|no\b)|cc-?number|\bcvv\b|\bcvc\b', 'a one-time code': r'\botp\b|one[ _-]?time[ _-]?(code|password)',
            'an ID number': r'aadhaar|\bssn\b|social security|\bpan (card|number)', 'a bank PIN': r'\b(atm|upi|card)[ _-]?pin\b|\bmpin\b'}
SCRAMBLED = re.compile(r'eval\s*\(\s*(atob|unescape|decodeURIComponent|String\.fromCharCode)|document\.write\s*\(\s*(atob|unescape)|(\\x[0-9a-f]{2}){120}|(%[0-9a-f]{2}){200}', re.I)
RISKY_FILES = re.compile(r'\.(exe|msi|scr|bat|cmd|ps1|vbs|js|jar|apk|dmg|iso|img|lnk|hta|zip|rar|7z)$', re.I)


class Page(HTMLParser):
    def __init__(self, url):
        super().__init__(convert_charrefs=True)
        self.url, self.title, self.passwords, self.fields, self.forms, self.icons = url, '', 0, [], [], []
        self.hidden_frames, self.insecure, self.refresh, self.scripts = [], [], None, []
        self._inside, self._form, self._quiet = None, None, 0

    def handle_starttag(self, tag, attrs):
        a = {k: v or '' for k, v in attrs}
        if tag in ('title', 'script'):
            self._inside = tag
        if tag in ('noscript', 'template', 'svg'):
            self._quiet += 1
        link = a.get('src') or (a.get('href') if tag == 'link' else '')
        if tag in ('script', 'iframe') and link.lower().startswith('http://'):
            self.insecure.append(link)
        if tag == 'form':
            self._form = {'action': urljoin(self.url, a.get('action', '')), 'password': False}
            self.forms.append(self._form)
        elif tag in ('input', 'textarea'):
            if a.get('type', '').lower() == 'password':
                self.passwords += 1
                if self._form:
                    self._form['password'] = True
            if a.get('type', '').lower() != 'hidden':
                self.fields.append(' '.join(a.get(k, '') for k in ('name', 'id', 'placeholder', 'autocomplete', 'aria-label')))
        elif tag == 'link' and 'icon' in a.get('rel', '').lower():
            self.icons.append(urljoin(self.url, link))
        elif tag == 'iframe' and not self._quiet:
            style = a.get('style', '').replace(' ', '').lower()
            if 'display:none' in style or 'visibility:hidden' in style or a.get('width') in ('0', '1') or a.get('height') in ('0', '1'):
                self.hidden_frames.append(urljoin(self.url, link))
        elif tag == 'meta' and a.get('http-equiv', '').lower() == 'refresh':
            target = re.search(r'url\s*=\s*[\'"]?([^\'"]+)', a.get('content', ''), re.I)
            self.refresh = urljoin(self.url, target.group(1).strip()) if target else None

    def handle_endtag(self, tag):
        if tag == self._inside:
            self._inside = None
        elif tag == 'form':
            self._form = None
        elif tag in ('noscript', 'template', 'svg') and self._quiet:
            self._quiet -= 1

    def handle_data(self, data):
        if self._inside == 'title' and not self._quiet:
            self.title += data
        elif self._inside == 'script':
            self.scripts.append(data)


def read_page(url, body):
    page = Page(url)
    try:
        page.feed(body)
    except (ValueError, AssertionError):
        pass  # Broken HTML: use what was read so far
    return page


def claimed_brand(page):
    """A well-known name in the title or icon of a page that isn't on that brand's site"""
    words = re.findall(r'\w+', plain(page.title))
    joined = set(words) | {a + b for a, b in zip(words, words[1:])}
    for brand, domains in BRANDS.items():
        if brand in joined or any(site_of(urlsplit(i).hostname or '') in domains for i in page.icons):
            return brand
    return None


def check_page(url, headers, body, weak_spot=None):
    """weak_spot says why a password box here deserves extra care, such as 'very new site'"""
    host, scheme = urlsplit(url).hostname, urlsplit(url).scheme
    site, page, out = site_of(host), read_page(url, body), []

    def add(*args, **kwargs):
        out.append(result('page', *args, **kwargs))

    elsewhere = [site_of(urlsplit(f['action']).hostname or host) for f in page.forms if f['password']]
    elsewhere = [s for s in elsewhere if s != site and not (is_official(host) and is_official(s))]
    brand = None if is_official(host) else claimed_brand(page)
    if brand and page.passwords:
        add('Honest identity', 'fail', f'Looks like the login page of {real_site(brand)}, but it isn’t', 60, 5)
    else:
        add('Honest identity', 'pass', 'Doesn’t pretend to be a well-known login page', weight=5)

    if page.passwords and scheme != 'https':
        add('Password safety', 'fail', 'Asks for a password without encryption', 45, 4)
    elif elsewhere:
        add('Password safety', 'fail', f'Sends your password to another site: {elsewhere[0]}', 35, 4)
    elif page.passwords and weak_spot:
        add('Password safety', 'warn', f'Asks for a password on a {weak_spot}', 30, 4)
    else:
        add('Password safety', 'pass', 'Password goes to the same site, encrypted' if page.passwords else 'Doesn’t ask for a password', weight=4)

    asked = ' | '.join(page.fields)
    personal = [label for label, pattern in PERSONAL.items() if re.search(pattern, asked, re.I)]
    if SECRET.search(asked):
        add('Private details', 'fail', 'Asks for a wallet recovery phrase or key. Never share these', 60, 3)
    elif personal:
        add('Private details', 'warn', f'Asks for {" and ".join(personal[:2])}', 10, 3)
    else:
        add('Private details', 'pass', 'Doesn’t ask for card, ID or one-time codes', weight=3)

    kind = headers.get('Content-Type', '').split(';')[0].lower()
    attached = headers.get('Content-Disposition', '').lower()
    if attached.startswith('attachment') or RISKY_FILES.search(urlsplit(url).path) and 'html' not in kind and 'javascript' not in kind \
            or kind in ('application/x-msdownload', 'application/vnd.android.package-archive', 'application/octet-stream', 'application/zip'):
        add('No surprise download', 'fail', 'Starts a download instead of opening a page', 30, 3)
    else:
        add('No surprise download', 'pass', 'Opens a page, not a download', weight=3)

    jump = site_of(urlsplit(page.refresh).hostname or host) if page.refresh else site
    if jump != site and not (is_official(host) and is_official(jump)):
        add('Stays put', 'warn', f'The page sends you on to {jump}', 15, 2)
    else:
        add('Stays put', 'pass', 'Doesn’t move you to another site', weight=2)

    if any(SCRAMBLED.search(s) for s in page.scripts):
        add('Readable code', 'warn', 'Hides what some of its code does', 15, 2)
    else:
        add('Readable code', 'pass', 'No scrambled code found', weight=2)

    frames = [site_of(urlsplit(f).hostname or host) for f in page.hidden_frames]
    frames = [f for f in frames if f not in (site, 'googletagmanager.com', 'doubleclick.net', 'google.com', 'recaptcha.net')]
    if frames:
        add('Nothing hidden', 'warn', f'Loads {frames[0]} in an invisible frame', 10, 1)
    elif scheme == 'https' and page.insecure:
        add('Nothing hidden', 'warn', 'Loads some code without encryption', 10, 1)
    else:
        add('Nothing hidden', 'pass', 'No invisible frames or unencrypted code')
    return out
