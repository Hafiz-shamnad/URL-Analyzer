# URL Analyzer

Enter a website and see whether it uses HTTPS, has a valid certificate and sends the security headers that protect its visitors.

![Results for example.com, with 2 of 7 checks passed](docs/screenshot.png)

## What it checks

| Check | Why it matters |
|---|---|
| HTTPS | Visitors end up on an encrypted page |
| Certificate | It is trusted, matches the site and hasn't expired |
| `Strict-Transport-Security` | Browsers always use HTTPS |
| `Content-Security-Policy` | Limits which scripts and content can load |
| `X-Content-Type-Options` | Stops browsers guessing file types |
| `X-Frame-Options` | Stops other sites embedding the page (clickjacking) |
| `Referrer-Policy` | Controls what is shared with other sites |

## Protected against SSRF

A tool that opens any address you type can be tricked into reaching systems inside its own network. URL Analyzer looks up each address first and refuses private and local ones. It follows redirects one at a time, so a public site can't redirect it to an internal address.

## Run it

```bash
git clone https://github.com/Hafiz-shamnad/URL-Analyzer.git
cd URL-Analyzer/backend
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
python app/app.py
```

Open http://localhost:5000.

There is also a JSON API: `GET /api/check-security?url=example.com`

## Tests

```bash
pip install pytest
python -m pytest
```

## Limits

- It checks that each header is present, not how well it is configured
- It checks one page, not the whole site
- A site could change its DNS between the safety check and the request, so don't run it as a public service without network rules too

## License

[MIT](LICENSE)
