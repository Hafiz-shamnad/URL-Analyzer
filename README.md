# URL Analyzer

Paste a link and see whether it looks safe before you open it. It runs 36 checks, gives a score out of 100 and explains every warning in plain words.

![Result for wikipedia.org, with a score of 92 and a score for each of six areas](docs/safe.png)

## What it checks

| Area | Looks for |
|---|---|
| **Address** | Copied or misspelled names (`paypa1`, `arnazon`), foreign letters that look ordinary, `@` tricks, bare IP addresses, pressure words, risky endings, short links, free hosting |
| **Reputation** | Four public blocklists, how long ago the domain was registered, DMARC |
| **Connection** | HTTPS, a trusted certificate, its expiry date, modern TLS |
| **Redirects** | Ending up on another site, long chains, losing encryption |
| **Page** | Login pages that copy a brand, passwords sent elsewhere, wallet phrases, card details and codes, forced downloads, scrambled code, hidden frames |
| **Protection** | HSTS, Content-Security-Policy, clickjacking, cookies and other security headers |

Strong signs cost the most points. A missing header costs 1 to 3, a copied brand name 55, and a blocklist match 60.

<details>
<summary>More screenshots</summary>

![A made-up PayPal scam with a score of 1](docs/scam.png)
![Start page](docs/start.png)
![List of all checks](docs/checks.png)

The PayPal scam is a made-up site for the screenshot.

</details>

## How well it works

Measured on 2 January 2027, using the address and reputation checks only. No reported link was opened.

| Sample | Marked dangerous |
|---|---|
| 130 random links from the [OpenPhish](https://openphish.com) public feed | 121 (93%) |
| 100 random sites from the 2,000 most popular ([Tranco](https://tranco-list.eu)) | 3 |

The blocklists did most of this work: without them, 30 of the 130 were marked dangerous. The feed is public, so the blocklists may use it too. Expect lower numbers for scams nobody has reported yet. A second run a few hours later marked 128, as the blocklists had caught up.

## Protected against SSRF

A tool that opens any address can be tricked into reaching systems inside its own network. URL Analyzer:

- refuses private and local addresses
- follows redirects one at a time and checks each one
- connects to the exact address it checked, so a site can't switch to a private one in between (DNS rebinding)

## Run it

You need Python 3.10 or newer.

```bash
git clone https://github.com/Hafiz-shamnad/URL-Analyzer.git
cd URL-Analyzer/backend
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
python app/app.py
```

Open http://localhost:5000. No account or API key is needed.

There is also a JSON API: `GET /api/check-security?url=example.com`

## Tests

```bash
pip install pytest
python -m pytest
```

## Privacy

The website's name, never the full link, is sent to Cloudflare, Control D, DNS4EU, Quad9 and the domain's registry. The website itself is opened from the computer that runs URL Analyzer. Recent checks stay in your browser.

## Limits

- A high score means no warning signs were found. It is not a guarantee
- It doesn't run JavaScript, so it can miss content that loads later
- Some registries, including many country endings, don't publish a domain's age
- It has no login or rate limit, so add both before running it as a public service

## License

[MIT](LICENSE). The Plus Jakarta Sans font uses the [SIL Open Font License](https://openfontlicense.org).
