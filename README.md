# Phishing URL Detector

Scores a URL for the signals that show up in real phishing links and explains
every point it adds. Pure Python, standard library only, no network calls.

Built as a portfolio project for security internships.

## What it does

Given a URL, the tool parses it the way a browser would, runs 13 heuristic
checks, adds up the weights of the ones that fire, and returns a score out of
100 with a verdict:

| Score | Verdict |
| --- | --- |
| 50-100 | likely phishing |
| 20-49 | suspicious |
| 0-19 | low risk |

Every fired check prints the reason, so you can disagree with a specific point
instead of trusting a black box.

## Signals

| Signal | Weight | What it catches |
| --- | --- | --- |
| `dangerous_scheme` | 40 | `javascript:`, `data:`, `vbscript:`, `file:` instead of a website |
| `userinfo_trick` | 35 | `http://paypal.com@evil.tk` where everything before `@` is ignored |
| `typosquat_domain` | 35 | `paypa1.com`, `paypaI.com`, one edit away from the brand |
| `ip_literal_host` | 30 | raw IP address, so no domain, certificate or registrar to check |
| `brand_in_subdomain` | 30 | `paypal.com.secure-verify.tk`, the brand is in the subdomain, not the domain |
| `punycode_host` | 25 | `xn--` labels that can render as lookalike letters |
| `credential_keywords` | up to 25 | login, verify, account, password, wallet, billing in host or path |
| `brand_prefix_domain` | 20 | `paypal-secure.com`, a brand glued to a word that is not the brand |
| `suspicious_tld` | 15 | `.tk .ml .ga .cf .gq .zip .top .xyz` and other high-abuse endings |
| `url_shortener` | 15 | `bit.ly`, `t.co` and friends that hide the destination |
| `encoded_characters` | 15 | `%2f`, `%00` and other encoded separators in the path |
| `excessive_subdomains` | 12 | three or more subdomain levels pushing the real domain out of view |
| `nonstandard_port` | 12 | `:8081` and other ports a real login page would not use |
| `hyphenated_host` | 10 | three or more hyphens in the hostname |
| `no_tls` | 8 | plain `http`, so anything typed there is readable in transit |
| `long_url` | 5 | over 100 characters, used to bury the host |

Weights are judgement calls, not measurements. They are constants at the top of
`signals.py` so they are easy to argue with and tune.

## Run it

```bash
git clone https://github.com/ramakrishnareddy9012/phishing-url-detector.git
cd phishing-url-detector

python3 -m phishing_detector.cli 'https://www.paypal.com/in/signin'
python3 -m phishing_detector.cli --json 'http://bit.ly/3xYz'
cat urls.txt | python3 -m phishing_detector.cli --stdin --min-score 20
```

Exit code is 1 when `--min-score` filters everything out, so it can gate a script.

Example:

```
http://paypal.com.secure-login.tk/verify/account
  score 78/100 - likely phishing
  [+30] brand_in_subdomain: 'paypal' appears in the hostname, but the domain actually registered is 'secure-login.tk'. Subdomains are free to choose.
  [+25] credential_keywords: The URL asks for account action (account, login, secure, verify). Legitimate brands rarely put these words in the hostname.
  [+15] suspicious_tld: '.tk' has a high abuse rate and cheap or free registration, which makes it popular for short-lived phishing sites.
  [+ 8] no_tls: The URL uses http, so the connection is unencrypted. Any password typed here travels in clear text.
```

Defanged links from emails and reports (`hxxps://`, `evil[.]tk`) are refanged
before parsing.

## What it does not do

Being explicit about the limits is part of the point:

- **No reputation data.** It never asks a blocklist or VirusTotal, so a brand new
  phishing domain on a clean TLD with no keyword can score low.
- **No page content.** It judges the URL, not the page. A phishing page on a
  compromised legitimate domain looks fine here.
- **Heuristics mean false positives.** Marketing links with `login` in the path,
  or a legitimate service on a non-standard port, can score as suspicious.
- **Registrable domain is a heuristic.** A short built-in list of multi-part
  suffixes (`co.in`, `co.uk`, `com.au`) handles the common cases; a full public
  suffix list would be more correct.
- **Not a browser protection.** A real product also checks TLS certificates, DNS
  age, redirect chains and page structure.

## Layout

```
phishing_detector/url_parts.py   parsing, refanging, registrable domain
phishing_detector/signals.py     13 checks, weights and explanations
phishing_detector/scoring.py     score, verdict, text output
phishing_detector/cli.py         argparse CLI
tests/                           27 tests over signals, parsing and scoring
```

## Tests

```bash
pip install -r requirements-dev.txt
python3 -m pytest -q
```

The tests pin both directions: obvious phishing must score high, and real sites
(`paypal.com`, a university results page, a Google search for "login page") must
stay low.

## What I learned

- **Parsing is the security boundary.** `http://paypal.com@evil.tk` reads like
  PayPal to a human and resolves to `evil.tk` in a browser. Any checker that
  pattern-matches the string instead of parsing the URL gets this wrong, so the
  parser had to come first.
- **Where the brand sits matters more than whether it appears.** `paypal.com` is
  the registrable domain; `paypal.com.evil.tk` is a subdomain of `evil.tk`.
  Splitting host labels and comparing against the registrable domain is what
  separates the two.
- **Explainable beats clever at this scale.** Weights plus a reason per signal
  let a reviewer audit the verdict. A model would score better on a labelled
  dataset and tell you nothing about why.
- **False positives are a real cost.** My first version counted credential words
  in the query string, which flagged `google.com/search?q=login+page`. Moving the
  check to host and path only fixed it, and the test suite now pins that case.

## Mapping to real security work

This is the analyst loop in miniature: normalise hostile input, extract
observable facts, score them against a policy, and produce a verdict a
non-specialist can act on. The same structure appears in email gateway rules,
SIEM detections and browser safe-browsing heuristics. Writing down the limits was
as useful as the code: knowing a detector's blind spots is what stops people from
treating a green result as proof of safety.
