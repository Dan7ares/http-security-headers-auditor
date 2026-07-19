<div align="center">

# 🛡️ HTTP Security Headers Auditor

**Scan any website's HTTP response headers and get an OWASP-based security grade in seconds.**

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![CI](https://github.com/Dan7ares/http-security-headers-auditor/actions/workflows/ci.yml/badge.svg)
![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen)

</div>

## ✨ Features

- Fetches live HTTP response headers from any URL over HTTPS or HTTP.
- Evaluates 7 security-critical headers against [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/) guidance: `Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, and `Set-Cookie` flags.
- Flags misconfigurations, not just missing headers — e.g. HSTS without `max-age`, CSP using `unsafe-inline`, cookies missing `Secure`/`HttpOnly`.
- Produces a weighted 0-100 score and letter grade (A-F) based on header severity (high/medium/low).
- Human-readable text report or machine-readable `--json` output for pipelines.
- CI-friendly: `--min-grade` flag exits with code `1` when the site fails to meet a minimum grade, so it can gate a build.

## 🚀 Quick Start

```bash
git clone https://github.com/Dan7ares/http-security-headers-auditor.git
cd http-security-headers-auditor
pip install -r requirements.txt
```

## 📖 Usage

Basic audit:

```bash
python headers_auditor.py https://example.com
```

Sample output:

```
URL:          https://example.com
Status HTTP:  200
Puntaje:      67/100 (Grado C)
------------------------------------------------------------
[OK]      Strict-Transport-Security (severidad: high)
          Fuerza conexiones HTTPS y previene downgrade attacks.
          Valor: max-age=63072000; includeSubDomains

[FALTA]   Content-Security-Policy (severidad: high)
          Mitiga XSS e inyeccion de contenido restringiendo origenes.
          Problema: Header ausente

[OK]      X-Frame-Options (severidad: medium)
          Previene ataques de clickjacking mediante iframes.
          Valor: SAMEORIGIN
...
```

JSON output for automation pipelines:

```bash
python headers_auditor.py https://example.com --json
```

Gate a CI build on a minimum grade:

```bash
python headers_auditor.py https://example.com --min-grade B || echo "Site failed security check"
```

## 🏗️ How It Works

```mermaid
flowchart LR
    A[URL input] --> B[HTTP GET via requests]
    B --> C[Extract response headers]
    C --> D[Evaluate against OWASP rules]
    D --> E[Weighted score + letter grade]
    E --> F[Text or JSON report]
```

Each header rule carries a severity weight (high=3, medium=2, low=1). The final score is the ratio of earned weight to total possible weight, so missing a high-severity header like CSP hurts the grade far more than missing `Referrer-Policy`.

## 🧪 Running Tests

```bash
pip install pytest
pytest -v
```

All tests run fully offline using synthetic header dictionaries — no network access required.

## 🛠️ Tech Stack

- **Python 3.10+** — standard library `argparse`, `dataclasses`, `logging`, `json`
- **[requests](https://docs.python-requests.org/)** — HTTP client for fetching live headers
- **pytest** — test framework
- **GitHub Actions** — CI across Python 3.10 and 3.12

## 📄 License

MIT

---

<div align="center">

Built by Daniel Santiago Amaya — [GitHub](https://github.com/Dan7ares)

</div>
