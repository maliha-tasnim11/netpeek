# ◈ NetPeek

Fast web recon & vulnerability scanner. Single file, minimal dependencies.

## Install

```bash
pip install -r requirements.txt
```

## Run

```bash
python netpeek.py -t example.com
python netpeek.py -t example.com --html
python netpeek.py -t 192.168.1.1 --skip-crawl
python netpeek.py -t example.com --threads 20 --html
```

## Flags

| Flag | Default | Description |
|------|---------|-------------|
| `-t` | — | Target domain, URL, or IP *(required)* |
| `--html` | off | Generate HTML report |
| `--out` | `./reports` | Output directory |
| `--threads` | 12 | Thread count |
| `--skip-crawl` | off | Skip web crawl phase |
| `--skip-vuln` | off | Skip vulnerability checks |

## Phases

| Phase | What it does |
|-------|-------------|
| **Recon** | DNS (A/MX/NS/TXT), subdomain enum, HTTP fingerprint, tech detection, port scan |
| **Crawl** | BFS depth-2, JS files, form/param extraction, interesting path probe |
| **Vulns** | Headers, HTTPS, CORS, clickjacking, cookies, sensitive files, HTTP methods, SQLi, XSS, open redirect + Nikto + Nuclei |

Nikto and Nuclei run automatically if installed; silently skipped if not.

## Output

```
reports/netpeek_<host>_<timestamp>.json
reports/netpeek_<host>_<timestamp>.html   (with --html)
```

---
*Only scan systems you are authorized to test.*
