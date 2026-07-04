# 🏹 Archive Hunter v2.1
**Passive URL Recon Tool**
*Created by: Hamna Sarfraz*

---

## What It Does
Archive Hunter collects all known URLs for a target domain from multiple passive sources, deduplicates and normalizes them, categorizes them by type, flags sensitive and vulnerable endpoints, scans for leaked secrets, and optionally probes which ones are alive — all organized into a clean output folder.

> **No Go tools? No problem.** Wayback and CommonCrawl are fetched via built-in pure-Python API clients, so the tool produces results even without `waybackurls`/`gau` installed. Installing the Go binaries simply makes Wayback faster and adds the GAU source. `httpx` is only needed for live probing.

---

## Requirements

### Python Packages
```bash
pip install -r requirements.txt
```

### External Tools (install on Kali)
```bash
# waybackurls
go install github.com/tomnomnom/waybackurls@latest

# GAU (Get All URLs)
go install github.com/lc/gau/v2/cmd/gau@latest

# httpx (for live probing)
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
```

Make sure `$GOPATH/bin` or `~/go/bin` is in your `$PATH`:
```bash
export PATH=$PATH:~/go/bin
```

---

## Usage

### Basic
```bash
python3 archive_hunter.py example.com
```

### Interactive (no argument)
```bash
python3 archive_hunter.py
# Will prompt: Enter target domain:
```

### All Flags
```bash
python3 archive_hunter.py example.com [OPTIONS]

Options:
  --probe / --no-probe          Probe live URLs with httpx (default on; --no-probe to skip)
  --remove-noise / --no-...     Remove image/font/media URLs (.png, .jpg, .gif, .ico, etc.)
  --dedup-params / --no-...     Deduplicate by param pattern (?id=1 and ?id=2 = same URL)
  --scope-filter / --no-...     Restrict to target domain + subdomains (default on)
  --verbose, -v / --no-verbose  Show detailed output
  --silent, -s                  Minimal output (just essentials)
  --resume                      Skip re-fetching if raw file already exists
  --config PATH                 Path to config file (default: config.yaml)
  --output-dir, -o DIR          Base output directory (default: output/)
  --no-wayback                  Skip Wayback Machine
  --no-gau                      Skip GAU
  --no-commoncrawl              Skip CommonCrawl
  --timeout N                   HTTP timeout in seconds (default: 30)
  --rate-limit N                httpx rate limit (requests/sec)
  --concurrency N               httpx concurrency (default: 50)
```

> Every `--x` toggle now has a matching `--no-x`, so a value enabled in `config.yaml`
> can be overridden for a single run from the CLI (e.g. `--no-remove-noise`).

### Examples
```bash
# Full run with noise removed and param dedup
python3 archive_hunter.py target.com --remove-noise --dedup-params

# Quick run, skip live probing
python3 archive_hunter.py target.com --no-probe

# Only use Wayback and GAU, skip CommonCrawl
python3 archive_hunter.py target.com --no-commoncrawl

# Resume a previous run (don't re-fetch)
python3 archive_hunter.py target.com --resume

# Silent mode (just save files, minimal terminal output)
python3 archive_hunter.py target.com --silent
```

---

## Output Structure

```
output/
└── example.com_20240510_143022/
    ├── raw_all.txt               ← All raw URLs before dedup
    ├── clean_all.txt             ← Deduplicated + normalized URLs
    ├── live_urls.txt             ← Live URLs with status codes (e.g. "https://x [200]")
    ├── live_urls_clean.txt       ← Live URLs only, bare (pipe into other tools)
    ├── report.json               ← Full JSON summary report
    ├── summary.csv               ← Category/vuln counts as CSV
    ├── secrets/                  ← (only if found) URLs that leak API keys/tokens/JWTs
    ├── categories/
    │   ├── javascript.txt
    │   ├── json.txt
    │   ├── php.txt
    │   ├── asp_net.txt
    │   ├── java.txt
    │   ├── xml.txt
    │   ├── pdf.txt
    │   ├── zip_archives.txt
    │   ├── sql.txt
    │   ├── config.txt
    │   ├── backup.txt
    │   ├── html.txt
    │   ├── office.txt
    │   ├── api_endpoints.txt
    │   ├── admin_panels.txt
    │   ├── auth_endpoints.txt
    │   ├── upload_endpoints.txt
    │   ├── sensitive_paths.txt
    │   ├── parameterized.txt     ← URLs with ?param=value
    │   ├── sensitive_flagged.txt ← URLs with keywords: token, key, secret, etc.
    │   └── other.txt
    └── vuln_candidates/
        ├── sqli_candidates.txt
        ├── open_redirect_candidates.txt
        ├── ssrf_candidates.txt
        └── lfi_candidates.txt
```

---

## Config File (`config.yaml`)
Edit `config.yaml` to set your defaults so you don't need to retype flags:

```yaml
remove_noise: true
dedup_params: true
no_probe: false
verbose: false
```

---

## Sensitive Keyword Detection
URLs are flagged if they contain any of:
`token`, `key`, `secret`, `password`, `passwd`, `pwd`, `api_key`, `apikey`, `auth`, `credential`, `access_token`, `backup`, `config`, `admin`, `private`, `internal`, `debug`, `test`, `dev`, `staging`, `prod`

---

## Vulnerability Candidate Patterns

| Category | Param Patterns |
|---|---|
| SQLi | `id=`, `page=`, `cat=`, `num=`, `item=`, `product=` |
| Open Redirect | `redirect=`, `url=`, `next=`, `return=`, `goto=`, `dest=` |
| SSRF | `path=`, `endpoint=`, `host=`, `server=`, `uri=`, `fetch=` |
| LFI | `file=`, `include=`, `template=`, `doc=`, `page=`, `read=` |

---

## Secret Scanning
Collected URLs are scanned for high-signal leaked credentials: AWS access keys, Google API keys, Slack tokens, JWTs, Stripe live keys, GitHub tokens, and generic `api_key=/secret=/token=/password=` parameters. Matches are written to `secrets/<type>.txt` and summarized in the report.

---

*Archive Hunter — Hunt URLs from the Archives*
*Created by Hamna Sarfraz | v2.1*
