#!/usr/bin/env python3

"""
╔══════════════════════════════════════════════════╗
║           ARCHIVE HUNTER - v2.0                  ║
║       Passive URL Recon Tool                     ║
║       Created by: Hamna Sarfraz                  ║
╚══════════════════════════════════════════════════╝
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from collections import defaultdict
from pathlib import Path

# ─────────────────────────────────────────────────
# Try importing rich; fall back to plain output
# ─────────────────────────────────────────────────
try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich.progress import Progress, SpinnerColumn, TextColumn
    from rich import print as rprint
    import pyfiglet
    RICH = True
except ImportError:
    RICH = False

console = Console() if RICH else None

VERSION = "2.1"

# Default User-Agent for direct HTTP API calls (CommonCrawl, Wayback CDX)
HTTP_HEADERS = {"User-Agent": f"ArchiveHunter/{VERSION} (+passive-recon)"}


# ══════════════════════════════════════════════════
#  BANNER
# ══════════════════════════════════════════════════

def print_banner():
    if RICH:
        try:
            fig = pyfiglet.figlet_format("Archive Hunter", font="slant")
        except Exception:
            fig = "ARCHIVE HUNTER"

        banner_text = (
            f"[bold cyan]{fig}[/bold cyan]\n"
            "[yellow]  🏹  Hunt URLs from the Archives — Passive Recon Made Easy[/yellow]\n\n"
            "[green]  Created by : Hamna Sarfraz[/green]\n"
            f"[dim]  Version    : v{VERSION}[/dim]"
        )
        console.print(Panel(banner_text, border_style="bold red", expand=False))
        console.print()
    else:
        print("=" * 55)
        print(f"         ARCHIVE HUNTER  v{VERSION}")
        print("   Hunt URLs from the Archives")
        print("   Created by: Hamna Sarfraz")
        print("=" * 55)
        print()


# ══════════════════════════════════════════════════
#  LOGGING ABSTRACTION
# ══════════════════════════════════════════════════

class Printer:
    """Thin wrapper so we never duplicate RICH/plain branching everywhere."""

    # Shared across threads so concurrent fetchers don't interleave output.
    _lock = threading.Lock()

    def __init__(self, verbose=False, silent=False):
        self.verbose = verbose
        self.silent = silent

    def msg(self, text, style="", force=False):
        if self.silent and not force:
            return
        if not self.verbose and not force:
            return
        with self._lock:
            if RICH:
                console.print(f"[{style}]{text}[/{style}]" if style else text)
            else:
                # Strip any residual rich markup for plain mode
                plain = re.sub(r"\[/?[^\]]*\]", "", text)
                print(plain)

    def info(self, text):
        self.msg(text, style="cyan", force=True)

    def ok(self, text):
        self.msg(text, style="green", force=True)

    def warn(self, text):
        self.msg(text, style="yellow", force=True)

    def error(self, text):
        self.msg(text, style="bold red", force=True)

    def section(self, text):
        self.msg(text, force=True)

    def verbose_msg(self, text, style="dim"):
        """Only shown in verbose mode."""
        if self.verbose and not self.silent:
            with self._lock:
                if RICH:
                    console.print(f"[{style}]{text}[/{style}]" if style else text)
                else:
                    print(re.sub(r"\[/?[^\]]*\]", "", text))


# Global printer (replaced after args are parsed)
printer = Printer()


# ══════════════════════════════════════════════════
#  INPUT VALIDATION
# ══════════════════════════════════════════════════

# Allowlist: domain labels are alphanumeric + hyphens, separated by dots
_DOMAIN_RE = re.compile(r'^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$')


def sanitize_domain(raw):
    """Strip protocol/path and validate the domain. Raises ValueError on bad input."""
    domain = raw.strip()
    domain = re.sub(r'^https?://', '', domain)
    domain = domain.split('/')[0]   # drop any path
    domain = domain.split('?')[0]   # drop any query
    domain = domain.lower()

    if not domain:
        raise ValueError("Empty domain.")
    if len(domain) > 253:
        raise ValueError(f"Domain too long ({len(domain)} chars).")
    if not _DOMAIN_RE.match(domain):
        raise ValueError(
            f"Domain '{domain}' contains invalid characters. "
            "Only letters, digits, hyphens, and dots are allowed."
        )
    return domain


# ══════════════════════════════════════════════════
#  HELPERS
# ══════════════════════════════════════════════════

def run_cmd(cmd_list, verbose=False, timeout=None):
    """
    Run a command safely (no shell=True) and return stdout lines.
    cmd_list must be a list of strings, never a shell string.
    """
    try:
        result = subprocess.run(
            cmd_list,
            shell=False,                   # ← no shell injection
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
        )
        if verbose and result.stderr:
            printer.verbose_msg(f"  [stderr] {result.stderr.strip()}")
        return result.stdout.strip().splitlines()
    except subprocess.TimeoutExpired:
        printer.error(f"[!] Command timed out after {timeout}s: {cmd_list[0]}")
        return []
    except FileNotFoundError:
        printer.error(f"[!] Command not found: {cmd_list[0]}")
        return []
    except Exception as e:
        printer.error(f"[!] Command failed: {cmd_list}\n    {e}")
        return []


def check_tool(name):
    """Cross-platform check for an executable on PATH (works on Windows too)."""
    return shutil.which(name) is not None


def _retry(fn, retries=3, delay=2):
    """Call fn(); on exception retry up to `retries` times with exponential backoff."""
    for attempt in range(retries):
        try:
            return fn()
        except Exception as e:
            if attempt < retries - 1:
                wait = delay * (2 ** attempt)
                printer.warn(f"  [!] Attempt {attempt + 1} failed ({e}). Retrying in {wait}s...")
                time.sleep(wait)
            else:
                raise


# ══════════════════════════════════════════════════
#  URL SOURCES
# ══════════════════════════════════════════════════

def _fetch_wayback_cdx(domain, timeout=30):
    """
    Pure-Python fallback for Wayback URLs via the CDX API — no Go binary needed.
    Covers the apex domain and all subdomains.
    """
    api = (
        "https://web.archive.org/cdx/search/cdx"
        f"?url=*.{urllib.parse.quote(domain)}/*"
        "&output=text&fl=original&collapse=urlkey"
    )
    req = urllib.request.Request(api, headers=HTTP_HEADERS)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return [ln for ln in resp.read().decode("utf-8", "replace").splitlines() if ln]


def fetch_wayback(domain, verbose=False, timeout=120):
    printer.info("  [*] Fetching from Wayback Machine...")
    # Prefer the fast Go binary when present; otherwise use the pure-Python CDX API.
    if check_tool("waybackurls"):
        try:
            proc = subprocess.run(
                ["waybackurls", domain],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, shell=False, timeout=timeout,
            )
            urls = proc.stdout.strip().splitlines()
        except subprocess.TimeoutExpired:
            printer.warn(f"  [!] waybackurls timed out after {timeout}s.")
            urls = []
        except Exception as e:
            printer.error(f"  [!] waybackurls error: {e}")
            urls = []
    else:
        printer.warn("  [!] waybackurls binary not found — using built-in CDX API.")
        try:
            urls = _retry(lambda: _fetch_wayback_cdx(domain, timeout=timeout), retries=3, delay=2)
        except Exception as e:
            printer.warn(f"  [!] Wayback CDX error: {e}")
            urls = []
    printer.ok(f"  [+] Wayback: {len(urls)} URLs")
    return urls


def fetch_gau(domain, verbose=False, timeout=120):
    printer.info("  [*] Fetching from GAU (Get All URLs)...")
    if not check_tool("gau"):
        printer.warn("  [!] gau not found. Skipping.")
        return []
    try:
        proc = subprocess.run(
            ["gau", "--threads", "5", domain],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, shell=False, timeout=timeout,
        )
        urls = proc.stdout.strip().splitlines()
    except subprocess.TimeoutExpired:
        printer.warn(f"  [!] gau timed out after {timeout}s.")
        urls = []
    except Exception as e:
        printer.error(f"  [!] gau error: {e}")
        urls = []
    printer.ok(f"  [+] GAU: {len(urls)} URLs")
    return urls


def _fetch_commoncrawl_index():
    """Fetch the latest CommonCrawl index name dynamically."""
    info_url = "https://index.commoncrawl.org/collinfo.json"
    req = urllib.request.Request(info_url, headers=HTTP_HEADERS)
    with urllib.request.urlopen(req, timeout=15) as resp:
        data = json.loads(resp.read().decode())
    # data is a list sorted newest-first
    return data[0]["id"]


def _fetch_commoncrawl_page(domain, index_id, offset=0, limit=5000, timeout=30):
    """Fetch one page of CommonCrawl results (apex domain + all subdomains)."""
    # matchType=domain covers example.com AND *.example.com (the bare *.domain/*
    # glob used previously silently skipped the apex host).
    api = (
        f"https://index.commoncrawl.org/{index_id}-index"
        f"?url={urllib.parse.quote(domain)}&matchType=domain"
        f"&output=json&limit={limit}&offset={offset}"
    )
    req = urllib.request.Request(api, headers=HTTP_HEADERS)
    resp = urllib.request.urlopen(req, timeout=timeout)
    urls = []
    for line in resp.read().decode().splitlines():
        try:
            obj = json.loads(line)
            u = obj.get("url", "")
            if u:
                urls.append(u)
        except Exception:
            pass
    return urls


def fetch_commoncrawl(domain, verbose=False, timeout=30, max_pages=5):
    printer.info("  [*] Fetching from CommonCrawl...")
    urls = []

    def _do_fetch():
        try:
            index_id = _fetch_commoncrawl_index()
            printer.verbose_msg(f"  [~] Using CommonCrawl index: {index_id}")
        except Exception as e:
            printer.warn(f"  [!] Could not resolve CommonCrawl index: {e}. Falling back to hardcoded index.")
            index_id = "CC-MAIN-2024-51"

        collected = []
        for page in range(max_pages):
            offset = page * 5000
            page_urls = _fetch_commoncrawl_page(domain, index_id, offset=offset, timeout=timeout)
            collected.extend(page_urls)
            printer.verbose_msg(f"  [~] CommonCrawl page {page + 1}: {len(page_urls)} URLs")
            if len(page_urls) < 5000:
                break   # last page
        return collected

    try:
        urls = _retry(_do_fetch, retries=3, delay=2)
    except Exception as e:
        printer.warn(f"  [!] CommonCrawl error after retries: {e}")

    printer.ok(f"  [+] CommonCrawl: {len(urls)} URLs")
    return urls


# ══════════════════════════════════════════════════
#  CONCURRENT FETCH
# ══════════════════════════════════════════════════

def fetch_all_concurrent(domain, sources, verbose, timeout):
    """Fetch from all enabled sources in parallel."""
    fetch_map = {
        "wayback":     lambda: fetch_wayback(domain, verbose, timeout=max(timeout, 120)),
        "gau":         lambda: fetch_gau(domain, verbose, timeout=max(timeout, 120)),
        "commoncrawl": lambda: fetch_commoncrawl(domain, verbose, timeout=timeout),
    }

    all_urls = []
    enabled = [s for s in sources if s in fetch_map]

    if not enabled:
        printer.warn("  [!] No sources enabled. Nothing to fetch.")
        return []

    with ThreadPoolExecutor(max_workers=len(enabled)) as pool:
        futures = {pool.submit(fetch_map[src]): src for src in enabled}
        for future in as_completed(futures):
            src = futures[future]
            try:
                result = future.result()
                all_urls.extend(result)
            except Exception as e:
                printer.error(f"  [!] Source '{src}' failed: {e}")

    return all_urls


# ══════════════════════════════════════════════════
#  DEDUPLICATION & NORMALIZATION
# ══════════════════════════════════════════════════

NOISE_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3",
    ".webp", ".bmp", ".tiff", ".avi", ".mov"
}


def normalize_url(url):
    """
    Normalize for dedup WITHOUT destroying case-sensitive data:
    lowercase only the scheme + host, sort query params, strip trailing slash.
    Paths and query values keep their original case (servers are case-sensitive).
    """
    try:
        parsed = urllib.parse.urlparse(url.strip())
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        sorted_qs = urllib.parse.urlencode(sorted(qs.items()), doseq=True)
        normalized = parsed._replace(
            scheme=parsed.scheme.lower(),
            netloc=parsed.netloc.lower(),
            query=sorted_qs,
            path=parsed.path.rstrip("/") or "/",
        )
        return urllib.parse.urlunparse(normalized)
    except Exception:
        return url.strip()


def get_param_pattern(url):
    """Replace param values with * to detect duplicate patterns."""
    try:
        parsed = urllib.parse.urlparse(url)
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        pattern_qs = {k: ["*"] for k in sorted(qs.keys())}
        pattern_query = urllib.parse.urlencode(pattern_qs, doseq=True)
        return urllib.parse.urlunparse(parsed._replace(query=pattern_query))
    except Exception:
        return url


def deduplicate(urls, remove_noise=False, dedup_params=False, scope_domain=None):
    seen = set()
    seen_patterns = set()
    clean = []

    for url in urls:
        url = normalize_url(url)
        if not url.startswith("http"):
            continue

        # Scope filter
        if scope_domain:
            try:
                host = urllib.parse.urlparse(url).netloc.lower()
                if host != scope_domain and not host.endswith("." + scope_domain):
                    continue
            except Exception:
                continue

        # Remove noise extensions
        if remove_noise:
            ext = os.path.splitext(urllib.parse.urlparse(url).path)[1].lower()
            if ext in NOISE_EXTENSIONS:
                continue

        # Deduplicate by param pattern
        if dedup_params:
            pattern = get_param_pattern(url)
            if pattern in seen_patterns:
                continue
            seen_patterns.add(pattern)

        if url not in seen:
            seen.add(url)
            clean.append(url)

    return clean


# ══════════════════════════════════════════════════
#  CATEGORIZATION  (split into focused functions)
# ══════════════════════════════════════════════════

EXTENSION_GROUPS = {
    "javascript":   [".js", ".mjs"],
    "json":         [".json", ".jsonp"],
    "php":          [".php", ".php3", ".php4", ".phtml"],
    "asp_net":      [".asp", ".aspx", ".ashx", ".asmx"],
    "java":         [".jsp", ".jspx", ".do", ".action"],
    "xml":          [".xml", ".xsl", ".xslt", ".rss", ".atom"],
    "pdf":          [".pdf"],
    "zip_archives": [".zip", ".tar", ".gz", ".rar", ".7z", ".bz2", ".tgz"],
    "sql":          [".sql", ".db", ".sqlite"],
    "config":       [".env", ".config", ".cfg", ".conf", ".ini", ".yaml", ".yml", ".toml"],
    "logs":         [".log"],
    "data":         [".csv", ".tsv"],
    "markdown":     [".md", ".rst"],
    "text":         [".txt"],
    "html":         [".html", ".htm", ".shtml"],
    "backup":       [".bak", ".backup", ".old", ".orig", ".swp"],
    "office":       [".xls", ".xlsx", ".doc", ".docx", ".ppt", ".pptx"],
}

ENDPOINT_PATTERNS = {
    "api_endpoints":    ["/api/", "/v1/", "/v2/", "/v3/", "/graphql", "/rest/", "/soap/", "/rpc/"],
    "admin_panels":     ["/admin", "/administrator", "/dashboard", "/panel", "/manage", "/cp/", "/wp-admin", "/backend"],
    "auth_endpoints":   ["/login", "/logout", "/signin", "/signup", "/register", "/auth/", "/oauth/", "/sso/"],
    "upload_endpoints": ["/upload", "/file", "/attach", "/import", "/media/"],
    "sensitive_paths":  ["/.git/", "/.env", "/backup", "/config", "/.htaccess", "/phpinfo", "/server-status"],
}

SENSITIVE_KEYWORDS = [
    "token", "key", "secret", "password", "passwd", "pwd",
    "api_key", "apikey", "auth", "credential", "access_token",
    "backup", "config", "admin", "private", "internal",
    "debug", "test", "dev", "staging", "prod"
]

VULN_PATTERNS = {
    "sqli_candidates":          ["id=", "page=", "cat=", "num=", "item=", "product=", "order="],
    "open_redirect_candidates": ["redirect=", "url=", "next=", "return=", "goto=", "dest=", "target="],
    "ssrf_candidates":          ["path=", "endpoint=", "host=", "server=", "uri=", "fetch=", "load="],
    "lfi_candidates":           ["file=", "include=", "template=", "doc=", "page=", "read=", "view="],
}


# Regexes for high-signal secrets that sometimes leak into archived URLs/params.
SECRET_REGEXES = {
    "aws_access_key":   re.compile(r"AKIA[0-9A-Z]{16}"),
    "google_api_key":   re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
    "slack_token":      re.compile(r"xox[baprs]-[0-9A-Za-z\-]{10,48}"),
    "jwt":              re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),
    "stripe_key":       re.compile(r"[sr]k_live_[0-9A-Za-z]{24,}"),
    "github_token":     re.compile(r"gh[pousr]_[0-9A-Za-z]{36,}"),
    "generic_secret":   re.compile(r"(?:api[_-]?key|secret|token|password|passwd)=[^&\s]{6,}", re.I),
}


def scan_secrets(urls):
    """Return {secret_type: [matching urls]} for URLs that appear to leak secrets."""
    findings = defaultdict(list)
    for url in urls:
        for name, rx in SECRET_REGEXES.items():
            if rx.search(url):
                findings[name].append(url)
    return findings


def _categorize_by_extension(url):
    """Return the extension group name or None."""
    path = urllib.parse.urlparse(url).path.lower()
    ext = os.path.splitext(path)[1].lower()
    for group, exts in EXTENSION_GROUPS.items():
        if ext in exts:
            return group
    return None


def _categorize_by_endpoint(url):
    """Return all matching endpoint groups."""
    path = urllib.parse.urlparse(url).path.lower()
    matches = []
    for group, patterns in ENDPOINT_PATTERNS.items():
        if any(p in path for p in patterns):
            matches.append(group)
    return matches


def _is_parameterized(url):
    return bool(urllib.parse.urlparse(url).query)


def _is_sensitive(url):
    return any(kw in url.lower() for kw in SENSITIVE_KEYWORDS)


def _vuln_types(url):
    query = urllib.parse.urlparse(url).query.lower()
    return [
        vtype for vtype, patterns in VULN_PATTERNS.items()
        if any(p in query for p in patterns)
    ]


def categorize_urls(urls):
    cats = defaultdict(list)
    parameterized = []
    sensitive = []
    vuln_candidates = defaultdict(list)

    for url in urls:
        ext_group = _categorize_by_extension(url)
        ep_groups = _categorize_by_endpoint(url)

        if ext_group:
            cats[ext_group].append(url)

        for g in ep_groups:
            cats[g].append(url)

        if not ext_group and not ep_groups:
            cats["other"].append(url)

        if _is_parameterized(url):
            parameterized.append(url)

        if _is_sensitive(url):
            sensitive.append(url)

        for vtype in _vuln_types(url):
            vuln_candidates[vtype].append(url)

    return cats, parameterized, sensitive, vuln_candidates


# ══════════════════════════════════════════════════
#  LIVE PROBING (httpx)
# ══════════════════════════════════════════════════

def probe_live(urls, verbose=False, rate_limit=None, concurrency=50, timeout=300):
    """
    Probe URLs with httpx. Returns (annotated, clean) where:
      annotated = ["https://x [200]", ...]  (with status codes, for the report)
      clean     = ["https://x", ...]        (bare URLs, pipeable into other tools)
    """
    if not urls:
        return [], []
    if not check_tool("httpx"):
        printer.warn("  [!] httpx not found — skipping live probe.")
        return [], []

    printer.info("  [*] Probing live URLs with httpx...")

    # Use a proper temp file (no /tmp race conditions)
    with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False, encoding="utf-8") as tmp_in:
        tmp_in.write("\n".join(urls))
        tmp_in_path = tmp_in.name

    with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False, encoding="utf-8") as tmp_out:
        tmp_out_path = tmp_out.name

    try:
        cmd = [
            "httpx",
            "-l", tmp_in_path,
            "-silent",
            "-status-code",
            "-mc", "200,201,301,302,403",
            "-o", tmp_out_path,
            "-c", str(concurrency),
        ]
        if rate_limit:
            cmd += ["-rate-limit", str(rate_limit)]

        run_cmd(cmd, verbose, timeout=timeout)

        with open(tmp_out_path, encoding="utf-8") as f:
            annotated = f.read().strip().splitlines()
    except Exception as e:
        printer.error(f"  [!] httpx probe error: {e}")
        annotated = []
    finally:
        for p in (tmp_in_path, tmp_out_path):
            try:
                os.unlink(p)
            except Exception:
                pass

    # Strip the trailing " [code]" annotation to get a clean, pipeable URL list.
    clean = [line.split(" ")[0] for line in annotated]
    printer.ok(f"  [+] Live URLs found: {len(annotated)}")
    return annotated, clean


# ══════════════════════════════════════════════════
#  OUTPUT
# ══════════════════════════════════════════════════

def save_category(folder, name, urls):
    if not urls:
        return
    filepath = os.path.join(folder, f"{name}.txt")
    with open(filepath, "w", encoding="utf-8") as f:
        f.write("\n".join(sorted(set(urls))))
    return filepath


def save_json(folder, domain, all_data):
    filepath = os.path.join(folder, "report.json")
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(all_data, f, indent=2)
    return filepath


def save_csv(folder, cats, parameterized, sensitive, vuln_candidates):
    """Optional CSV export of summary stats."""
    filepath = os.path.join(folder, "summary.csv")
    rows = [("category", "count")]
    for cat, urls in sorted(cats.items()):
        rows.append((cat, str(len(urls))))
    rows.append(("parameterized", str(len(parameterized))))
    rows.append(("sensitive_flagged", str(len(sensitive))))
    for vt, vu in sorted(vuln_candidates.items()):
        rows.append((vt, str(len(vu))))
    with open(filepath, "w", encoding="utf-8", newline="") as f:
        for row in rows:
            f.write(",".join(row) + "\n")
    return filepath


def print_summary(domain, total_raw, total_clean, cats, parameterized,
                  sensitive, vuln_candidates, live_count, output_folder, secrets=None):
    secrets = secrets or {}

    if RICH:
        console.print()
        console.rule("[bold red]📊 SUMMARY REPORT[/bold red]")
        console.print()

        t = Table(title=f"[bold cyan]Archive Hunter — {domain}[/bold cyan]",
                  show_header=True, header_style="bold magenta")
        t.add_column("Metric", style="cyan", width=30)
        t.add_column("Count", justify="right", style="bold white")

        t.add_row("Raw URLs collected", str(total_raw))
        t.add_row("After deduplication", str(total_clean))
        t.add_row("Live URLs (httpx)", str(live_count) if live_count >= 0 else "Skipped")
        t.add_row("Parameterized URLs", str(len(parameterized)))
        t.add_row("Sensitive flagged", str(len(sensitive)))
        console.print(t)
        console.print()

        t2 = Table(title="[bold yellow]URL Categories[/bold yellow]",
                   show_header=True, header_style="bold yellow")
        t2.add_column("Category", style="yellow", width=25)
        t2.add_column("Count", justify="right", style="white")
        for cat, urls in sorted(cats.items(), key=lambda x: -len(x[1])):
            t2.add_row(cat, str(len(urls)))
        console.print(t2)
        console.print()

        if any(vuln_candidates.values()):
            t3 = Table(title="[bold red]⚠  Vulnerability Candidates[/bold red]",
                       show_header=True, header_style="bold red")
            t3.add_column("Type", style="red", width=30)
            t3.add_column("Count", justify="right", style="white")
            for vt, vu in sorted(vuln_candidates.items(), key=lambda x: -len(x[1])):
                t3.add_row(vt.replace("_", " ").title(), str(len(vu)))
            console.print(t3)
            console.print()

        if secrets:
            t4 = Table(title="[bold red]🔑  Potential Secret Leaks[/bold red]",
                       show_header=True, header_style="bold red")
            t4.add_column("Type", style="red", width=30)
            t4.add_column("Count", justify="right", style="white")
            for st, su in sorted(secrets.items(), key=lambda x: -len(x[1])):
                t4.add_row(st.replace("_", " ").title(), str(len(su)))
            console.print(t4)
            console.print()

        console.print(f"[bold green]✔  Output saved to:[/bold green] [underline]{output_folder}[/underline]")
        console.print()

    else:
        print("\n" + "=" * 50)
        print(f"  SUMMARY — {domain}")
        print("=" * 50)
        print(f"  Raw URLs        : {total_raw}")
        print(f"  Deduplicated    : {total_clean}")
        print(f"  Live URLs       : {live_count if live_count >= 0 else 'Skipped'}")
        print(f"  Parameterized   : {len(parameterized)}")
        print(f"  Sensitive flags : {len(sensitive)}")
        print("\n  Categories:")
        for cat, urls in sorted(cats.items(), key=lambda x: -len(x[1])):
            print(f"    {cat:<25} {len(urls)}")
        print("\n  Vuln Candidates:")
        for vt, vu in vuln_candidates.items():
            print(f"    {vt:<25} {len(vu)}")
        if secrets:
            print("\n  Potential Secret Leaks:")
            for st, su in secrets.items():
                print(f"    {st:<25} {len(su)}")
        print(f"\n  Output: {output_folder}")
        print("=" * 50)


# ══════════════════════════════════════════════════
#  CONFIG FILE
# ══════════════════════════════════════════════════

VALID_CONFIG_KEYS = {
    "remove_noise", "dedup_params", "no_probe", "verbose",
    "sources", "timeout", "rate_limit", "concurrency", "scope_filter"
}

VALID_SOURCES = {"wayback", "gau", "commoncrawl"}

def load_config(path="config.yaml"):
    defaults = {
        "remove_noise":  False,
        "dedup_params":  False,
        "no_probe":      False,
        "verbose":       False,
        "sources":       ["wayback", "gau", "commoncrawl"],
        "timeout":       30,
        "rate_limit":    None,
        "concurrency":   50,
        "scope_filter":  True,
    }
    # Fall back to a config.yaml next to the script if the CWD copy is absent.
    if not os.path.exists(path):
        sibling = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.yaml")
        if os.path.abspath(path) != sibling and os.path.exists(sibling):
            path = sibling
        else:
            return defaults

    try:
        import yaml
        with open(path, encoding="utf-8") as f:
            user = yaml.safe_load(f) or {}

        # Validate keys
        unknown = set(user.keys()) - VALID_CONFIG_KEYS
        if unknown:
            printer.warn(f"  [!] config.yaml: unknown keys ignored: {', '.join(unknown)}")

        # Validate sources
        if "sources" in user:
            bad_sources = [s for s in user["sources"] if s not in VALID_SOURCES]
            if bad_sources:
                printer.warn(f"  [!] config.yaml: unknown sources ignored: {', '.join(bad_sources)}")
                user["sources"] = [s for s in user["sources"] if s in VALID_SOURCES]

        defaults.update({k: v for k, v in user.items() if k in VALID_CONFIG_KEYS})

    except Exception as e:
        printer.warn(f"  [!] Could not parse config.yaml: {e}. Using defaults.")

    return defaults


# ══════════════════════════════════════════════════
#  MULTI-DOMAIN SUPPORT
# ══════════════════════════════════════════════════

def load_domain_list(path):
    """Read domains from a file, one per line. Returns validated list."""
    domains = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                domains.append(sanitize_domain(line))
            except ValueError as e:
                printer.warn(f"  [!] Skipping invalid domain '{line}': {e}")
    return domains


# ══════════════════════════════════════════════════
#  SINGLE DOMAIN RUN
# ══════════════════════════════════════════════════

def _resolve(cli_value, cfg_value, default):
    """CLI wins when explicitly set (not None); else config; else default.
    Uses an explicit None check so legitimate falsy values (0, False) are honored."""
    if cli_value is not None:
        return cli_value
    if cfg_value is not None:
        return cfg_value
    return default


def run_for_domain(domain, args, cfg):
    global printer

    # Booleans use BooleanOptionalAction (default None) so --no-foo can override config.
    verbose      = _resolve(args.verbose,      cfg.get("verbose"),      False)
    silent       = args.silent
    # --probe True means "do probe"; invert to the no_probe semantics used internally/config.
    probe_cli    = None if args.probe is None else (not args.probe)
    no_probe     = _resolve(probe_cli,         cfg.get("no_probe"),     False)
    remove_noise = _resolve(args.remove_noise, cfg.get("remove_noise"), False)
    dedup_params = _resolve(args.dedup_params, cfg.get("dedup_params"), False)
    scope_filter = _resolve(args.scope_filter, cfg.get("scope_filter"), True)
    timeout      = _resolve(args.timeout,      cfg.get("timeout"),      30)
    rate_limit   = _resolve(args.rate_limit,   cfg.get("rate_limit"),   None)
    concurrency  = _resolve(args.concurrency,  cfg.get("concurrency"),  50)

    printer = Printer(verbose=verbose, silent=silent)

    # Build active source list
    cfg_sources = set(cfg.get("sources", ["wayback", "gau", "commoncrawl"]))
    if args.no_wayback:      cfg_sources.discard("wayback")
    if args.no_gau:          cfg_sources.discard("gau")
    if args.no_commoncrawl:  cfg_sources.discard("commoncrawl")
    # Keep a stable, predictable ordering for output/logging.
    sources = [s for s in ("wayback", "gau", "commoncrawl") if s in cfg_sources]

    # Output folder
    ts          = datetime.now().strftime("%Y%m%d_%H%M%S")
    base_output = args.output_dir or "output"
    out_dir     = os.path.join(base_output, f"{domain}_{ts}")
    os.makedirs(out_dir, exist_ok=True)

    raw_file = os.path.join(out_dir, "raw_all.txt")

    printer.info(f"\n  [*] Target  : {domain}")
    printer.info(f"  [*] Output  : {out_dir}")
    printer.info(f"  [*] Sources : {', '.join(sources)}")
    printer.info(f"  [*] Probe   : {'No' if no_probe else 'Yes (httpx)'}")
    printer.info(f"  [*] Noise   : {'Removed' if remove_noise else 'Kept'}")
    printer.info(f"  [*] Scope   : {'Enforced' if scope_filter else 'Off'}")
    printer.section("")

    # ── FETCH ─────────────────────────────────────
    all_urls = []

    resume_exists = args.resume and os.path.exists(raw_file)
    if resume_exists:
        printer.warn("  [~] Resume mode: loading existing raw file...")
        with open(raw_file, encoding="utf-8") as f:
            all_urls = f.read().strip().splitlines()
    else:
        printer.section("[bold]  ── Fetching URLs (concurrent) ──[/bold]")
        all_urls = fetch_all_concurrent(domain, sources, verbose, timeout)

    total_raw = len(all_urls)
    printer.info(f"\n  Total raw URLs : {total_raw}")

    # Save raw (skip rewrite in resume mode — the file already holds this content)
    if not resume_exists:
        with open(raw_file, "w", encoding="utf-8") as f:
            f.write("\n".join(all_urls))

    # ── DEDUP ─────────────────────────────────────
    printer.section("\n[bold]  ── Deduplicating & Normalizing ──[/bold]")
    clean_urls = deduplicate(
        all_urls,
        remove_noise=remove_noise,
        dedup_params=dedup_params,
        scope_domain=domain if scope_filter else None,
    )
    total_clean = len(clean_urls)
    printer.ok(f"  After dedup : {total_clean} URLs")

    # Save clean
    clean_file = os.path.join(out_dir, "clean_all.txt")
    with open(clean_file, "w", encoding="utf-8") as f:
        f.write("\n".join(sorted(clean_urls)))

    # ── CATEGORIZE ────────────────────────────────
    printer.section("\n[bold]  ── Categorizing URLs ──[/bold]")
    cats, parameterized, sensitive, vuln_candidates = categorize_urls(clean_urls)

    cats_dir = os.path.join(out_dir, "categories")
    os.makedirs(cats_dir, exist_ok=True)

    for cat, urls in cats.items():
        save_category(cats_dir, cat, urls)
    save_category(cats_dir, "parameterized", parameterized)
    save_category(cats_dir, "sensitive_flagged", sensitive)

    vuln_dir = os.path.join(out_dir, "vuln_candidates")
    os.makedirs(vuln_dir, exist_ok=True)
    for vtype, vurls in vuln_candidates.items():
        save_category(vuln_dir, vtype, vurls)

    printer.ok(f"  Categories saved to: {cats_dir}")

    # ── SECRET SCAN ───────────────────────────────
    secrets = scan_secrets(clean_urls)
    if secrets:
        printer.warn(f"  [!] Potential secrets detected in {sum(len(v) for v in secrets.values())} URL(s)!")
        secrets_dir = os.path.join(out_dir, "secrets")
        os.makedirs(secrets_dir, exist_ok=True)
        for stype, surls in secrets.items():
            save_category(secrets_dir, stype, surls)

    # ── PROBE ─────────────────────────────────────
    live_count = -1
    if not no_probe:
        printer.section("\n[bold]  ── Live URL Probing ──[/bold]")
        live_annotated, live_clean = probe_live(
            clean_urls, verbose, rate_limit=rate_limit,
            concurrency=concurrency, timeout=max(timeout * 10, 300),
        )
        live_count = len(live_annotated)
        # Annotated list (with status codes) for humans...
        with open(os.path.join(out_dir, "live_urls.txt"), "w", encoding="utf-8") as f:
            f.write("\n".join(live_annotated))
        # ...and a clean, pipeable list for tooling.
        with open(os.path.join(out_dir, "live_urls_clean.txt"), "w", encoding="utf-8") as f:
            f.write("\n".join(live_clean))

    # ── CSV EXPORT ────────────────────────────────
    save_csv(out_dir, cats, parameterized, sensitive, vuln_candidates)

    # ── JSON REPORT ───────────────────────────────
    report = {
        "tool": "Archive Hunter",
        "version": VERSION,
        "author": "Hamna Sarfraz",
        "domain": domain,
        "timestamp": ts,
        "config": {
            "sources": sources,
            "remove_noise": remove_noise,
            "dedup_params": dedup_params,
            "scope_filter": scope_filter,
            "no_probe": no_probe,
        },
        "stats": {
            "raw_urls": total_raw,
            "clean_urls": total_clean,
            "live_urls": live_count,
            "parameterized": len(parameterized),
            "sensitive_flagged": len(sensitive),
        },
        "categories": {k: len(v) for k, v in cats.items()},
        "vuln_candidates": {k: len(v) for k, v in vuln_candidates.items()},
        "secrets": {k: len(v) for k, v in secrets.items()},
    }
    save_json(out_dir, domain, report)

    # ── SUMMARY ───────────────────────────────────
    if not silent:
        print_summary(
            domain, total_raw, total_clean,
            cats, parameterized, sensitive,
            vuln_candidates, live_count, out_dir, secrets=secrets
        )

    return out_dir


# ══════════════════════════════════════════════════
#  MAIN
# ══════════════════════════════════════════════════

def _force_utf8_streams():
    """Windows consoles/pipes often default to cp1252 and crash on emoji/box-drawing.
    Reconfigure stdout/stderr to UTF-8 so rich and plain output never raise."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def main():
    _force_utf8_streams()
    print_banner()

    parser = argparse.ArgumentParser(
        description="Archive Hunter — Passive URL Recon Tool by Hamna Sarfraz"
    )
    # Target (single domain or list file)
    target_group = parser.add_mutually_exclusive_group()
    target_group.add_argument("domain", nargs="?", help="Target domain (e.g. example.com)")
    target_group.add_argument("--list", metavar="FILE", help="File with one domain per line")

    # Toggles default to None so config can set them and CLI --x / --no-x can override.
    bool_opt = argparse.BooleanOptionalAction
    parser.add_argument("--probe",             dest="probe", action=bool_opt, default=None,
                        help="Probe live URLs with httpx (use --no-probe to skip)")
    parser.add_argument("--remove-noise",      action=bool_opt, default=None, help="Remove image/font/media URLs")
    parser.add_argument("--dedup-params",      action=bool_opt, default=None, help="Deduplicate by parameter pattern")
    parser.add_argument("--scope-filter",      action=bool_opt, default=None, help="Restrict to target domain + subdomains")
    parser.add_argument("--verbose", "-v",     action=bool_opt, default=None, help="Verbose output")
    parser.add_argument("--silent", "-s",      action="store_true", help="Minimal output")
    parser.add_argument("--resume",            action="store_true", help="Skip fetch if raw file exists")
    parser.add_argument("--config",            default="config.yaml", help="Path to config file")
    parser.add_argument("--output-dir", "-o",  default=None, help="Base output directory (default: output/)")
    parser.add_argument("--no-wayback",        action="store_true", help="Skip Waybackurls")
    parser.add_argument("--no-gau",            action="store_true", help="Skip GAU")
    parser.add_argument("--no-commoncrawl",    action="store_true", help="Skip CommonCrawl")
    parser.add_argument("--timeout",           type=int, default=None, help="HTTP timeout in seconds (default: 30)")
    parser.add_argument("--rate-limit",        type=int, default=None, help="httpx rate limit (requests/sec)")
    parser.add_argument("--concurrency",       type=int, default=None, help="httpx concurrency (default: 50)")
    parser.add_argument("--version",           action="version", version=f"Archive Hunter v{VERSION}")

    args = parser.parse_args()
    cfg  = load_config(args.config)

    # ── Resolve domains ────────────────────────────
    domains = []

    if args.list:
        if not os.path.isfile(args.list):
            print(f"[!] List file not found: {args.list}")
            sys.exit(1)
        domains = load_domain_list(args.list)
        if not domains:
            print("[!] No valid domains found in list. Exiting.")
            sys.exit(1)

    elif args.domain:
        try:
            domains = [sanitize_domain(args.domain)]
        except ValueError as e:
            print(f"[!] Invalid domain: {e}")
            sys.exit(1)

    else:
        # Interactive prompt
        if RICH:
            raw = console.input("[bold yellow]  Enter target domain:[/bold yellow] ").strip()
        else:
            raw = input("  Enter target domain: ").strip()
        if not raw:
            print("[!] No domain provided. Exiting.")
            sys.exit(1)
        try:
            domains = [sanitize_domain(raw)]
        except ValueError as e:
            print(f"[!] Invalid domain: {e}")
            sys.exit(1)

    # ── Run for each domain ────────────────────────
    for domain in domains:
        if len(domains) > 1:
            print(f"\n{'=' * 55}")
            print(f"  Processing: {domain}")
            print(f"{'=' * 55}")
        run_for_domain(domain, args, cfg)


if __name__ == "__main__":
    main()