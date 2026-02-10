#!/usr/bin/env python3
"""
AutoRecon Hunter (SAFE MODE)
- Non-exploit web security recon for authorized targets only.
- No brute forcing, no credential attacks, no SQLi payload injection.
- Focuses on: exposed files, misconfig, risky headers, directory listing, secret leaks, passive SQLi indicators.

Usage:
  python autorecon_hunter.py https://example.com --i-own-this
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from dataclasses import dataclass, asdict, field
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import requests


# -----------------------------
# Models
# -----------------------------

@dataclass
class Finding:
    title: str
    severity: str  # info/low/medium/high/critical
    evidence: str
    url: Optional[str] = None
    recommendation: Optional[str] = None
    category: str = "general"

@dataclass
class Report:
    target: str
    timestamp_utc: str
    findings: List[Finding] = field(default_factory=list)
    meta: Dict[str, str] = field(default_factory=dict)
    risk_score: float = 0.0


# -----------------------------
# Helpers
# -----------------------------

SEVERITY_WEIGHT = {
    "info": 0.2,
    "low": 0.8,
    "medium": 1.8,
    "high": 3.0,
    "critical": 4.0,
}

def utc_timestamp() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

def normalize_target(target: str) -> str:
    if not target.startswith(("http://", "https://")):
        target = "https://" + target
    parsed = urlparse(target)
    if not parsed.netloc:
        raise ValueError("Target must be a valid URL (e.g., https://example.com)")
    # Normalize: keep scheme + netloc + trailing slash
    return f"{parsed.scheme}://{parsed.netloc}/"

def safe_request(
    session: requests.Session,
    method: str,
    url: str,
    timeout: int,
    max_bytes: int,
    allow_redirects: bool,
) -> Tuple[Optional[requests.Response], Optional[str]]:
    try:
        r = session.request(method, url, timeout=timeout, allow_redirects=allow_redirects, stream=True)
        content = b""
        # cap download
        for chunk in r.iter_content(chunk_size=4096):
            if not chunk:
                break
            content += chunk
            if len(content) >= max_bytes:
                break
        # attach truncated content for analysis
        r._content = content
        return r, None
    except requests.RequestException as e:
        return None, str(e)

def add_finding(report: Report, **kwargs) -> None:
    report.findings.append(Finding(**kwargs))

def compute_risk_score(findings: List[Finding]) -> float:
    """
    Simple bounded scoring:
    - Sum weighted severities
    - Normalize to 0..10 with a soft cap
    """
    total = 0.0
    for f in findings:
        total += SEVERITY_WEIGHT.get(f.severity.lower(), 0.2)
    # soft normalization: 10*(1-exp(-total/6))
    import math
    score = 10.0 * (1.0 - math.exp(-total / 6.0))
    return round(score, 1)

def looks_like_directory_listing(body: bytes, content_type: str) -> bool:
    if "text/html" not in (content_type or "").lower():
        return False
    text = body[:20000].decode("utf-8", errors="ignore").lower()
    markers = [
        "index of /",
        "<title>index of /",
        "parent directory",
        "directory listing for",
        "apache2 server at",
    ]
    return any(m in text for m in markers)

def extract_links_from_html(base_url: str, body: bytes) -> List[str]:
    # Minimal safe extractor (no external deps)
    html = body[:250000].decode("utf-8", errors="ignore")
    hrefs = re.findall(r'href\s*=\s*["\']([^"\']+)["\']', html, flags=re.IGNORECASE)
    srcs  = re.findall(r'src\s*=\s*["\']([^"\']+)["\']', html, flags=re.IGNORECASE)
    urls = []
    for u in hrefs + srcs:
        u = u.strip()
        if not u or u.startswith(("mailto:", "tel:", "javascript:")):
            continue
        full = urljoin(base_url, u)
        urls.append(full)
    # keep same-origin only
    base = urlparse(base_url)
    same_origin = []
    for u in urls:
        p = urlparse(u)
        if p.scheme in ("http", "https") and p.netloc == base.netloc:
            same_origin.append(u)
    # de-dupe preserve order
    seen = set()
    out = []
    for u in same_origin:
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out[:60]

def extract_query_params(url: str) -> List[str]:
    q = urlparse(url).query
    if not q:
        return []
    params = []
    for part in q.split("&"):
        if "=" in part:
            k = part.split("=", 1)[0]
            if k:
                params.append(k)
    return params

# Common (SAFE) secret patterns — best-effort heuristics, not guaranteed
SECRET_REGEXES = [
    ("AWS Access Key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Google API Key", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    ("Stripe Live Key", re.compile(r"sk_live_[0-9a-zA-Z]{24,}")),
    ("Slack Token", re.compile(r"xox[baprs]-[0-9A-Za-z\-]{10,}")),
    ("Generic JWT", re.compile(r"eyJ[a-zA-Z0-9_\-]+=*\.[a-zA-Z0-9_\-]+=*\.[a-zA-Z0-9_\-+/=]*")),
    ("Private Key Header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
]

SQL_ERROR_MARKERS = [
    "you have an error in your sql syntax",
    "warning: mysql",
    "unclosed quotation mark after the character string",
    "quoted string not properly terminated",
    "psql: error",
    "sqlite error",
    "odbc sql",
    "sqlstate",
    "oracle error",
]

SENSITIVE_PATHS = [
    "/.env",
    "/.git/config",
    "/.git/HEAD",
    "/.DS_Store",
    "/composer.lock",
    "/package-lock.json",
    "/yarn.lock",
    "/phpinfo.php",
    "/server-status",
    "/.well-known/security.txt",
    "/backup.zip",
    "/backup.tar.gz",
    "/db.sql",
]


# -----------------------------
# Checks
# -----------------------------

def check_base_headers(report: Report, base_url: str, r: requests.Response) -> None:
    headers = {k.lower(): v for k, v in (r.headers or {}).items()}
    server = headers.get("server", "")
    powered = headers.get("x-powered-by", "")

    if server or powered:
        add_finding(
            report,
            title="Technology disclosure via headers",
            severity="low",
            category="misconfiguration",
            url=base_url,
            evidence=f"Server: {server!r}, X-Powered-By: {powered!r}",
            recommendation="Consider minimizing server fingerprinting headers (where appropriate).",
        )

    # Security headers
    missing = []
    for h in ["content-security-policy", "strict-transport-security", "x-content-type-options", "referrer-policy"]:
        if h not in headers:
            missing.append(h)

    if missing:
        sev = "low" if len(missing) <= 2 else "medium"
        add_finding(
            report,
            title="Missing recommended security headers",
            severity=sev,
            category="misconfiguration",
            url=base_url,
            evidence="Missing: " + ", ".join(missing),
            recommendation="Add appropriate security headers (CSP, HSTS on HTTPS, X-Content-Type-Options, Referrer-Policy).",
        )

    # CORS wide-open
    acao = headers.get("access-control-allow-origin", "")
    if acao.strip() == "*":
        add_finding(
            report,
            title="CORS allows any origin (*)",
            severity="medium",
            category="misconfiguration",
            url=base_url,
            evidence=f"Access-Control-Allow-Origin: {acao!r}",
            recommendation="Restrict CORS to trusted origins if sensitive endpoints exist.",
        )

def check_sensitive_paths(report: Report, session: requests.Session, base_url: str, timeout: int, max_bytes: int) -> None:
    for path in SENSITIVE_PATHS:
        url = urljoin(base_url, path)
        # HEAD first (lightweight)
        r, err = safe_request(session, "HEAD", url, timeout=timeout, max_bytes=0, allow_redirects=True)
        if err or r is None:
            continue
        if r.status_code in (200, 206):
            add_finding(
                report,
                title="Potential sensitive file exposed",
                severity="high" if path in ("/.env", "/.git/config", "/db.sql") else "medium",
                category="sensitive_exposure",
                url=url,
                evidence=f"HEAD {r.status_code}; Content-Type={r.headers.get('Content-Type','')}",
                recommendation="Remove from web root, block via server rules, and rotate secrets if any were exposed.",
            )
        elif r.status_code == 403:
            # still informative: exists but forbidden
            add_finding(
                report,
                title="Sensitive path appears to exist but is forbidden (good sign, still verify)",
                severity="info",
                category="sensitive_exposure",
                url=url,
                evidence=f"HEAD 403 Forbidden for {path}",
                recommendation="Keep blocking; ensure backups/configs are not publicly accessible through alternate paths.",
            )

def check_directory_listing(report: Report, session: requests.Session, base_url: str, timeout: int, max_bytes: int) -> None:
    # test a few common static directories
    dirs = ["/uploads/", "/static/", "/assets/"]
    for d in dirs:
        url = urljoin(base_url, d)
        r, err = safe_request(session, "GET", url, timeout=timeout, max_bytes=max_bytes, allow_redirects=True)
        if err or r is None:
            continue
        if r.status_code == 200 and looks_like_directory_listing(r.content, r.headers.get("Content-Type", "")):
            add_finding(
                report,
                title="Open directory listing detected",
                severity="high",
                category="misconfiguration",
                url=url,
                evidence=f"GET 200 and page resembles directory listing for {d}",
                recommendation="Disable auto-indexing/directory browsing; restrict access to upload directories.",
            )

def check_passive_sqli_indicators(report: Report, url: str, r: requests.Response) -> None:
    """
    Passive: does the page leak SQL errors under normal browsing?
    Also flags URLs with many DB-like parameters that *often* are vulnerable (not proof).
    """
    body = (r.content or b"")[:200000].decode("utf-8", errors="ignore").lower()
    found = [m for m in SQL_ERROR_MARKERS if m in body]
    if found:
        add_finding(
            report,
            title="SQL error leakage (passive indicator)",
            severity="high",
            category="sqli_risk",
            url=url,
            evidence="Found SQL error markers: " + ", ".join(sorted(set(found))[:5]),
            recommendation="Handle DB errors safely; use parameterized queries; disable verbose errors in production.",
        )

    params = extract_query_params(url)
    if params:
        # heuristic: common risky params
        risky_names = {"id", "uid", "user", "account", "cat", "category", "item", "product", "page", "q", "search", "filter", "sort", "order"}
        overlap = [p for p in params if p.lower() in risky_names]
        if overlap and len(params) >= 2:
            add_finding(
                report,
                title="Endpoint has database-like query parameters (review for injection safety)",
                severity="medium",
                category="sqli_risk",
                url=url,
                evidence=f"Query params: {params}; common-risk params: {overlap}",
                recommendation="Ensure strict input validation + parameterized queries on all parameterized endpoints.",
            )

def check_secret_leaks_in_page(report: Report, url: str, body: bytes, content_type: str) -> None:
    ct = (content_type or "").lower()
    if not any(x in ct for x in ["text/html", "application/javascript", "text/javascript", "text/plain"]):
        return
    text = body[:400000].decode("utf-8", errors="ignore")
    hits = []
    for name, rx in SECRET_REGEXES:
        m = rx.search(text)
        if m:
            # redact evidence
            snippet = m.group(0)
            redacted = snippet[:6] + "…" + snippet[-4:] if len(snippet) > 12 else "REDACTED"
            hits.append((name, redacted))
    if hits:
        add_finding(
            report,
            title="Possible exposed secret/API token in public content",
            severity="critical",
            category="secret_exposure",
            url=url,
            evidence="Matches: " + ", ".join([f"{n}({v})" for n, v in hits[:4]]),
            recommendation="Remove secrets from client-side code, rotate keys immediately, and use server-side proxies.",
        )

def crawl_and_analyze(report: Report, session: requests.Session, base_url: str, timeout: int, max_bytes: int) -> None:
    # Fetch homepage
    r, err = safe_request(session, "GET", base_url, timeout=timeout, max_bytes=max_bytes, allow_redirects=True)
    if err or r is None:
        add_finding(
            report,
            title="Target unreachable",
            severity="info",
            category="connectivity",
            url=base_url,
            evidence=f"Request failed: {err}",
            recommendation="Check DNS, TLS, or network connectivity.",
        )
        return

    report.meta["http_status"] = str(r.status_code)
    report.meta["final_url"] = r.url
    report.meta["content_type"] = r.headers.get("Content-Type", "")

    check_base_headers(report, base_url, r)
    check_passive_sqli_indicators(report, r.url, r)
    check_secret_leaks_in_page(report, r.url, r.content, r.headers.get("Content-Type", ""))

    # Crawl a small set of same-origin links from homepage only (safe + bounded)
    links = extract_links_from_html(base_url, r.content)
    for u in links[:30]:
        rr, e2 = safe_request(session, "GET", u, timeout=timeout, max_bytes=max_bytes, allow_redirects=True)
        if e2 or rr is None:
            continue
        check_passive_sqli_indicators(report, rr.url, rr)
        check_secret_leaks_in_page(report, rr.url, rr.content, rr.headers.get("Content-Type", ""))

def format_markdown(report: Report) -> str:
    lines = []
    lines.append(f"# AutoRecon Hunter Report")
    lines.append(f"- Target: `{report.target}`")
    lines.append(f"- Time (UTC): `{report.timestamp_utc}`")
    if report.meta:
        lines.append(f"- Meta: `{json.dumps(report.meta, ensure_ascii=False)}`")
    lines.append(f"- Risk Score: **{report.risk_score}/10**")
    lines.append("")
    if not report.findings:
        lines.append("## Findings")
        lines.append("No findings detected (safe checks only).")
        return "\n".join(lines)

    # group by severity
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings = sorted(report.findings, key=lambda f: order.get(f.severity.lower(), 9))

    lines.append("## Findings")
    for i, f in enumerate(findings, 1):
        lines.append(f"### {i}. [{f.severity.upper()}] {f.title}")
        if f.url:
            lines.append(f"- URL: `{f.url}`")
        lines.append(f"- Category: `{f.category}`")
        lines.append(f"- Evidence: {f.evidence}")
        if f.recommendation:
            lines.append(f"- Fix: {f.recommendation}")
        lines.append("")
    return "\n".join(lines)

# -----------------------------
# Main
# -----------------------------

def main() -> int:
    ap = argparse.ArgumentParser(description="AutoRecon Hunter (SAFE MODE) - authorized recon & checks only")
    ap.add_argument("target", help="Target base URL (e.g., https://example.com)")
    ap.add_argument("--timeout", type=int, default=10, help="Request timeout seconds")
    ap.add_argument("--max-bytes", type=int, default=250_000, help="Max bytes to download per URL")
    ap.add_argument("--json-out", default="", help="Write JSON report to this file")
    ap.add_argument("--md-out", default="", help="Write Markdown report to this file")
    ap.add_argument("--i-own-this", action="store_true", help="Required: confirm you own/have permission to test this target")
    args = ap.parse_args()

    if not args.i_own_this:
        print("Refusing to run: you must pass --i-own-this to confirm authorization.", file=sys.stderr)
        return 2

    try:
        base_url = normalize_target(args.target)
    except ValueError as e:
        print(f"Invalid target: {e}", file=sys.stderr)
        return 2

    report = Report(
        target=base_url,
        timestamp_utc=utc_timestamp(),
        findings=[],
        meta={},
        risk_score=0.0,
    )

    session = requests.Session()
    session.headers.update({
        "User-Agent": "AutoReconHunter/1.0 (SAFE MODE; authorized testing only)",
        "Accept": "*/*",
    })

    # Core safe checks
    crawl_and_analyze(report, session, base_url, timeout=args.timeout, max_bytes=args.max_bytes)
    check_sensitive_paths(report, session, base_url, timeout=args.timeout, max_bytes=args.max_bytes)
    check_directory_listing(report, session, base_url, timeout=args.timeout, max_bytes=args.max_bytes)

    report.risk_score = compute_risk_score(report.findings)

    # Output
    md = format_markdown(report)
    print(md)

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(
                {
                    **asdict(report),
                    "findings": [asdict(x) for x in report.findings],
                },
                f,
                ensure_ascii=False,
                indent=2,
            )

    if args.md_out:
        with open(args.md_out, "w", encoding="utf-8") as f:
            f.write(md)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
