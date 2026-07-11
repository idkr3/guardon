"""
site_scanner.py — DYNAMIC live-URL scan (§5B, secondary mode).

Detection, NOT exploitation. We GET the page and a few same-origin script
bundles, run the secret regexes on that text, check security headers/CORS,
and probe a tiny fixed list of sensitive paths (rate-limited, GET-only, with
an honest User-Agent). We never brute-force, never log in, never exploit.
"""

import re
import time
from urllib.parse import urljoin, urlparse

import requests

from repo_scanner import SECRET_PATTERNS, mask

USER_AGENT = "Cordon-Security-Scanner (authorized scan; detection only)"
HEADERS = {"User-Agent": USER_AGENT}
TIMEOUT = 12

SECURITY_HEADERS = {
    "Content-Security-Policy": "Controls what scripts/resources can load — the main defense against XSS.",
    "Strict-Transport-Security": "Forces browsers to use HTTPS, preventing downgrade attacks.",
    "X-Content-Type-Options": "Stops browsers from guessing content types (MIME sniffing).",
    "X-Frame-Options": "Prevents your site being framed for clickjacking.",
    "Referrer-Policy": "Controls how much URL info leaks to other sites.",
}

# §5B sensitive paths. high for the first three, medium otherwise.
SENSITIVE_PATHS = [
    ("/.env", "high"), ("/.git/config", "high"), ("/.aws/credentials", "high"),
    ("/config.json", "medium"), ("/.DS_Store", "medium"), ("/debug", "medium"),
    ("/admin", "medium"), ("/.git/HEAD", "high"), ("/backup.zip", "medium"),
]

SCRIPT_SRC_RE = re.compile(r"<script[^>]+src=[\"']([^\"']+)[\"']", re.I)


def _finding(category, fid, label, severity, detail, why, fixable=True):
    return {
        "category": category, "id": fid, "label": label, "severity": severity,
        "file": "", "line": 0, "detail": detail, "why": why, "fixable": fixable,
    }


def _normalize(url):
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url


def _scan_text_for_secrets(text, source_label, findings):
    for fid, label, severity, pattern in SECRET_PATTERNS:
        for m in pattern.finditer(text):
            value = m.group(1) if (fid == "generic_secret" and m.groups()) else m.group(0)
            findings.append(_finding(
                "secret", fid, f"{label} exposed in {source_label}", severity,
                detail=f"Matched value: {mask(value)} (in {source_label})",
                why="A live credential served to every visitor of your site can be "
                    "copied straight out of the page source by anyone.",
            ))


def scan_url(target_url):
    """Scan a deployed URL. Returns the §5C scan-result dict."""
    target_url = _normalize(target_url)
    findings = []
    errors = []
    parsed = urlparse(target_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    try:
        resp = requests.get(target_url, headers=HEADERS, timeout=TIMEOUT, allow_redirects=True)
    except requests.RequestException as e:
        return {
            "source": "url", "target": target_url, "score": 0, "grade": "F",
            "findings": [], "counts": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
            "files_scanned": 0, "errors": [f"Could not reach the site: {e}"],
        }

    html = resp.text or ""
    _scan_text_for_secrets(html, "page HTML", findings)

    # Up to 5 same-origin script bundles.
    scripts = SCRIPT_SRC_RE.findall(html)
    fetched = 0
    for src in scripts:
        if fetched >= 5:
            break
        script_url = urljoin(target_url, src)
        if urlparse(script_url).netloc != parsed.netloc:
            continue  # same-origin only
        try:
            s = requests.get(script_url, headers=HEADERS, timeout=TIMEOUT)
            fetched += 1
            _scan_text_for_secrets(s.text or "", f"script {src}", findings)
        except requests.RequestException:
            continue

    # Missing security headers.
    present = {k.lower(): v for k, v in resp.headers.items()}
    for header, why in SECURITY_HEADERS.items():
        if header.lower() not in present:
            findings.append(_finding(
                "headers", f"missing_{header.lower()}", f"Missing `{header}` header",
                "medium", detail=f"The response did not include `{header}`.", why=why,
            ))

    # CORS.
    acao = present.get("access-control-allow-origin", "")
    acac = present.get("access-control-allow-credentials", "").lower()
    if acao == "*" and acac == "true":
        findings.append(_finding(
            "headers", "cors_wildcard_creds",
            "CORS allows any origin WITH credentials", "critical",
            detail="`Access-Control-Allow-Origin: *` together with "
                   "`Access-Control-Allow-Credentials: true`.",
            why="Any website can make authenticated requests to your API using a "
                "visitor's cookies — a full cross-site data-theft vector.",
        ))
    elif acao == "*":
        findings.append(_finding(
            "headers", "cors_wildcard", "CORS allows any origin", "low",
            detail="`Access-Control-Allow-Origin: *`.",
            why="Any website can read responses from your API. Low risk if nothing "
                "sensitive is served, but usually unintended.",
        ))

    # Sensitive path probing — GET only, baseline-guarded, rate-limited.
    try:
        baseline = requests.get(
            urljoin(origin, "/cordon-nonexistent-baseline-xyz"),
            headers=HEADERS, timeout=TIMEOUT,
        )
        base_status, base_len = baseline.status_code, len(baseline.content)
    except requests.RequestException:
        base_status, base_len = 404, 0

    for path, severity in SENSITIVE_PATHS:
        try:
            r = requests.get(urljoin(origin, path), headers=HEADERS, timeout=TIMEOUT)
            time.sleep(0.05)  # be gentle
        except requests.RequestException:
            continue
        # Avoid SPA false positives: only flag a 200 that meaningfully differs
        # from the "definitely missing" baseline page.
        if r.status_code == 200 and not (
            base_status == 200 and abs(len(r.content) - base_len) <= 20
        ):
            findings.append(_finding(
                "exposure", f"exposed_path_{path.strip('/').replace('/', '_').replace('.', '')}",
                f"Sensitive path `{path}` is reachable", severity,
                detail=f"GET {path} returned 200 ({len(r.content)} bytes).",
                why="This path should not be public. Exposed config, .env, or .git "
                    "directories hand attackers your secrets and source code.",
            ))

    from repo_scanner import score_findings, SEVERITY_ORDER
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["label"]))
    score, grade, counts = score_findings(findings)
    return {
        "source": "url", "target": target_url, "score": score, "grade": grade,
        "findings": findings, "counts": counts, "files_scanned": fetched + 1,
        "errors": errors,
    }
