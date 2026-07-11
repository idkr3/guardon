"""
alerts.py — Discord webhook notifications for scheduled re-scans (§Tier 3).

A Discord webhook is just a URL you POST JSON to — no bot needed. Failures are
swallowed and reported to the caller as a bool; an alert never crashes a scan.
"""

import requests


def send_discord_alert(webhook_url, message):
    """POST a message to a Discord webhook. Returns True on success."""
    if not webhook_url:
        return False
    try:
        r = requests.post(webhook_url, json={"content": message[:1900]}, timeout=10)
        return r.status_code in (200, 204)
    except requests.RequestException:
        return False


def format_new_findings_alert(target, new_findings):
    """Build a compact '⚠️ Cordon: N new issues' message."""
    counts = {}
    for f in new_findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    parts = [f"{n} {sev}" for sev, n in
             sorted(counts.items(), key=lambda kv: kv[0])]
    summary = ", ".join(parts) if parts else f"{len(new_findings)} new"
    top = new_findings[0]["label"] if new_findings else ""
    return (f"⚠️ **Cordon**: {len(new_findings)} new issue(s) on `{target}` "
            f"({summary}).\nMost severe: {top}")
