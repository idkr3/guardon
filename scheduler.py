"""
scheduler.py — APScheduler re-scan loop (§Tier 3).

Re-scans every watched target on an interval. If NEW findings appear versus the
last stored hash, posts a Discord alert. Runs in-process alongside Flask.

Real-world gotcha (documented in README): free hosting dynos sleep and pause
this loop. For the demo, run locally, keep the dyno awake with a cron ping, or
trigger a re-scan on camera via the /rescan route.
"""

import os

from apscheduler.schedulers.background import BackgroundScheduler

from alerts import format_new_findings_alert, send_discord_alert
from repo_scanner import clone_and_scan
from site_scanner import scan_url
from store import findings_hash, list_watchlist, update_hash

_scheduler = None


def _scan_target(entry):
    if entry["source"] == "url":
        return scan_url(entry["target"])
    return clone_and_scan(entry["target"])


def rescan_all():
    """Re-scan every watched target; alert on newly-appeared findings."""
    for entry in list_watchlist():
        try:
            result = _scan_target(entry)
        except Exception as e:
            print(f"[scheduler] scan failed for {entry['target']}: {e}")
            continue

        new_hash = findings_hash(result["findings"])
        old_hash = entry.get("last_hash", "")

        if old_hash and new_hash != old_hash:
            # Something changed — report the findings not present last time is
            # hard without storing them all, so we alert on the delta of counts.
            msg = format_new_findings_alert(entry["target"], result["findings"])
            if entry.get("webhook_url"):
                send_discord_alert(entry["webhook_url"], msg)
            print(f"[scheduler] change detected on {entry['target']} — alert sent.")

        update_hash(entry["target"], new_hash)


def start_scheduler():
    """Start the background re-scan loop. Idempotent."""
    global _scheduler
    if _scheduler is not None:
        return _scheduler
    interval = int(os.environ.get("RESCAN_INTERVAL_MINUTES", "30"))
    _scheduler = BackgroundScheduler(daemon=True)
    _scheduler.add_job(rescan_all, "interval", minutes=interval, id="rescan_all")
    _scheduler.start()
    print(f"[scheduler] started — re-scanning every {interval} min.")
    return _scheduler
