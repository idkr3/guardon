"""
Guardon Flask app: routes and scanner wiring.

Flow: index (scan URL or repository + consent) -> /scan runs the deterministic
engine -> ai.explain() adds remediation context -> report.html renders the
security review surface. /fix, /fix-all, /fix-all-pr, and /watch power actions.
"""

import os
import uuid

from dotenv import load_dotenv
from flask import (Flask, jsonify, redirect, render_template, request,
                   session, url_for)

load_dotenv()

import ai
from repo_scanner import clone_and_scan
from site_scanner import scan_url
from store import add_watch, findings_hash

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "dev-secret-change-me")
# Re-read templates on change (we run with debug=False by design, so opt in
# explicitly). Negligible cost; avoids serving stale HTML during development.
app.config["TEMPLATES_AUTO_RELOAD"] = True

# In-memory cache of the most recent scans, keyed by a short id we hand to the
# report page. Simple and fine for a single-process hackathon deploy.
_SCANS = {}


def _severity_label(counts):
    parts = []
    for sev in ("critical", "high", "medium", "low", "info"):
        if counts.get(sev):
            parts.append(f"{counts[sev]} {sev}")
    return " · ".join(parts) if parts else "no issues"


def _posture(result):
    """Translate the internal score into clear product-facing posture copy."""
    score = result.get("score", 0)
    counts = result.get("counts", {})
    if counts.get("critical", 0) or score < 35:
        return {
            "class": "insecure",
            "label": "Security is insecure",
            "summary": "Critical issues should be fixed before this application is shipped or promoted.",
        }
    if counts.get("high", 0) or score < 55:
        return {
            "class": "needs-work",
            "label": "Major security changes recommended",
            "summary": "High-impact findings are present and should be handled in the next review pass.",
        }
    if counts.get("medium", 0) or score < 75:
        return {
            "class": "changes",
            "label": "Security changes can be made",
            "summary": "The application is reviewable, but several improvements would reduce risk.",
        }
    if counts.get("low", 0) or counts.get("info", 0) or score < 90:
        return {
            "class": "minor",
            "label": "Minor security improvements",
            "summary": "No urgent blockers were found, but there are cleanup items worth addressing.",
        }
    return {
        "class": "secure",
        "label": "Security looks strong",
        "summary": "No actionable findings were detected by the configured checks.",
    }


@app.route("/")
def index():
    return render_template("index.html",
                           ai_on=ai.ai_available(),
                           github_on=bool(os.environ.get("GITHUB_TOKEN")))


@app.route("/scan", methods=["POST"])
def scan():
    mode = request.form.get("mode", "repo")
    consent = request.form.get("consent")
    if not consent:
        return render_template("index.html", ai_on=ai.ai_available(),
                               github_on=bool(os.environ.get("GITHUB_TOKEN")),
                               error="Please confirm you own or are authorized to scan this target."), 400

    try:
        if mode == "url":
            target = (request.form.get("target_url") or "").strip()
            if not target:
                raise ValueError("Enter a URL to scan.")
            result = scan_url(target)
        else:
            target = (request.form.get("repo_url") or "").strip()
            if not target:
                raise ValueError("Enter a public GitHub repo URL to scan.")
            token = request.form.get("github_token") or os.environ.get("GITHUB_TOKEN")
            result = clone_and_scan(target, token=token or None)
    except Exception as e:
        return render_template("index.html", ai_on=ai.ai_available(),
                               github_on=bool(os.environ.get("GITHUB_TOKEN")),
                               error=str(e)), 400

    # Layer on remediation explanations from the configured explanation service.
    result["ai_summary"] = ai.explain(result["findings"])
    result["ai_on"] = ai.ai_available()
    result["severity_label"] = _severity_label(result["counts"])
    result["unresolved"] = sum(1 for f in result["findings"] if f["fixable"])
    result["posture"] = _posture(result)

    scan_id = uuid.uuid4().hex[:12]
    _SCANS[scan_id] = result
    session["last_scan"] = scan_id
    return redirect(url_for("report", scan_id=scan_id))


@app.route("/report/<scan_id>")
def report(scan_id):
    result = _SCANS.get(scan_id)
    if not result:
        return redirect(url_for("index"))
    return render_template("report.html", r=result, scan_id=scan_id)


@app.route("/fix/<scan_id>/<int:index>", methods=["POST"])
def fix(scan_id, index):
    """Per-finding Fix: return the targeted remediation text."""
    result = _SCANS.get(scan_id)
    if not result or index >= len(result["findings"]):
        return jsonify({"error": "Unknown finding."}), 404
    finding = result["findings"][index]
    return jsonify({"fix": ai.fix_one(finding), "label": finding["label"]})


@app.route("/fix-all/<scan_id>", methods=["POST"])
def fix_all_route(scan_id):
    """Fix All — combined remediation text (no repo write)."""
    result = _SCANS.get(scan_id)
    if not result:
        return jsonify({"error": "Unknown scan."}), 404
    return jsonify({"fix_all": ai.fix_all(result["findings"])})


@app.route("/fix-all-pr/<scan_id>", methods=["POST"])
def fix_all_pr(scan_id):
    """Tier 2 — open ONE real pull request with the safe subset of fixes."""
    result = _SCANS.get(scan_id)
    if not result:
        return jsonify({"error": "Unknown scan."}), 404
    if result["source"] != "repo":
        return jsonify({"error": "Pull requests are only available for repo scans."}), 400

    token = request.form.get("github_token") or os.environ.get("GITHUB_TOKEN")
    if not token:
        return jsonify({"error": "A GitHub token with `repo` scope is required to open a PR. "
                                 "Add one on the scan form or set GITHUB_TOKEN."}), 400
    try:
        from github_connect import open_fix_all_pr
        pr = open_fix_all_pr(result["target"], result["findings"], token)
        return jsonify({"pr_url": pr["url"], "applied": pr["applied"],
                        "manual_count": len(pr["manual"])})
    except Exception as e:
        return jsonify({"error": f"Could not open PR: {e}"}), 500


@app.route("/watch/<scan_id>", methods=["POST"])
def watch(scan_id):
    """Tier 3 — add this target to the re-scan watchlist."""
    result = _SCANS.get(scan_id)
    if not result:
        return jsonify({"error": "Unknown scan."}), 404
    webhook = request.form.get("webhook_url", "").strip() or os.environ.get("DISCORD_WEBHOOK_URL", "")
    entry = add_watch(result["source"], result["target"], webhook,
                      findings_hash(result["findings"]))
    return jsonify({"watching": entry["target"],
                    "alerts": bool(entry.get("webhook_url"))})


@app.route("/rescan", methods=["POST"])
def rescan_now():
    """Manually trigger a re-scan of the whole watchlist (for the demo)."""
    from scheduler import rescan_all
    rescan_all()
    return jsonify({"ok": True})


@app.route("/healthz")
def healthz():
    return {"status": "ok", "ai": ai.ai_available()}


if __name__ == "__main__":
    # Start the background re-scan loop unless disabled (e.g. under a WSGI server
    # that forks workers — there you'd start it once elsewhere).
    if os.environ.get("CORDON_ENABLE_SCHEDULER", "1") == "1":
        try:
            from scheduler import start_scheduler
            start_scheduler()
        except Exception as e:
            print(f"[app] scheduler not started: {e}")
    # debug=False by design. Set host for local access.
    app.run(host="127.0.0.1", port=5000, debug=False)
