"""
store.py — tiny JSON-backed store for the watchlist and last-scan hashes.

Deliberately dependency-free (no ORM). Holds only non-secret metadata: the
target, an optional Discord webhook, and a hash of the last findings so the
scheduler can tell when something NEW appears.
"""

import hashlib
import json
import os
import threading

_STORE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "store.json")
_lock = threading.Lock()


def _load():
    if not os.path.isfile(_STORE_PATH):
        return {"watchlist": []}
    try:
        with open(_STORE_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return {"watchlist": []}


def _save(data):
    with open(_STORE_PATH, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def findings_hash(findings):
    """Stable hash of the finding identities (id + file + line)."""
    basis = sorted(f"{f['id']}|{f.get('file','')}|{f.get('line','')}" for f in findings)
    return hashlib.sha256("\n".join(basis).encode()).hexdigest()


def list_watchlist():
    with _lock:
        return _load().get("watchlist", [])


def add_watch(source, target, webhook_url="", last_hash=""):
    """Add or update a watched target. Returns the entry."""
    with _lock:
        data = _load()
        for entry in data["watchlist"]:
            if entry["target"] == target:
                entry["webhook_url"] = webhook_url or entry.get("webhook_url", "")
                if last_hash:
                    entry["last_hash"] = last_hash
                _save(data)
                return entry
        entry = {"source": source, "target": target,
                 "webhook_url": webhook_url, "last_hash": last_hash}
        data["watchlist"].append(entry)
        _save(data)
        return entry


def update_hash(target, last_hash):
    with _lock:
        data = _load()
        for entry in data["watchlist"]:
            if entry["target"] == target:
                entry["last_hash"] = last_hash
                _save(data)
                return
    # not found — ignore


def remove_watch(target):
    with _lock:
        data = _load()
        data["watchlist"] = [e for e in data["watchlist"] if e["target"] != target]
        _save(data)
