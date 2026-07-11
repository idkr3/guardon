# 🛡️ Cordon — security scanning for vibe-coded apps

**Malwarebytes for your codebase.** Connect a GitHub repo (or paste a live URL),
and Cordon runs an automatic security scan, shows a big **A–F security score**,
lists every issue in plain English, and fixes them — one at a time or all at
once via a single **pull request**. Ongoing protection comes from scheduled
re-scans that alert you when something new breaks.

Built for **vsHacks 2026** (theme: *Automation*).

---

## Why it exists

Vibe coding — describing an app in English and letting an AI write and deploy it
— went mainstream, but the security didn't keep up. Earlier in 2026 an AI-built
social app leaked ~1.5M auth tokens and ~35k emails days after launch. The cause
wasn't a clever hack: it was a **public database key with Row Level Security
never switched on**. The person who built it couldn't have spotted it. Cordon is
the security review they never got.

## What makes it different

- **Deterministic scan engine, zero AI calls.** The scanner is pure regex + file
  inspection, so it produces a real report even if the network or the LLM is
  down. AI only *explains and fixes* what the engine already found.
- **The public-by-design nuance.** Supabase/Firebase publishable keys are
  *supposed* to be public — Cordon doesn't cry "leaked secret." It checks whether
  **access control** (RLS / security rules) is actually configured. That's the
  distinction that separates it from a dumb grep.
- **Hallucinated-dependency detection.** AI invents fake package names; attackers
  register them with malware ("slopsquatting"). Cordon queries PyPI/npm to catch
  packages that don't exist.
- **Fix All → one real pull request** — genuine closed-loop automation, always a
  proposal a human reviews (never auto-merge, never key rotation).

## Architecture

| File | Role |
|---|---|
| `app.py` | Flask routes + wiring |
| `repo_scanner.py` | **Static source scan (primary)** — deterministic, no AI |
| `site_scanner.py` | Dynamic live-URL scan (secondary) — deterministic, no AI |
| `deps_check.py` | Hallucinated / typosquatted dependency detection |
| `ai.py` | Featherless: per-finding explanations + fix generation (with fallbacks) |
| `github_connect.py` | Private-repo reads + open the Fix-All pull request |
| `alerts.py` | Discord webhook alerts |
| `scheduler.py` | APScheduler re-scan loop |
| `store.py` | JSON store: watchlist + last-scan hash |
| `templates/`, `static/` | The security-ops themed UI |
| `demo_target/` | An intentionally vulnerable repo to demo against |

## Run it locally

```bash
python -m venv .venv
# Windows:  .venv\Scripts\activate      macOS/Linux:  source .venv/bin/activate
pip install -r requirements.txt

cp .env.example .env        # then fill in your keys (all optional to start)
python app.py               # http://127.0.0.1:5000
```

Everything works with an empty `.env`:
- **No `FEATHERLESS_API_KEY`** → the scan still runs; explanations fall back to
  built-in text.
- **No `GITHUB_TOKEN`** → public repos still scan; "Fix All → PR" is disabled
  until you add a token (fine-scoped, `repo` scope only).
- **No `DISCORD_WEBHOOK_URL`** → the watchlist still works; alerts are skipped.

### Try the demo target

On the form, choose "Connect a GitHub repo" and paste the local path
`demo_target` — or run the smoke test:

```bash
python test_scan.py          # scans demo_target, asserts a dramatic grade F
```

## Environment variables

See `.env.example`. Nothing sensitive is ever committed — `.env` is git-ignored,
and every displayed secret is masked (`sk-ab…9f2c`).

| Var | Purpose |
|---|---|
| `FEATHERLESS_API_KEY` | Featherless AI (redeem `VSHACKS26`) — explanations & fixes |
| `FEATHERLESS_MODEL` | Model id (default Llama 3.1 8B Instruct) |
| `GITHUB_TOKEN` | `repo`-scoped PAT for private scans + Fix-All PRs |
| `DISCORD_WEBHOOK_URL` | Re-scan alert destination |
| `FLASK_SECRET_KEY` | Flask session key |
| `RESCAN_INTERVAL_MINUTES` | Scheduler cadence (default 30) |

## Deploy (Render + .xyz)

1. Push this repo to GitHub (public — hackathon requirement).
2. In Render: **New → Blueprint**, point at `render.yaml`, set the secret env
   vars in the dashboard.
3. Redeem the **.xyz** domain (`VSH26`), register `cordon.xyz`, and add it under
   Render → Settings → Custom Domains, then set the DNS records. Do this early —
   DNS propagation is slow.

**Scheduler gotcha:** Render's free tier sleeps idle services, which pauses the
in-process scheduler. For the demo, run the scheduler locally, keep the service
awake with an external cron ping, or trigger a re-scan on camera via `POST
/rescan`.

## Ethics & safety guardrails

1. **Consent gate** before every scan.
2. **Read-only, detection-not-exploitation.** Static file reads; URL mode is
   GET-only, a tiny fixed path list, rate-limited, with an honest User-Agent.
3. **Never executes the target's code**; never installs its dependencies.
   Clone → read → delete.
4. **All secrets masked** in output; never logged or displayed in full.
5. **Fix-All PRs are proposals** — human reviews and merges. No auto-merge, no
   live-infra changes, no key rotation.
6. **Secrets in env vars only.**

## Roadmap (vision)

- A **VS Code extension** that surfaces findings inline as you type.
- A **GitHub Action** that runs Cordon on every push and blocks unsafe deploys.
- One-click OAuth "Connect GitHub".

---

*Draw the cordon before it ships.*
