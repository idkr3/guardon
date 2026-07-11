"""
ai.py — the Featherless (LLM) layer: explains and proposes fixes for findings
the deterministic engine already produced. It NEVER decides what counts as an
issue. If Featherless is missing or down, every function degrades to a
built-in, deterministic fallback so the report always renders.
"""

import os

try:
    from openai import OpenAI
except Exception:  # openai not installed yet — fallbacks still work
    OpenAI = None

MODEL = os.environ.get("FEATHERLESS_MODEL", "meta-llama/Meta-Llama-3.1-8B-Instruct")
_BASE_URL = "https://api.featherless.ai/v1"

_client = None


def _get_client():
    """Lazily build the Featherless client. Returns None if unavailable."""
    global _client
    if _client is not None:
        return _client
    api_key = os.environ.get("FEATHERLESS_API_KEY")
    if not api_key or OpenAI is None:
        return None
    try:
        _client = OpenAI(base_url=_BASE_URL, api_key=api_key)
    except Exception:
        _client = None
    return _client


def ai_available():
    return _get_client() is not None


def _chat(system, user, max_tokens=500):
    """One-shot chat call; returns text or None on any failure."""
    client = _get_client()
    if client is None:
        return None
    try:
        resp = client.chat.completions.create(
            model=MODEL,
            messages=[
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            max_tokens=max_tokens,
            temperature=0.2,
        )
        return (resp.choices[0].message.content or "").strip()
    except Exception:
        return None


SYSTEM_EXPLAIN = (
    "You are a friendly senior security engineer reviewing code for a beginner who "
    "built their app by prompting an AI. Explain issues in plain English, no jargon "
    "without a one-line definition. Be calm and specific, never alarmist. 2-3 sentences."
)
SYSTEM_FIX = (
    "You are a senior security engineer. Give a concrete, copy-pasteable fix for the "
    "ONE issue described. Prefer an exact code/config snippet or a short numbered "
    "checklist. Keep it tight. Never invent secrets. Never tell the user to run "
    "untrusted code."
)


def explain_finding(finding):
    """Return a plain-English explanation for a single finding (AI or fallback)."""
    text = _chat(
        SYSTEM_EXPLAIN,
        f"Issue: {finding['label']} (severity {finding['severity']}).\n"
        f"Where: {finding.get('file') or 'N/A'} line {finding.get('line') or 'N/A'}.\n"
        f"Detail: {finding.get('detail', '')}\n"
        f"Explain what this means and why it matters, for a non-expert.",
        max_tokens=220,
    )
    return text or finding.get("why", "This issue was flagged by the scan engine.")


def explain(findings):
    """
    Attach an `explanation` to each finding and return a short 'fix these first'
    ordering string. Falls back to the deterministic `why` text per finding.
    """
    for f in findings:
        f["explanation"] = explain_finding(f)

    order = [f for f in findings if f["severity"] in ("critical", "high")][:3]
    if order:
        summary = "Fix these first: " + "; ".join(
            f"{f['label']}" + (f" ({f['file']})" if f['file'] else "") for f in order
        ) + "."
    else:
        summary = "No critical or high-severity issues — tidy up the rest when you can."

    ai_summary = _chat(
        SYSTEM_EXPLAIN,
        "In ONE sentence, tell the user which of these to fix first and why:\n" +
        "\n".join(f"- {f['label']} ({f['severity']})" for f in findings[:8]),
        max_tokens=120,
    )
    return ai_summary or summary


# ---------------------------------------------------------------------------
# Deterministic fix templates — used as fallback AND as the base for real PRs.
# ---------------------------------------------------------------------------
FIX_TEMPLATES = {
    "committed_env": "1. Delete the committed `.env` from the repo.\n"
                     "2. Add `.env` to `.gitignore`.\n"
                     "3. ROTATE every key that was in it — it's already public.\n"
                     "4. Store the values in your host's environment variables instead.",
    "missing_gitignore": "Create a `.gitignore` file and add at least:\n```\n.env\n__pycache__/\nnode_modules/\n```",
    "gitignore_missing_env": "Add this line to your `.gitignore`:\n```\n.env\n```",
    "supabase_no_rls": "Enable Row Level Security on every table, e.g.:\n```sql\n"
                       "ALTER TABLE your_table ENABLE ROW LEVEL SECURITY;\n"
                       "CREATE POLICY \"owner can read\" ON your_table\n"
                       "  FOR SELECT USING (auth.uid() = user_id);\n```\n"
                       "Repeat for every table. Without this, the public anon key is full DB access.",
    "supabase_reminder": "No code change needed. Verify in the Supabase dashboard that "
                         "Row Level Security is ON for every table under Authentication > Policies.",
    "firebase_open_rules": "Replace test-mode rules with real ones:\n```\n"
                           "rules_version = '2';\nservice cloud.firestore {\n"
                           "  match /databases/{db}/documents {\n"
                           "    match /{doc=**} {\n"
                           "      allow read, write: if request.auth != null;\n"
                           "    }\n  }\n}\n```",
    "wildcard_cors": "Replace `*` with an explicit allow-list of your own domains, e.g. "
                     "`origin: ['https://yourapp.xyz']`.",
    "debug_mode": "Turn debug off for production: set `debug=False` (or read it from an "
                  "env var) and never commit `DEBUG = True`.",
}


def fix_one(finding):
    """
    Return a targeted fix for a single finding. Tries Featherless first, then a
    built-in template, then the generic `why`-based guidance.
    """
    template = FIX_TEMPLATES.get(finding["id"])
    ai = _chat(
        SYSTEM_FIX,
        f"Issue: {finding['label']} (severity {finding['severity']}).\n"
        f"Where: {finding.get('file') or 'N/A'} line {finding.get('line') or 'N/A'}.\n"
        f"Detail: {finding.get('detail', '')}\n"
        + (f"A known-good fix template is:\n{template}\n" if template else "")
        + "Give the concrete fix.",
        max_tokens=320,
    )
    if ai:
        return ai
    if template:
        return template
    return "Review this line and remove the unsafe pattern. " + finding.get("why", "")


def fix_all(findings):
    """
    Return a combined remediation summary suitable for a Fix-All panel or a PR
    body. AI-written if available; otherwise a clean deterministic checklist.
    """
    lines = ["## Cordon — proposed fixes\n",
             f"Cordon found {len(findings)} issue(s). Suggested remediation:\n"]
    for i, f in enumerate(findings, 1):
        loc = f" — `{f['file']}`" + (f":{f['line']}" if f.get("line") else "") if f.get("file") else ""
        lines.append(f"{i}. **{f['label']}** ({f['severity']}){loc}")
        lines.append(f"   - {FIX_TEMPLATES.get(f['id'], f.get('why', '')).splitlines()[0]}")
    checklist = "\n".join(lines)

    ai = _chat(
        SYSTEM_FIX,
        "Write a concise PR description summarizing the fixes for these findings. "
        "Group by theme, keep it scannable, note that this PR is a proposal to review:\n"
        + "\n".join(f"- {f['label']} ({f['severity']}) {f.get('file','')}" for f in findings),
        max_tokens=600,
    )
    return ai or checklist
