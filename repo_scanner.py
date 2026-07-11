"""
repo_scanner.py — Cordon's STATIC repo scan (the primary engine).

Everything in this file is deterministic: plain regex + file inspection,
ZERO AI calls. If the LLM is down, this still produces a full, real report.

Safety rules (non-negotiable):
  * We NEVER execute the target repo's code and NEVER install its dependencies.
    Clone -> read text files -> delete. That's it.
  * Every matched secret value is MASKED before it goes anywhere (report, logs).
"""

import os
import re
import shutil
import stat
import subprocess
import tempfile

from deps_check import check_dependencies

# Directory names we never walk into (binary/vendored/huge).
SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build",
    ".next", ".nuxt", "vendor", "site-packages", ".idea", ".vscode", "_clones",
}

# File extensions that are clearly binary — skip them.
BINARY_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg", ".pdf", ".zip",
    ".gz", ".tar", ".jar", ".exe", ".dll", ".so", ".dylib", ".woff", ".woff2",
    ".ttf", ".eot", ".mp3", ".mp4", ".mov", ".avi", ".sqlite", ".db", ".pyc",
}

MAX_FILE_BYTES = 2 * 1024 * 1024  # skip blobs bigger than 2MB (lockfiles etc.)

# ---------------------------------------------------------------------------
# 5A.1 Hardcoded secrets — regex table. Values are ALWAYS masked in output.
# ---------------------------------------------------------------------------
SECRET_PATTERNS = [
    # (id, label, severity, compiled regex)
    ("openai_key", "OpenAI API key", "critical",
     re.compile(r"sk-[A-Za-z0-9_-]{20,}")),
    ("stripe_secret_live", "Stripe LIVE secret key", "critical",
     re.compile(r"sk_live_[0-9a-zA-Z]{20,}")),
    ("stripe_secret_test", "Stripe test secret key", "medium",
     re.compile(r"sk_test_[0-9a-zA-Z]{20,}")),
    ("aws_access_key_id", "AWS Access Key ID", "critical",
     re.compile(r"AKIA[0-9A-Z]{16}")),
    ("google_api_key", "Google API key", "high",
     re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    ("slack_token", "Slack token", "high",
     re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}")),
    ("private_key_block", "PEM private key", "critical",
     re.compile(r"-----BEGIN[ A-Z]*PRIVATE KEY-----")),
    ("db_connection_string", "Database URI with embedded credentials", "critical",
     re.compile(r"(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql)://[^:\s'\"]+:[^@\s'\"]+@[^\s'\"]+")),
    ("generic_secret", "Hardcoded secret-looking assignment", "medium",
     re.compile(r"(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?token|password)[\"']?\s*[:=]\s*[\"']([A-Za-z0-9_\-!@#$%^&*]{10,})[\"']")),
]

# More specific secret ids win over generic_secret when they overlap on a line.
SPECIFIC_SECRET_IDS = {p[0] for p in SECRET_PATTERNS} - {"generic_secret"}

# ---------------------------------------------------------------------------
# 5A.3 Dangerous code patterns
# ---------------------------------------------------------------------------
CODE_PATTERNS = [
    ("eval_exec", "eval()/exec() on dynamic input", "high",
     re.compile(r"\b(?:eval|exec)\s*\(\s*[^)\"'\s][^)]*\)")),
    ("command_injection", "Shell command built from a variable (command injection)", "high",
     re.compile(r"(?:child_process\.exec|os\.system|subprocess\.(?:call|run|Popen))\s*\(\s*(?:f[\"']|[\"'][^\"']*[\"']\s*\+|`[^`]*\$\{)")),
    ("xss_sink", "Raw HTML injection sink (XSS)", "medium",
     re.compile(r"(?:dangerouslySetInnerHTML|v-html|\.innerHTML\s*=\s*(?!\s*[\"'`]))")),
    ("sql_injection", "SQL built by string formatting (SQL injection)", "high",
     re.compile(r"(?i)(?:f[\"'][^\"']*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^\"]*\{|[\"'][^\"']*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^\"']*[\"']\s*(?:\+|%)\s*\w)")),
    ("debug_mode", "Debug mode committed to the repo", "medium",
     re.compile(r"(?:DEBUG\s*=\s*True|app\.run\([^)]*debug\s*=\s*True|FLASK_ENV\s*=\s*[\"']?development)")),
    ("insecure_http", "Plain http:// API/base URL (should be https)", "low",
     re.compile(r"[\"'`]http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0)[^\"'`\s]+[\"'`]")),
    ("wildcard_cors", "Wildcard CORS configured in code", "medium",
     re.compile(r"(?:Access-Control-Allow-Origin[\"']?\s*[,:=]\s*[\"']\*|origin\s*:\s*[\"']\*[\"']|CORS_ORIGIN\s*=\s*[\"']\*)")),
]

# 5A.4 public-by-design providers
SUPABASE_RE = re.compile(r"[a-z0-9-]+\.supabase\.co|SUPABASE_ANON_KEY|supabase\.createClient", re.I)
FIREBASE_RE = re.compile(r"firebaseConfig|firebaseapp\.com|initializeApp\s*\(", re.I)
RLS_RE = re.compile(r"ENABLE\s+ROW\s+LEVEL\s+SECURITY", re.I)
FIREBASE_OPEN_RULES_RE = re.compile(r"allow\s+read\s*,\s*write\s*:\s*if\s+true")


def mask(value):
    """Mask a secret so it is never displayed/logged in full: 'sk-ab…9f2c'."""
    if len(value) <= 8:
        return value[:2] + "…"
    return value[:5] + "…" + value[-4:]


def _finding(category, fid, label, severity, file="", line=0, detail="", why="", fixable=True):
    return {
        "category": category, "id": fid, "label": label, "severity": severity,
        "file": file, "line": line, "detail": detail, "why": why, "fixable": fixable,
    }


def _on_rm_error(func, path, exc_info):
    """Windows: git objects are read-only; make writable then retry the delete."""
    os.chmod(path, stat.S_IWRITE)
    func(path)


def _clone(repo_url, token=None, depth=1):
    """Shallow-clone `repo_url` into a temp dir under ./_clones. Read-only use."""
    clones_root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_clones")
    os.makedirs(clones_root, exist_ok=True)
    dest = tempfile.mkdtemp(prefix="scan_", dir=clones_root)

    url = repo_url
    if token and repo_url.startswith("https://"):
        # Inject the token for private repos. The URL never gets logged.
        url = repo_url.replace("https://", f"https://x-access-token:{token}@", 1)

    result = subprocess.run(
        ["git", "clone", "--depth", str(depth), "--quiet", url, dest],
        capture_output=True, text=True, timeout=120,
    )
    if result.returncode != 0:
        shutil.rmtree(dest, onerror=_on_rm_error)
        # Never echo stderr verbatim — it can contain the tokenized URL.
        raise RuntimeError("git clone failed — check the repo URL (and token for private repos).")
    return dest


def _iter_text_files(root):
    """Yield (abs_path, rel_path) for every scannable text file in the tree."""
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            ext = os.path.splitext(name)[1].lower()
            if ext in BINARY_EXTS:
                continue
            abs_path = os.path.join(dirpath, name)
            try:
                if os.path.getsize(abs_path) > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            rel_path = os.path.relpath(abs_path, root).replace("\\", "/")
            yield abs_path, rel_path


def _read_text(path):
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return f.read()
    except OSError:
        return ""


def _scan_line_for_secrets(line_text, rel_path, line_no, findings):
    """Run all 5A.1 secret regexes on one line; specific ids beat generic_secret."""
    matched_specific = False
    for fid, label, severity, pattern in SECRET_PATTERNS:
        if fid == "generic_secret":
            continue
        for m in pattern.finditer(line_text):
            matched_specific = True
            findings.append(_finding(
                "secret", fid, label, severity, rel_path, line_no,
                detail=f"Matched value: {mask(m.group(0))}",
                why="A live credential committed to source code can be harvested by "
                    "anyone who can read the repo (or its history) and used to run up "
                    "bills, read your data, or impersonate your app.",
            ))
    if not matched_specific:
        _, _, severity, pattern = next(p for p in SECRET_PATTERNS if p[0] == "generic_secret")
        for m in pattern.finditer(line_text):
            findings.append(_finding(
                "secret", "generic_secret", "Hardcoded secret-looking assignment",
                severity, rel_path, line_no,
                detail=f"Matched value: {mask(m.group(1))}",
                why="Even if this exact value isn't a live key, hardcoding secrets "
                    "teaches the codebase a habit that eventually leaks a real one. "
                    "Secrets belong in environment variables.",
            ))


def _check_hygiene(root, findings):
    """5A.2 — committed .env and .gitignore hygiene."""
    for env_name in (".env", ".env.local"):
        if os.path.isfile(os.path.join(root, env_name)):
            findings.append(_finding(
                "hygiene", "committed_env", f"Secrets file `{env_name}` is committed",
                "critical", env_name, 1,
                detail=f"`{env_name}` exists in the repository tree.",
                why="Your secrets file is in the repo. Anyone with repo access has "
                    "your keys — and once pushed, they live in git history forever "
                    "until rotated.",
            ))

    gitignore_path = os.path.join(root, ".gitignore")
    if not os.path.isfile(gitignore_path):
        findings.append(_finding(
            "hygiene", "missing_gitignore", "No .gitignore file", "high", "", 0,
            detail="The repository has no .gitignore.",
            why="Nothing stops the next commit from leaking your secrets file, "
                "virtualenv, or local database into the public repo.",
        ))
    else:
        gi = _read_text(gitignore_path)
        lines = [l.strip() for l in gi.splitlines()]
        covers_env = any(l in (".env", "*.env", ".env*", ".env.local") or l.startswith(".env") for l in lines)
        if not covers_env:
            findings.append(_finding(
                "hygiene", "gitignore_missing_env", ".gitignore does not ignore `.env`",
                "high", ".gitignore", 1,
                detail="`.env` is not listed in .gitignore.",
                why="Nothing stops the next commit from leaking your secrets. One "
                    "`git add .` and every key you own is public.",
            ))


def _check_public_by_design(root, files_text, findings):
    """
    5A.4 — the signature nuance. Supabase/Firebase publishable keys are MEANT
    to be public; the real question is whether access control is configured.
    We emit `info` config reminders, upgraded to `high` when the repo shows
    evidence access control was never set up.
    """
    supabase_hits = []   # (rel_path, line_no)
    firebase_hits = []
    has_sql_files = False
    rls_enabled_anywhere = False
    firebase_rules_open = None  # (rel_path, line_no) if rules allow everything

    for rel_path, text in files_text.items():
        lower_ext = os.path.splitext(rel_path)[1].lower()
        if lower_ext == ".sql" or "migration" in rel_path.lower():
            has_sql_files = True
            if RLS_RE.search(text):
                rls_enabled_anywhere = True
        if rel_path.endswith("firestore.rules") or rel_path.endswith(".rules"):
            m = FIREBASE_OPEN_RULES_RE.search(text)
            if m:
                line_no = text[:m.start()].count("\n") + 1
                firebase_rules_open = (rel_path, line_no)
        for line_no, line_text in enumerate(text.splitlines(), 1):
            if SUPABASE_RE.search(line_text) and not supabase_hits:
                supabase_hits.append((rel_path, line_no))
            if FIREBASE_RE.search(line_text) and not firebase_hits:
                firebase_hits.append((rel_path, line_no))

    if supabase_hits:
        rel_path, line_no = supabase_hits[0]
        if has_sql_files and not rls_enabled_anywhere:
            findings.append(_finding(
                "config", "supabase_no_rls",
                "Supabase used with no Row Level Security in migrations", "high",
                rel_path, line_no,
                detail="Supabase is used, the repo contains SQL/migration files, and "
                       "none of them contain `ENABLE ROW LEVEL SECURITY`.",
                why="The Supabase anon key is *supposed* to be public — but without "
                    "RLS, that public key reads and writes your whole database. This "
                    "exact flaw exposed ~1.5M auth tokens in a vibe-coded app earlier "
                    "this year.",
            ))
        else:
            findings.append(_finding(
                "config", "supabase_reminder", "Supabase config reminder (not a leak)",
                "info", rel_path, line_no,
                detail="A Supabase URL/anon key is present. This key is designed to be public.",
                why="The anon key being visible is fine. The real question is whether "
                    "Row Level Security is enabled on every table — without it, this "
                    "public key is full database access.",
            ))

    if firebase_hits:
        rel_path, line_no = firebase_hits[0]
        if firebase_rules_open:
            rules_path, rules_line = firebase_rules_open
            findings.append(_finding(
                "config", "firebase_open_rules",
                "Firebase security rules allow anyone to read/write", "high",
                rules_path, rules_line,
                detail="`allow read, write: if true` found in the rules file.",
                why="Your database is in test mode: any visitor can read and write "
                    "everything. The apiKey being public is fine — the rules are the "
                    "security boundary, and they're open.",
            ))
        else:
            findings.append(_finding(
                "config", "firebase_reminder", "Firebase config reminder (not a leak)",
                "info", rel_path, line_no,
                detail="A Firebase config/apiKey is present. This key is designed to be public.",
                why="The Firebase apiKey is meant to be public. Security lives in your "
                    "Security Rules — make sure they aren't in test mode.",
            ))


def _check_git_history(root, findings, max_commits=30):
    """
    5A.6 — scan recent git history for secrets that were 'removed' from the
    latest code but still live (and are still valid) in past commits.
    Bounded to `max_commits` so it stays fast. Best-effort: any git error is
    swallowed — this is a bonus check, never a scan-breaker.
    """
    try:
        subprocess.run(
            ["git", "fetch", "--quiet", f"--deepen={max_commits}"],
            cwd=root, capture_output=True, text=True, timeout=60,
        )
        log = subprocess.run(
            ["git", "log", f"-{max_commits}", "-p", "--no-color", "--unified=0"],
            cwd=root, capture_output=True, text=True, timeout=60,
            encoding="utf-8", errors="ignore",
        )
        if log.returncode != 0:
            return

        current_commit = ""
        seen = set()
        for line in log.stdout.splitlines():
            if line.startswith("commit "):
                current_commit = line.split()[1][:10]
                continue
            # Only added lines from past commits (skip diff headers).
            if not line.startswith("+") or line.startswith("+++"):
                continue
            for fid, label, severity, pattern in SECRET_PATTERNS:
                if fid == "generic_secret":
                    continue  # too noisy for history
                for m in pattern.finditer(line):
                    key = (fid, mask(m.group(0)))
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append(_finding(
                        "history", f"history_{fid}",
                        f"{label} in git history", "high",
                        f"commit {current_commit}", 0,
                        detail=f"Matched value: {mask(m.group(0))} (commit {current_commit})",
                        why="Deleting a key from the latest code does NOT revoke it. "
                            "It still lives in git history and is still valid until "
                            "rotated. Rotate this key now.",
                        fixable=False,
                    ))
    except Exception:
        pass  # bonus check — never break the scan


def _check_mcp_config(files_text, findings):
    """5A.7 — flag STDIO MCP servers launched via relative/unpinned commands."""
    for rel_path, text in files_text.items():
        if not rel_path.endswith("mcp.json") and ".mcp" not in rel_path:
            continue
        for line_no, line_text in enumerate(text.splitlines(), 1):
            if re.search(r"\"command\"\s*:\s*\"(?!/|[A-Za-z]:\\\\)[^\"]+\"", line_text):
                findings.append(_finding(
                    "config", "mcp_unpinned_server",
                    "MCP server launched via relative/unpinned command", "medium",
                    rel_path, line_no,
                    detail="An MCP server config invokes a command without an absolute, "
                           "pinned path.",
                    why="STDIO MCP servers run with your permissions. Unpinned or "
                        "relative commands can be swapped for malicious binaries — a "
                        "real attack surface disclosed in 2026.",
                ))
                break  # one finding per config file is enough


def scan_tree(root):
    """Run every static check against an already-present directory tree."""
    findings = []
    errors = []
    files_text = {}
    file_count = 0

    for abs_path, rel_path in _iter_text_files(root):
        text = _read_text(abs_path)
        if not text:
            continue
        file_count += 1
        files_text[rel_path] = text

        for line_no, line_text in enumerate(text.splitlines(), 1):
            # 5A.1 secrets — but .env.example placeholders aren't leaks.
            if not rel_path.endswith(".example"):
                _scan_line_for_secrets(line_text, rel_path, line_no, findings)
            # 5A.3 dangerous code patterns
            for fid, label, severity, pattern in CODE_PATTERNS:
                if pattern.search(line_text):
                    findings.append(_finding(
                        "code", fid, label, severity, rel_path, line_no,
                        detail=f"`{line_text.strip()[:160]}`",
                        why=CODE_WHY[fid],
                    ))

    _check_hygiene(root, findings)
    _check_public_by_design(root, files_text, findings)
    _check_mcp_config(files_text, findings)

    # 5A.5 dependency existence / typosquat check (network, cached, best-effort)
    try:
        findings.extend(check_dependencies(root))
    except Exception as e:
        errors.append(f"Dependency check skipped: {e}")

    return findings, errors, file_count


CODE_WHY = {
    "eval_exec": "eval/exec on anything an attacker can influence is remote code "
                 "execution — they run their code on your server.",
    "command_injection": "Building shell commands from variables lets an attacker "
                         "smuggle in extra commands (`; rm -rf /`).",
    "xss_sink": "Injecting raw HTML from a variable lets attackers run JavaScript "
                "in your users' browsers — stealing sessions and data.",
    "sql_injection": "Concatenating variables into SQL lets an attacker rewrite "
                     "your query — the classic way databases get dumped.",
    "debug_mode": "Debug mode leaks stack traces, environment details, and in some "
                  "stacks (Flask/Werkzeug) exposes a live code-execution console.",
    "insecure_http": "Plain HTTP sends data unencrypted — anyone on the network "
                     "path can read or tamper with it.",
    "wildcard_cors": "A wildcard CORS origin lets any website in the world call "
                     "your API from a visitor's browser.",
}


def score_findings(findings):
    """5C — shared scoring. Start at 100, subtract per severity, floor 0."""
    penalties = {"critical": 40, "high": 20, "medium": 8, "low": 3, "info": 0}
    score = 100
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        counts[f["severity"]] += 1
        score -= penalties[f["severity"]]
    score = max(0, score)
    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 55:
        grade = "C"
    elif score >= 35:
        grade = "D"
    else:
        grade = "F"
    return score, grade, counts


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def clone_and_scan(repo_url, token=None):
    """
    Public entry point: shallow-clone `repo_url`, scan it statically, delete
    the clone, and return the scan-result dict (§5C shape).

    Also accepts a local directory path (used for the bundled demo_target and
    for tests) — in that case nothing is cloned or deleted.
    """
    errors = []
    is_local = os.path.isdir(repo_url)
    root = repo_url if is_local else _clone(repo_url, token=token)

    try:
        findings, scan_errors, file_count = scan_tree(root)
        errors.extend(scan_errors)
        if not is_local:
            _check_git_history(root, findings)
    finally:
        if not is_local:
            shutil.rmtree(root, onerror=_on_rm_error)  # clone -> read -> DELETE

    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["file"], f["line"]))
    score, grade, counts = score_findings(findings)
    return {
        "source": "repo",
        "target": repo_url,
        "score": score,
        "grade": grade,
        "findings": findings,
        "counts": counts,
        "files_scanned": file_count,
        "errors": errors,
    }
