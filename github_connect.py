"""
github_connect.py — private-repo reads + the Fix-All pull request (§Tier 2).

The centerpiece automation beat: turn machine-applicable fixes into ONE real
pull request. Guardrails (non-negotiable, §8):
  * The PR is a PROPOSAL. We open it on a new branch; a human reviews & merges.
  * We NEVER auto-merge, NEVER mutate live infra, NEVER auto-rotate keys.
  * The token comes from the user (env var or form field), never hardcoded.

Only a safe subset of findings is auto-applied to files (adding `.env` to
.gitignore, removing a committed `.env`, correcting a typosquatted dep name).
Everything else is documented in the PR body as a manual to-do so we never
blindly rewrite application logic.
"""

import base64
import re
import time
from urllib.parse import urlparse

try:
    from github import Github, GithubException, InputGitTreeElement
except Exception:
    Github = None

from ai import fix_all


def parse_repo_slug(repo_url):
    """Extract 'owner/name' from a GitHub URL or an 'owner/name' string."""
    repo_url = repo_url.strip().removesuffix(".git")
    if re.fullmatch(r"[^/\s]+/[^/\s]+", repo_url):
        return repo_url
    path = urlparse(repo_url).path.strip("/")
    parts = path.split("/")
    if len(parts) >= 2:
        return f"{parts[0]}/{parts[1]}"
    raise ValueError(f"Could not parse a GitHub owner/repo from: {repo_url}")


# Findings we know how to apply to files safely and deterministically.
AUTO_APPLY_IDS = {"gitignore_missing_env", "missing_gitignore", "committed_env",
                  "hallucinated_dependency", "possible_typosquat"}


def _apply_gitignore_env(files):
    gi = files.get(".gitignore", "")
    lines = gi.splitlines()
    if not any(l.strip() == ".env" for l in lines):
        gi = (gi.rstrip() + "\n" if gi else "") + ".env\n"
        files[".gitignore"] = gi
        return "Added `.env` to `.gitignore`."
    return None


def _apply_fix_to_files(finding, files, deletions):
    """
    Mutate the in-memory `files` dict / `deletions` set for one finding.
    Returns a human-readable note, or None if nothing was applied.
    """
    fid = finding["id"]
    if fid in ("gitignore_missing_env", "missing_gitignore"):
        return _apply_gitignore_env(files)
    if fid == "committed_env":
        target = finding.get("file", ".env")
        deletions.add(target)
        _apply_gitignore_env(files)
        return f"Removed committed `{target}` and ensured `.env` is git-ignored. " \
               "(Rotate those keys — deletion does not revoke them.)"
    if fid in ("hallucinated_dependency", "possible_typosquat"):
        # Only fix when we have a concrete suggestion "did you mean `X`?".
        m = re.search(r"did you mean `([^`]+)`", finding.get("detail", ""))
        path = finding.get("file")
        if m and path and path in files:
            bad = finding["label"].split("`")[1] if "`" in finding["label"] else None
            good = m.group(1)
            if bad:
                files[path] = files[path].replace(bad, good)
                return f"Corrected dependency `{bad}` → `{good}` in `{path}`."
    return None


def open_fix_all_pr(repo_url, findings, token):
    """
    Create a branch, apply the safe subset of fixes, commit, and open ONE PR.
    Returns {"url", "applied", "manual", "branch"}. Raises on hard failures.
    """
    if Github is None:
        raise RuntimeError("PyGithub is not installed — run `pip install PyGithub`.")
    if not token:
        raise RuntimeError("A GitHub token with `repo` scope is required to open a PR.")

    slug = parse_repo_slug(repo_url)
    gh = Github(token)
    repo = gh.get_repo(slug)
    default_branch = repo.default_branch
    base_ref = repo.get_branch(default_branch)
    base_sha = base_ref.commit.sha

    branch = f"cordon/fix-all-{int(time.time())}"
    repo.create_git_ref(ref=f"refs/heads/{branch}", sha=base_sha)

    # Load only the files we might touch.
    files = {}
    for path in (".gitignore",):
        try:
            c = repo.get_contents(path, ref=default_branch)
            files[path] = base64.b64decode(c.content).decode("utf-8", "ignore")
        except GithubException:
            files[path] = ""
    # Pull any dependency-manifest files referenced by findings.
    for f in findings:
        p = f.get("file")
        if p and (p.endswith("requirements.txt") or p.endswith("package.json")) and p not in files:
            try:
                c = repo.get_contents(p, ref=default_branch)
                files[p] = base64.b64decode(c.content).decode("utf-8", "ignore")
            except GithubException:
                pass

    applied, manual = [], []
    deletions = set()
    for f in findings:
        if f["id"] in AUTO_APPLY_IDS:
            note = _apply_fix_to_files(f, files, deletions)
            if note:
                applied.append(note)
                continue
        manual.append(f)

    if not applied:
        # Nothing machine-applicable — still open a documentation-only PR so the
        # human gets the full remediation checklist in one place.
        applied.append("No files were auto-modified; see the checklist below for manual fixes.")

    # Build the new tree.
    base_tree = repo.get_git_tree(base_sha)
    elements = []
    for path, content in files.items():
        if path in deletions:
            continue
        blob = repo.create_git_blob(content, "utf-8")
        elements.append(InputGitTreeElement(path=path, mode="100644", type="blob", sha=blob.sha))
    for path in deletions:
        # sha=None on an existing path deletes it in the new tree.
        elements.append(InputGitTreeElement(path=path, mode="100644", type="blob", sha=None))

    if elements:
        new_tree = repo.create_git_tree(elements, base_tree)
        parent = repo.get_git_commit(base_sha)
        commit = repo.create_git_commit(
            "Cordon: apply automated security fixes (proposal)", new_tree, [parent])
        repo.get_git_ref(f"heads/{branch}").edit(sha=commit.sha)

    body = _build_pr_body(findings, applied, manual)
    pr = repo.create_pull(
        title="🛡️ Cordon: automated security fixes (proposal — review before merge)",
        body=body, head=branch, base=default_branch)

    return {"url": pr.html_url, "applied": applied, "manual": manual, "branch": branch}


def _build_pr_body(findings, applied, manual):
    parts = [
        "This pull request was opened automatically by **Cordon**, a security "
        "scanner for AI-built apps. **It is a proposal — review every change "
        "before merging.** Cordon never auto-merges and never rotates keys.\n",
        "### ✅ Applied automatically\n",
    ]
    parts += [f"- {a}" for a in applied]
    if manual:
        parts.append("\n### 📋 Needs your review (not auto-applied)\n")
        for f in manual:
            loc = f" (`{f['file']}`" + (f":{f['line']}" if f.get("line") else "") + ")" if f.get("file") else ""
            parts.append(f"- **{f['label']}** — {f['severity']}{loc}")
    parts.append("\n---\n")
    parts.append(fix_all(findings))
    return "\n".join(parts)
