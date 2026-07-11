"""
deps_check.py — hallucinated / typosquatted dependency detection (§5A.5).

AI coding tools invent plausible-but-fake package names surprisingly often;
attackers register those names with malware ("slopsquatting"). We parse
requirements.txt / package.json and ask the public registries whether each
package actually exists. Results are cached; every lookup is wrapped so a
registry hiccup can never break the scan.
"""

import json
import os
import re
import time

import requests

# Cache registry answers for the process lifetime: name -> bool (exists)
_pypi_cache = {}
_npm_cache = {}

# Very popular packages used for the edit-distance-1 typo check.
POPULAR_PYPI = [
    "requests", "numpy", "pandas", "flask", "django", "pytest", "scipy",
    "matplotlib", "sqlalchemy", "boto3", "pillow", "cryptography", "openai",
    "fastapi", "pydantic", "httpx", "beautifulsoup4", "selenium", "celery",
]
POPULAR_NPM = [
    "react", "express", "lodash", "axios", "next", "vue", "typescript",
    "webpack", "eslint", "jest", "mongoose", "dotenv", "cors", "chalk",
    "moment", "socket.io", "prisma", "tailwindcss", "vite", "svelte",
]

REQUEST_HEADERS = {"User-Agent": "Cordon-Security-Scanner (hackathon project; existence check only)"}


def _finding(fid, label, severity, file, line, detail, why):
    return {
        "category": "dependency", "id": fid, "label": label, "severity": severity,
        "file": file, "line": line, "detail": detail, "why": why, "fixable": True,
    }


def _exists_on_pypi(name):
    key = name.lower()
    if key not in _pypi_cache:
        r = requests.get(f"https://pypi.org/pypi/{name}/json",
                         headers=REQUEST_HEADERS, timeout=8)
        _pypi_cache[key] = (r.status_code == 200)
        time.sleep(0.05)  # be polite to the registry
    return _pypi_cache[key]


def _exists_on_npm(name):
    key = name.lower()
    if key not in _npm_cache:
        r = requests.get(f"https://registry.npmjs.org/{name}",
                         headers=REQUEST_HEADERS, timeout=8)
        _npm_cache[key] = (r.status_code == 200)
        time.sleep(0.05)
    return _npm_cache[key]


def _edit_distance_1(a, b):
    """True if strings a and b differ by exactly one edit (insert/delete/swap)."""
    if a == b:
        return False
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False
    if la == lb:  # one substitution
        return sum(1 for x, y in zip(a, b) if x != y) == 1
    if la > lb:
        a, b, la, lb = b, a, lb, la
    # a is shorter by 1: check one insertion
    i = j = diffs = 0
    while i < la and j < lb:
        if a[i] != b[j]:
            diffs += 1
            if diffs > 1:
                return False
            j += 1
        else:
            i += 1
            j += 1
    return True


def _typo_target(name, popular):
    for pop in popular:
        if _edit_distance_1(name.lower(), pop):
            return pop
    return None


def _parse_requirements(path):
    """Yield (package_name, line_no) from a requirements.txt."""
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line_no, raw in enumerate(f, 1):
            line = raw.strip()
            if not line or line.startswith(("#", "-")):
                continue
            # strip extras/version specifiers/comments: "pkg[x]>=1.0  # note"
            name = re.split(r"[\[<>=!~; #]", line, 1)[0].strip()
            if name:
                yield name, line_no


def _parse_package_json(path):
    """Yield (package_name, 0) from dependencies + devDependencies."""
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        data = json.load(f)
    for section in ("dependencies", "devDependencies"):
        for name in (data.get(section) or {}):
            yield name, 0


def check_dependencies(root, max_lookups=40):
    """
    Scan every requirements.txt / package.json in the tree (skipping vendored
    dirs) and flag packages that don't exist on their registry, plus likely
    typos of very popular packages. Bounded to `max_lookups` network calls.
    """
    findings = []
    lookups = 0

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in
                       {".git", "node_modules", ".venv", "venv", "vendor", "__pycache__"}]
        for fname in filenames:
            if fname not in ("requirements.txt", "package.json"):
                continue
            rel = os.path.relpath(os.path.join(dirpath, fname), root).replace("\\", "/")
            is_pypi = fname == "requirements.txt"
            parser = _parse_requirements if is_pypi else _parse_package_json
            checker = _exists_on_pypi if is_pypi else _exists_on_npm
            popular = POPULAR_PYPI if is_pypi else POPULAR_NPM
            registry = "PyPI" if is_pypi else "npm"

            try:
                deps = list(parser(os.path.join(dirpath, fname)))
            except Exception:
                continue  # malformed file — skip, never crash the scan

            for name, line_no in deps:
                if lookups >= max_lookups:
                    return findings
                try:
                    lookups += 1
                    exists = checker(name)
                except requests.RequestException:
                    continue  # registry hiccup — skip this one

                if not exists:
                    typo_of = _typo_target(name, popular)
                    hint = f" (did you mean `{typo_of}`?)" if typo_of else ""
                    findings.append(_finding(
                        "hallucinated_dependency",
                        f"Dependency `{name}` does not exist on {registry}",
                        "high", rel, line_no,
                        detail=f"`{name}` returned 404 from the {registry} registry{hint}.",
                        why="AI tools invent plausible-but-fake package names, and "
                            "attackers register those exact names with malware "
                            "(\"slopsquatting\"). Installing this could execute "
                            "attacker code on your machine.",
                    ))
                else:
                    typo_of = _typo_target(name, popular)
                    if typo_of:
                        findings.append(_finding(
                            "possible_typosquat",
                            f"Dependency `{name}` looks like a typo of `{typo_of}`",
                            "medium", rel, line_no,
                            detail=f"`{name}` exists on {registry} but is one edit away "
                                   f"from the very popular `{typo_of}`.",
                            why="Typosquatted packages mimic popular ones and often "
                                "carry malicious install scripts. Double-check this is "
                                "the package you meant.",
                        ))
    return findings
