"""
Quick smoke test for the deterministic scan engine (no network / no AI needed).
Run: python test_scan.py
Scans the bundled demo_target locally and asserts we get a dramatic grade F
with a variety of finding categories.
"""

import os

from repo_scanner import clone_and_scan

DEMO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "demo_target")


def main():
    r = clone_and_scan(DEMO)  # local dir path -> scanned in place, not cloned
    print(f"Target: {r['target']}")
    print(f"Score : {r['score']}/100  Grade: {r['grade']}")
    print(f"Counts: {r['counts']}")
    print(f"Files : {r['files_scanned']}")
    print("-" * 60)
    for f in r["findings"]:
        loc = f"{f['file']}:{f['line']}" if f["file"] else "-"
        print(f"[{f['severity']:>8}] {f['label']:<52} {loc}")
        # make sure secrets are masked, never printed in full
        assert "hunter2" not in f["detail"], "UNMASKED SECRET LEAKED!"
        assert "sk-demo0000000000000000000FAKE" not in f["detail"]

    cats = {f["category"] for f in r["findings"]}
    print("-" * 60)
    print("Categories found:", sorted(cats))

    assert r["grade"] == "F", f"expected F, got {r['grade']}"
    assert r["counts"]["critical"] >= 1
    assert any(f["id"] == "committed_env" for f in r["findings"]), "missed committed .env"
    assert any(f["id"] == "gitignore_missing_env" for f in r["findings"]), "missed gitignore"
    assert any(f["id"] == "supabase_no_rls" for f in r["findings"]), "missed supabase RLS nuance"
    assert any(f["id"] == "sql_injection" for f in r["findings"]), "missed SQL injection"
    assert any(f["id"] == "debug_mode" for f in r["findings"]), "missed debug mode"
    print("\n[PASS] All assertions passed - demo_target reliably grades F.")


if __name__ == "__main__":
    main()
