#!/usr/bin/env python3
"""Green-check test: every rule MUST fire on attack.jsonl and stay silent on baseline.jsonl.

Also checks per-branch coverage: for rules with multiple OR selections,
each branch MUST fire on at least one event. This catches "silent dead weight"
branches that pass the aggregate test only because a sibling branch fires.
"""
import sys, os, glob, json

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
RULES = os.path.join(ROOT, "rules", "*.yml")
BASE = os.path.join(ROOT, "logs", "baseline.jsonl")
ATK = os.path.join(ROOT, "logs", "attack.jsonl")

sys.path.insert(0, os.path.join(ROOT, "scripts"))
import evaluate as ev


def _branch_names(detection):
    """Return the selection names (excluding __condition__) for a rule."""
    return [k for k in detection if k != "__condition__"]


rules = sorted(glob.glob(RULES))
fails = 0
for rp in rules:
    det = ev.load_rule(rp)
    name = os.path.basename(rp)
    base_hits = sum(1 for l in open(BASE) if ev.eval_condition(det, json.loads(l)))
    atk_hits = sum(1 for l in open(ATK) if ev.eval_condition(det, json.loads(l)))
    ok = (base_hits == 0) and (atk_hits >= 1)
    status = "PASS" if ok else "FAIL"
    if not ok:
        fails += 1
    print(f"[{status}] {name:<42} baseline={base_hits} attack={atk_hits} (want 0 / >=1)")
    # also print what each attack event matched, for the walkthrough
    if atk_hits:
        for l in open(ATK):
            e = json.loads(l)
            if ev.eval_condition(det, e):
                print(f"        -> matched: {e}")

    # Per-branch coverage: each selection in an OR condition must fire.
    branches = _branch_names(det)
    if len(branches) > 1:
        for branch in branches:
            branch_hits = sum(
                1 for l in open(ATK)
                if ev.match_event(det.get(branch, {}), json.loads(l))
            )
            branch_ok = branch_hits >= 1
            branch_status = "OK " if branch_ok else "DEAD"
            if not branch_ok:
                fails += 1
                status = "FAIL"
            print(f"        [{branch_status}] branch '{branch}' fires on {branch_hits} attack event(s)")

print(f"\n{'ALL GREEN ✓' if fails == 0 else str(fails) + ' CHECK(S) FAILED'}")
sys.exit(1 if fails else 0)
