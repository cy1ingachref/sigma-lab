#!/usr/bin/env python3
"""Green-check test: every rule MUST fire on attack.jsonl and stay silent on baseline.jsonl."""
import sys, os, glob, subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
RULES = os.path.join(ROOT, "rules", "*.yml")
BASE = os.path.join(ROOT, "logs", "baseline.jsonl")
ATK = os.path.join(ROOT, "logs", "attack.jsonl")
EVAL = os.path.join(ROOT, "scripts", "evaluate.py")

# import the evaluator directly for precise assertions
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import evaluate as ev

rules = sorted(glob.glob(RULES))
fails = 0
for rp in rules:
    det = ev.load_rule(rp)
    name = os.path.basename(rp)
    base_hits = sum(1 for l in open(BASE) if ev.eval_condition(det, __import__("json").loads(l)))
    atk_hits = sum(1 for l in open(ATK) if ev.eval_condition(det, __import__("json").loads(l)))
    ok = (base_hits == 0) and (atk_hits >= 1)
    status = "PASS" if ok else "FAIL"
    if not ok:
        fails += 1
    print(f"[{status}] {name:<42} baseline={base_hits} attack={atk_hits} (want 0 / >=1)")
    # also print what each attack event matched, for the walkthrough
    if atk_hits:
        for l in open(ATK):
            e = __import__("json").loads(l)
            if ev.eval_condition(det, e):
                print(f"        -> matched: {e}")

print(f"\n{'ALL GREEN ✓' if fails == 0 else str(fails) + ' RULE(S) FAILED'}")
sys.exit(1 if fails else 0)
