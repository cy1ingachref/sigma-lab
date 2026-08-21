#!/usr/bin/env python3
"""Minimal, dependency-free Sigma rule evaluator.

Supports the subset of Sigma used by this lab:
  - detection with named selections (block or inline)
  - field operators: == (equals), contains, endswith, re (regex)
  - condition: <name> | <a> or <b> | <a> and <b>
Field names are matched case-insensitively; string values match
case-insensitively (Sigma default).

Usage:
  python scripts/evaluate.py rules/*.yml logs/*.jsonl
Prints: rule -> matching event count per log file.
"""
import re
import sys
import json
import glob
import os

OPERATORS = {"==": "eq", "contains": "contains", "endswith": "endswith", "re": "re"}


def _indent(line):
    return len(line) - len(line.lstrip(" "))


def load_rule(path):
    """Parse a Sigma rule with PyYAML (standard YAML), then extract the
    detection selections into the normalized {name: {field: (op, value)}} form."""
    import yaml

    doc = yaml.safe_load(open(path, encoding="utf-8"))
    detection = {}
    raw = doc.get("detection", {})
    for name, block in raw.items():
        if name == "condition":
            detection["__condition__"] = block
            continue
        if not isinstance(block, dict):
            continue
        sel = {}
        for raw_field, spec in block.items():
            # Sigma modifier syntax: 'Field|contains' / 'Field|re' etc.
            field = str(raw_field).split("|")[0].lower()
            op = "=="
            if "|" in str(raw_field):
                op = str(raw_field).split("|")[1]
            value = spec
            if isinstance(spec, dict) and all(
                k in ("equals", "contains", "endswith", "re") for k in spec
            ):
                # one-of-modifier form: {contains: [...]}
                op = next(iter(spec))
                value = spec[op]
            sel[field] = (OPERATORS.get(op, "eq"), value)
        detection[name] = sel
    return detection


def split_top(s):
    out, depth, buf = [], 0, ""
    for ch in s:
        if ch == "'":
            buf += ch
        elif ch == "," and depth == 0:
            out.append(buf)
            buf = ""
        else:
            buf += ch
    if buf.strip():
        out.append(buf)
    return out


def strip_quotes(v):
    v = v.strip()
    if v and v[0] == "'" and v[-1] == "'":
        return v[1:-1]
    return v


def match_event(selection, event):
    # case-insensitive view of the event keys
    ev = {k.lower(): v for k, v in event.items()}
    for field, (op, expected) in selection.items():
        actual = ev.get(field)
        if actual is None:
            return False
        actual = str(actual)
        # expected may be a scalar or a list (Sigma 'contains: [a, b]')
        candidates = expected if isinstance(expected, list) else [expected]
        hit = False
        for cand in candidates:
            cand = str(cand)
            if op == "eq":
                hit = actual.lower() == cand.lower()
            elif op == "contains":
                hit = cand.lower() in actual.lower()
            elif op == "endswith":
                hit = actual.lower().endswith(cand.lower())
            elif op == "re":
                hit = bool(re.search(cand, actual, re.IGNORECASE))
            if hit:
                break
        if not hit:
            return False
    return True


def eval_condition(detection, event):
    cond = detection.get("__condition__", "")
    if not cond:
        return False
    sel = lambda n: detection.get(n, {})
    m = re.match(r"(\w+)\s+(or|and)\s+(\w+)", cond)
    if m:
        a, op, b = m.group(1), m.group(2), m.group(3)
        ra, rb = match_event(sel(a), event), match_event(sel(b), event)
        return ra or rb if op == "or" else ra and rb
    name = re.match(r"(\w+)", cond).group(1)
    return match_event(sel(name), event)


def count_matches(rule_path, log_path):
    det = load_rule(rule_path)
    return sum(
        1
        for line in open(log_path, encoding="utf-8")
        if line.strip() and eval_condition(det, json.loads(line))
    )


def main():
    rule_paths = sorted(glob.glob(sys.argv[1]))
    log_paths = sorted(glob.glob(sys.argv[2]))
    print(f"{'RULE':<42}" + "".join(f"{os.path.basename(l):<18}" for l in log_paths))
    for rp in rule_paths:
        row = f"{os.path.basename(rp):<42}"
        for lp in log_paths:
            row += f"{count_matches(rp, lp):<18}"
        print(row)
    return 0


if __name__ == "__main__":
    sys.exit(main())
