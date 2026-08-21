# sigma-lab

A tiny, dependency-light **Sigma detection lab**. Four real Sigma-style rules,
two synthesized Windows log datasets (clean baseline + planted attack), and a
test harness that *proves* each rule fires on the attack and stays silent on
the baseline.

> Built to be verifiable, not just demonstrative. Run the test and watch it go
> green.

## Rules

| Rule | Technique | Sigma tag |
|------|-----------|-----------|
| `lateral_movement_psexec.yml` | PsExec service creation (7045) | `attack.t1021.002` |
| `suspicious_powershell.yml` | IEX / download cradles (4104) | `attack.t1059.001` |
| `anomalous_dns.yml` | DNS tunneling + `.onion` (Sysmon 22) | `attack.t1071.004` |
| `credential_dumping_lsass.yml` | LSASS `0x1fffff` open (Sysmon 10) | `attack.t1003.001` |

## Run it

```bash
python tests/test_rules.py
```

Expected output: every rule `PASS` with `baseline=0 attack>=1`, ending in
`ALL GREEN ✓`.

The evaluator (`scripts/evaluate.py`) supports the Sigma subset used here:
`==`, `contains`, `endswith`, `re`, lists under `contains`, and
`condition: a or b` / `a and b`. **No third-party dependencies** — pure Python
stdlib, so it runs anywhere CI has Python 3.8+.

## How it's verifiable

- `logs/baseline.jsonl` — ordinary admin noise (no attack indicators).
- `logs/attack.jsonl` — the same noise PLUS one planted event per rule.
- The harness asserts: **0 matches on baseline**, **≥1 match on attack**.
  A rule that false-positives on baseline, or misses its own attack, fails CI.

So the proof is in the test, not in the prose.

## Layout

```
rules/   *.yml   Sigma rules
logs/    *.jsonl baseline + attack datasets
scripts/ evaluate.py  dependency-free matcher
tests/   test_rules.py  green-check harness
```
