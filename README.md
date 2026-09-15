# sigma-lab — Sigma Detection Lab

A tiny, dependency-free Sigma detection lab. Four real Sigma-style rules, two synthesized Windows log datasets (clean baseline + planted attack), and a test harness that proves each rule fires on the attack and stays silent on the baseline.

> Built to be verifiable, not just demonstrative. Run the tests and watch them
> go green. The harness checks **per-branch coverage**: every selection in an OR
> rule must fire on its own attack event, so a dead branch can never hide
> behind a sibling.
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

Expected output: every rule `PASS` with `baseline=0 attack>=1`, ending in `ALL GREEN ✓`.

## How it's verifiable

- `logs/baseline.jsonl` — ordinary admin noise (no attack indicators)
- `logs/attack.jsonl` — the same noise PLUS one planted event per rule
- The harness asserts: **0 matches on baseline**, **≥1 match on attack**, and
  **every OR selection fires on at least one attack event** (per-branch coverage).
  A dead selection that never fires is caught, not hidden by a sibling branch.

## Requirements

- Python 3.8+
- No external dependencies (pure stdlib)

## License

MIT
