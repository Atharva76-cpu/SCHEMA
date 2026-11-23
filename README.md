# SchemaGuardian — Explainable Database Schema Release Gate

## What it is

SchemaGuardian is a static analysis tool for database DDL. It analyzes MySQL DDL scripts prior to execution, flagging structural vulnerabilities, missing constraints, indexing anomalies, and design anti-patterns. It functions as a verifiable, explainable schema release gate for Pull Requests.

## Install

```powershell
pip install -e .
```

## CLI Usage

### Baseline

```powershell
python -m schemaguardian baseline <file.sql> --output baseline.json [--policy <yaml>] [--now <timestamp>]
```

- Exit 0 on success, regardless of severity
- Exit 2 if audit is incomplete (failed unimplemented rules)
- Exit 2 if schema file not found or unreadable

### Audit

```powershell
python -m schemaguardian audit <file.sql>
```

- Exit 0 — gate passed
- Exit 1 — gate failed (findings meet fail_on threshold)
- Exit 2 — audit incomplete (rules failed)
- Exit 2 — schema file not found / malformed SQL / invalid policy / bad --now timestamp

### Audit with --baseline

```powershell
python -m schemaguardian audit <file.sql> --baseline baseline.json
```

- New findings not in baseline count toward the gate
- Baselined findings have `baselined: true` in JSON report
- Summary counts only include non-baselined findings
- Baselined findings still present in findings list
- Missing/malformed baseline exits 2

### Policy File Example (only registered rules enabled)

```yaml
version: "1.0"
dialect: mysql
fail_on: high
policy:
  rules:
    SG-001:
      enabled: true
      severity: high
    SG-002:
      enabled: true
      severity: critical
    SG-003:
      enabled: true
      severity: medium
    SG-004:
      enabled: true
      severity: high
# SG-005..SG-011 absent — enabling them fails closed
```

### Exit Codes

| Code | Meaning |
|------|---------|
| **0** | Gate passed |
| **1** | Gate failed |
| **2** | Audit incomplete |
| **2** | Error (file not found, malformed input, invalid policy) |

### Determinism and Fingerprint

- SHA-256 hashes from `rule_id`, `table`, `column`, `evidence`
- Case-normalized, survives reformatting
- Same input → identical output (with fixed `--now`)

### Limitations

- MySQL only (MVP)
- Static name-based heuristics only
- Not a migration tool replacement
- SG-005..SG-011 not implemented → enabling them fails closed
- No diff mode (rename = drop+add not applicable)

### What it does NOT claim

- Does not replace migration tools
- Does not detect runtime data compromise
- No competitor comparisons

## CLI Commands (compact)

| Command | Description |
|---------|-------------|
| `python -m schemaguardian audit <file.sql>` | Audit schema |
| `python -m schemaguardian audit <file.sql> --policy <yaml>` | With custom policy |
| `python -m schemaguardian audit <file.sql> --baseline <json>` | With baseline |
| `python -m schemaguardian baseline <file.sql> --output <json>` | Generate baseline |
| `python -m schemaguardian --help` | Show arguments |
'''