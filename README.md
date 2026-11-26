# SchemaGuardian — Explainable Database Schema Release Gate

## What it is

SchemaGuardian is a static analysis tool for database DDL. It analyzes MySQL DDL scripts prior to execution, flagging structural vulnerabilities, missing constraints, indexing anomalies, and design anti-patterns. It functions as a verifiable, explainable schema release gate for Pull Requests and includes an interactive web UI.

## Install

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e .
```

## Start the Web Application

1. Activate your virtual environment (or use `.venv\Scripts\python.exe` directly):
   ```powershell
   .venv\Scripts\python.exe -m streamlit run app.py
   ```
2. Open the local URL printed in the terminal (by default `http://localhost:8501`).
3. In the web UI:
   - Paste MySQL DDL in **01 / SQL INPUT** (`Paste SQL`), upload a `.sql` file (`Upload .sql file`), or click **Load Good Schema** / **Load Problematic**.
   - Choose a policy in **02 / CONFIGURATION** (`Built-in default`, `schemaguardian.yaml`, or upload a custom `.yaml`) and optionally upload a `baseline.json`.
   - Click **Run audit ↗** to inspect the release gate decision (`PASSED` / `FAILED` / `AUDIT INCOMPLETE`), summary metrics, active/baselined findings, and download JSON reports or baselines.
   - Use **Dark mode / Light mode** in the top bar to switch themes.

### Sample Schemas (`samples/`)

| File | Description |
|------|-------------|
| `samples/good_warehouse.sql` | Clean schema with explicit PKs, valid indexed FKs, and no PII (0 findings) |
| `samples/good_saas_billing.sql` | Clean relational schema with `password_hash` and `email_address` |
| `samples/good_schema.sql` | Reference valid MySQL schema |
| `samples/bad_moderate.sql` | Moderate issues: missing PK (`SG-001`), unindexed FK (`SG-003`), PII (`SG-004`) |
| `samples/bad_severe.sql` | Severe issues: unresolved/mismatched FKs (`SG-002`), missing PKs, plaintext secrets |
| `samples/problematic_schema.sql` | Broad fixture exercising implemented rules |

## CLI Usage

### Audit

```powershell
python -m schemaguardian audit <file.sql>
```

- Exit `0` — gate passed
- Exit `1` — gate failed (findings meet `fail_on` threshold)
- Exit `2` — audit incomplete (rules failed), schema file not found, malformed SQL, invalid policy, or invalid `--now` timestamp

### Baseline

```powershell
python -m schemaguardian baseline <file.sql> --output baseline.json [--policy <yaml>] [--now <timestamp>]
```

- Exit `0` on success, regardless of severity
- Exit `2` if audit is incomplete (failed unimplemented rules) or schema file is missing/unreadable

### Audit with `--baseline`

```powershell
python -m schemaguardian audit <file.sql> --baseline baseline.json
```

- New findings not in baseline count toward the gate
- Baselined findings have `baselined: true` in JSON report
- Summary counts only include non-baselined findings
- Baselined findings remain visible in the `findings` list
- Missing or malformed baseline exits `2`

## Policy File Example

Only registered rules (`SG-001`–`SG-004`) can be enabled; enabling unimplemented rules (`SG-005`–`SG-011`) fails closed with exit code `2`.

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
```

## Exit Codes

| Code | Meaning |
|------|---------|
| **0** | Gate passed |
| **1** | Gate failed |
| **2** | Audit incomplete or error (file not found, malformed input, invalid policy) |

## Determinism and Fingerprint

- SHA-256 hashes computed from `rule_id`, `table`, `column`, and `evidence`
- Case-normalized and survives non-semantic SQL reformatting
- Identical input and policy produce identical output (with fixed `--now`)

## Limitations

- MySQL only (MVP)
- Static name-based heuristics only
- Not a migration tool replacement
- `SG-005`–`SG-011` not implemented (enabling them fails closed)
- No diff mode

## CLI Commands Reference

| Command | Description |
|---------|-------------|
| `python -m schemaguardian audit <file.sql>` | Audit schema |
| `python -m schemaguardian audit <file.sql> --policy <yaml>` | Audit with custom policy |
| `python -m schemaguardian audit <file.sql> --baseline <json>` | Audit with baseline ratchet |
| `python -m schemaguardian baseline <file.sql> --output <json>` | Generate baseline |
| `python -m schemaguardian --help` | Show CLI arguments |

## Testing

```powershell
.venv\Scripts\python.exe -m pytest -v
```
