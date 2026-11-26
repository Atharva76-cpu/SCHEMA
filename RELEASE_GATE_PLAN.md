# SchemaGuardian — Production Schema Release Gate Architecture & Implementation Plan

> **System Blueprint & Technical Specification**  
> **Transforming Schema Analysis from a Static Linter into an Explainable, Policy-Driven CI/CD Release Gate**

---

## 1. Executive Vision & Market Positioning

### 1.1 The Problem with Existing Schema Tooling
Database migrations and schema definitions are among the highest-risk changes deployed in software engineering. When schemas are altered, existing tools generally fall into two extremes:
1. **Migration managers & declarative state diffing engines** (*Atlas, Bytebase, Skeema*): [UNVERIFIED] Focus on calculating state transitions and generating DDL, but focus primarily on migration mechanics rather than qualitative schema health, indexing safety, or relational design heuristics.
2. **SQL style/syntax linters** (*SQLFluff, Squawk*): [UNVERIFIED] Focus on formatting, syntax tokens, or isolated query rules, but lack a holistic relational graph model (e.g., cross-table foreign-key referential integrity, composite index leftmost-prefix coverage, or transaction-boundary risks).

### 1.2 The SchemaGuardian Defensible Angle
SchemaGuardian is repositioned as a **verifiable, explainable schema release gate for Pull Requests**:

```
┌────────────────────────────────────────────────────────────────────────┐
│                        SCHEMAGUARDIAN RELEASE GATE                     │
├───────────────────┬───────────────────┬────────────────────────────────┤
│    EXPLAINABLE    │     ADOPTABLE     │    VERIFIABLE & MEASURED       │
├───────────────────┼───────────────────┼────────────────────────────────┤
│ Every finding has │ Baseline/ratchet  │ [PLANNED] Docker EXPLAIN       │
│ theory, evidence  │ mode ignores past │ sandbox verification proofs.   │
│ & limitations.    │ technical debt;   │ [PLANNED] Measured precision   │
│ No black-box AI.  │ diff mode blocks  │ table on real-world schemas    │
│                   │ only regressions. │ (Sakila, Chinook, Northwind).  │
└───────────────────┴───────────────────┴────────────────────────────────┘
```

---

## 2. System Architecture & Core Invariants

### 2.1 The Single-Evaluator Principle
To prevent divergence between local development and CI pipelines, all consumers interact with one unified Python evaluation engine:

```
                         ┌─────────────────────────────┐
                         │    schemaguardian.yaml      │
                         │      (Policy as Code)       │
                         └──────────────┬──────────────┘
                                        │
                                        ▼
┌──────────────────┐             ┌──────────────┐             ┌──────────────────┐
│   CLI Runner     │             │ Core Engine  │             │ GitHub Action    │
│ (exit code 0/1)  │ ──────────> │   Evaluator  │ <────────── │ (PR Annotations, │
└──────────────────┘             │  (AST-based) │             │  SARIF Export)   │
                                 └──────┬───────┘             └──────────────────┘
┌──────────────────┐                    │                     ┌──────────────────┐
│  Streamlit Demo  │ ───────────────────┼───────────────────> │  FastAPI Server  │
│ (Thin Viewer)    │                    ▼                     │  (Audit History) │
└──────────────────┘             ┌──────────────┐             └──────────────────┘
                                 │ Reproducible │
                                 │ SARIF Report │
                                 └──────────────┘
```

### 2.2 Inviolable Engineering Invariants
1. **Zero Raw SQL Execution**: SchemaGuardian *never* executes user-provided DDL against live production databases. All parsing occurs via an AST adapter (SQLGlot).
2. **Deterministic Evaluation**: Given identical DDL and policy, the engine produces identical findings and fingerprints. Clock injection (`--now` / `now_utc`) ensures byte-identical reports in automated tests.
3. **Constrained AI Role**: Machine learning and LLMs are strictly optional, out-of-band explanatory aids. AI *never* generates, suppresses, or modifies rule findings.

---

## 3. Core Architectural Modules

### Module A: Policy as Code (`schemaguardian.yaml`) [Implemented]
Replaces ad-hoc runtime arguments with version-controlled policy files:

```yaml
version: "1.0"
dialect: mysql

# CI Gating Threshold: fail if any unsuppressed finding meets or exceeds this severity
# Evaluated AFTER rule severity overrides are applied. 'never' exits 0 but still prints all findings.
# Severity hierarchy: critical (0) > high (1) > medium (2) > low (3) > informational (4)
fail_on: high  # Options: critical, high, medium, low, never

policy:
  # Base rules configuration
  rules:
    SG-001: { severity: high, enabled: true }     # Missing Primary Key
    SG-002: { severity: critical, enabled: true } # Unresolved FK
    SG-003: { severity: medium, enabled: true }   # Unindexed FK (DDL level)
    SG-004: { severity: high, enabled: true }     # Sensitive Fields (OWASP)
    SG-005: { severity: low, enabled: false }     # Broad Text Types
    SG-006: { severity: informational, enabled: false }
    SG-007: { severity: medium, enabled: false }   # PK Capacity
    SG-008: { severity: informational, enabled: false } # Normalization Heuristics
    SG-009: { severity: critical, enabled: false } # FK Column Type/Collation Mismatch
    SG-010: { severity: medium, enabled: false }   # Redundant/Duplicate Indexes
    SG-011: { severity: high, enabled: false }     # Float/Double on Monetary Fields

  # Table exemptions
  exemptions:
    tables_without_pk: ["staging_*", "temp_*", "audit_log"]
    tables_without_timestamps: ["*_lookup", "spatial_ref_sys"]

  # Workload-aware capacity assumptions
  workload:
    default_growth_rate: "high"
    projected_row_volumes:
      orders: 5000000000       # 5 Billion (flags INT overflow)
      telemetry_events: 500000 # 500k
```

---

### Module B: Diff-Aware Mode & Breaking Change Detection [Cut]
A snapshot linter tells a team that a legacy schema is flawed; a **diff gate** tells them whether a specific pull request introduces regressions or breaking alterations:

#### 1. Input Specification
- Explicit file paths first: `--base <path_to_base.sql> --head <path_to_head.sql>`.
- In GitHub Actions: `git show origin/main:schema.sql > base.sql` produces the base file in one shell command.

#### 2. Diff Classifications
1. **Schema Regressions**: Any finding present in `Head` whose fingerprint was absent in `Base`.
2. **Breaking Changes**:
   - `DROPPED_TABLE`: Deletion of an existing table.
   - `DROPPED_COLUMN`: Deletion of an existing column.
   - `TYPE_NARROWED`: Reducing length or precision (e.g., `VARCHAR(255)` $\to$ `VARCHAR(50)`, `BIGINT` $\to$ `INT`).
   - `UNEXPECTED_NULLABILITY`: Altering an existing column from nullable to `NOT NULL` without an explicit default value.
   - `DROPPED_INDEX`: Dropping an index backing an active foreign key.

*Known Limitation: Declarative AST diffing without migration history treats an identifier rename as a DROP + ADD.*

---

### Module C: Stable Finding Fingerprints & Baseline Ratchet Mode [Implemented]

#### The Ratchet Pattern
Legacy codebases cannot adopt linters that immediately emit 500 fatal errors. SchemaGuardian implements a **ratchet baseline**:
1. Run `schemaguardian baseline <file.sql> --output baseline.json` on the legacy schema.
2. The baseline file stores stable fingerprints of existing technical debt.
3. Subsequent CI runs only trigger failure if **new** findings appear ($Fingerprint_{Head} \notin Baseline$), via `audit <file.sql> --baseline baseline.json`.

#### Fingerprint Hashing Specification
To survive non-semantic SQL reformatting, comment changes, and wording revisions:
$$\text{Fingerprint} = \text{SHA-256}(\text{canonical\_JSON}(\text{rule\_id}, \text{table}, \text{column}, \text{evidence}))$$

- **Input**: canonical JSON serialization of `rule_id`, `table`, `column`, and `evidence`.
- **Normalization**: `rule_id` uppercased, `table` lowercased, `column` lowercased, evidence keys and values deterministically ordered.
- **Excluded**: Line numbers, human-readable rationale/recommendations, rule version, or timestamps.

---

### Module D: Suppression Workflow with Accountability [Cut]
When a team intentionally chooses an architectural trade-off, they suppress it declaratively with non-negotiable metadata:

```yaml
# schemaguardian-suppressions.yaml
suppressions:
  - fingerprint: "a8f3b2c1d9e4..."
    rule_id: "SG-003"
    object: "orders.customer_id"
    reason: "Table is append-only staging; joins performed downstream in Snowflake."
    owner: "data-platform-team"
    created_at: "2026-11-23"
    expires_at: "2027-02-23" # Evaluated with clock; when expired, un-suppresses with a warning
```

*Expiry Evaluation: When `expires_at` is in the past relative to the evaluation clock (`--now` or UTC today), the suppression expires. The engine emits a warning and un-suppresses the finding, allowing it to count against the gate again if it meets `fail_on`.*

---

### Module E: Reproducibility Block [Implemented]
Every report (JSON and SARIF) includes an explicit reproducibility block:
```json
{
  "reproducibility_block": {
    "engine_version": "1.0.0",
    "ruleset_version": "2026.11",
    "dialect": "mysql",
    "input_sha256": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
    "policy_sha256": "8f31b2...c1",
    "timestamp_utc": "2026-11-23T12:00:00Z",
    "signing_status": "unsigned (cryptographic signing planned for future release)"
  }
}
```

---

### Module F: CI Gating & SARIF 2.1.0 Export [Planned/Cut]
* **CLI Exit Codes**:
  - `0`: Clean schema or all unsuppressed findings strictly below `fail_on` threshold.
  - `1`: One or more unsuppressed findings equal or exceed `fail_on` threshold (gate fail closed).
  - `2`: Audit incomplete (one or more rules failed closed), syntax parsing error, missing files, or invalid configuration.
* **SARIF Integration**: Generates standard `SARIF 2.1.0` files consumed natively by GitHub Code Scanning, highlighting offending columns directly in the pull request diff view.

---

## 4. Curated Rule Catalog (Target 11 Rules)

| Rule ID | Name | Category | Default Severity | Status | Production Verification & Edge-Case Logic |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **SG-001** | Missing Primary Key | Structural | High | Implemented | Table has no declared PK or unique non-null candidate key. |
| **SG-002** | Unresolved Foreign Key Reference | Integrity | Critical | Implemented | Referenced table or column missing from schema; column count mismatch. |
| **SG-003** | Unindexed Foreign Key | Performance | Medium | Implemented | Foreign key columns lack covering index prefix. Explicitly notes MySQL InnoDB auto-index runtime behavior. |
| **SG-004** | Sensitive Column Scanner | Privacy | High | Implemented | Token-aware matching for passwords/tokens, SSNs, credit cards, PII. Filters false positives (e.g., `email_template`). |
| **SG-005** | Broad Text on Controlled Domain | Design | Low | Cut | Unconstrained `TEXT`/wide `VARCHAR` on status/role columns (recommends ENUM/CHECK). |
| **SG-006** | Missing Audit Timestamps | Design | Info | Cut | Table missing `created_at` or `updated_at` conventions. |
| **SG-007** | Primary Key Capacity Advisory | Scalability | Medium | Cut | Auto-increment integer type compared to projected row volume (detects INT overflow). |
| **SG-008** | Normalization Smells | Modeling | Info | Cut | Repeating numbered groups (`phone_1`, `phone_2`) and embedded entity state. |
| **SG-009** | FK Column Type/Collation Mismatch | Integrity | Critical | Cut | Enforces MySQL rules: integers must match size & signedness; strings must match table/column charset & collation. |
| **SG-010** | Redundant / Duplicate Index | Performance | Medium | Cut | Plain non-unique B-tree index is a leftmost prefix of another index. Excludes UNIQUE, PK/FK, and FULLTEXT. |
| **SG-011** | Float/Double on Monetary Columns | Design | High | Cut | Configurable name tokens (`price`, `amount`, `salary`, `balance`) declared as `FLOAT`/`DOUBLE`. |

---

## 5. Empirical Benchmark & Real-Schema Evaluation

1. **Benchmark Corpus**: `Sakila`, `Chinook`, `Northwind` public schemas.
2. **Measurement**:
   - Manually label all findings as True Positive or False Positive.
   - Publish per-rule TP/FP counts in `BENCHMARK.md`.
   - Manually tune heuristics or demote noisy rules based on findings.

---

## 6. Execution Roadmap

```mermaid
flowchart LR
    S1["Step 1: Finish SG-004 & Primitives<br/>(Fingerprints & 'critical' severity) ✅"] --> S2["Step 2: Policy as Code<br/>(schemaguardian.yaml loader)"]
    S2 --> S3["Step 3: CLI Release Gate<br/>(Exit codes 0/1/2, terminal summary)"]
    S3 --> S4["Step 4: Suppressions with Expiry<br/>(schemaguardian-suppressions.yaml)"]
    S4 --> S5["Step 5: SARIF 2.1.0 & Baseline Ratchet<br/>(GitHub Code Scanning export)"]
```
