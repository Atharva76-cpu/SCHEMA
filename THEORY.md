# SchemaGuardian AI — Theory & Conceptual Foundations

> **Comprehensive Reference Guide on Relational Database Theory, Indexing Mechanics, Data Modeling, Security, and Automated Schema Auditing**  
> *Prepared for developers, students, researchers, and database engineers.*

---

## Table of Contents

1. [Executive Summary & Purpose](#1-executive-summary--purpose)
2. [Relational Database Theory Foundations](#2-relational-database-theory-foundations)
   - [2.1 Codd's Relational Model & Fundamental Constraints](#21-codds-relational-model--fundamental-constraints)
   - [2.2 Entity Integrity: Primary Keys (Single, Surrogate, Composite)](#22-entity-integrity-primary-keys-single-surrogate-composite)
   - [2.3 Referential Integrity: Foreign Keys & Relational Consistency](#23-referential-integrity-foreign-keys--relational-consistency)
   - [2.4 Normalization Theory & Design Smells](#24-normalization-theory--design-smells)
3. [Physical Storage & Indexing Mechanics](#3-physical-storage--indexing-mechanics)
   - [3.1 B-Tree Index Architecture & Search Complexity](#31-b-tree-index-architecture--search-complexity)
   - [3.2 The Left-Prefix Rule for Composite Indexes](#32-the-left-prefix-rule-for-composite-indexes)
   - [3.3 Why Foreign Keys Need Index Coverage](#33-why-foreign-keys-need-index-coverage)
   - [3.4 MySQL InnoDB Dialect Nuances: Automatic vs Declared Indexes](#34-mysql-innodb-dialect-nuances-automatic-vs-declared-indexes)
4. [Data Typing, Domain Constraints & Capacity Planning](#4-data-typing-domain-constraints--capacity-planning)
   - [4.1 Discrete vs Continuous Types & Controlled Domains](#41-discrete-vs-continuous-types--controlled-domains)
   - [4.2 Numeric Boundaries and Integer Overflow](#42-numeric-boundaries-and-integer-overflow)
   - [4.3 Primary Key Architecture: INT vs BIGINT vs UUID](#43-primary-key-architecture-int-vs-bigint-vs-uuid)
5. [Security, Privacy, and Defense-in-Depth](#5-security-privacy-and-defense-in-depth)
   - [5.1 Personally Identifiable Information (PII) & Compliance](#51-personally-identifiable-information-pii--compliance)
   - [5.2 OWASP Guidelines on Authentication Secrets](#52-owasp-guidelines-on-authentication-secrets)
   - [5.3 What DDL Reveals vs What DDL Cannot Prove](#53-what-ddl-reveals-vs-what-ddl-cannot-prove)
6. [Operational Engineering & Audit Trails](#6-operational-engineering--audit-trails)
   - [6.1 Entity Lifecycle Tracking (`created_at` / `updated_at`)](#61-entity-lifecycle-tracking-created_at--updated_at)
   - [6.2 Append-Only Logs vs Mutable Relational Entities](#62-append-only-logs-vs-mutable-relational-entities)
7. [Workload Taxonomy: OLTP vs OLAP vs Document Paradigms](#7-workload-taxonomy-oltp-vs-olap-vs-document-paradigms)
   - [7.1 Online Transaction Processing (OLTP) Characteristics](#71-online-transaction-processing-oltp-characteristics)
   - [7.2 Online Analytical Processing (OLAP) & Denormalization](#72-online-analytical-processing-olap--denormalization)
   - [7.3 Relational vs NoSQL / Document Store Trade-offs](#73-relational-vs-nosql--document-store-trade-offs)
8. [Automated Schema Auditing Architecture](#8-automated-schema-auditing-architecture)
   - [8.1 Why AST-Based Parsing Outperforms Regex & Black-Box LLMs](#81-why-ast-based-parsing-outperforms-regex--black-box-llms)
   - [8.2 The Explainability Contract: Fact vs Heuristic vs Unverifiable](#82-the-explainability-contract-fact-vs-heuristic-vs-unverifiable)
   - [8.3 The 8 Core Rules of SchemaGuardian AI Explained](#83-the-8-core-rules-of-schemaguardian-ai-explained)

---

## 1. Executive Summary & Purpose

Database schema design is among the most consequential engineering decisions in software development. Once a schema is migrated to a production relational database containing gigabytes or terabytes of state, altering table structures, repairing missing indexes, and splitting unnormalized columns becomes risky, resource-intensive, and prone to application downtime.

**SchemaGuardian AI** is engineered as a deterministic, explainable static analysis tool for database Data Definition Language (DDL). Just as static linters (`eslint`, `ruff`, `mypy`) catch programming defects before runtime, SchemaGuardian AI analyzes database DDL scripts prior to execution, flagging structural vulnerabilities, missing constraints, indexing anomalies, and design anti-patterns.

This document establishes the underlying computer science, database theory, and systems engineering rationale supporting each rule implemented in SchemaGuardian AI.

---

## 2. Relational Database Theory Foundations

### 2.1 Codd's Relational Model & Fundamental Constraints

In 1970, Dr. Edgar F. Codd published *"A Relational Model of Data for Large Shared Data Banks"*, introducing the mathematical foundation of relational databases based on first-order predicate logic and set theory.

In a relational model:
1. **Relation**: A mathematical set of tuples sharing the same attributes (physically realized as a table).
2. **Tuple**: An unordered set of attribute-value pairs (physically realized as a row).
3. **Attribute**: A named column with a defined scalar domain (physically realized as a column with a data type).

Codd established two inviolable structural integrity constraints:
- **Entity Integrity Constraint**: Every base relation must have a primary key; no component of the primary key may be `NULL`.
- **Referential Integrity Constraint**: If a foreign key exists in a relation, the foreign key value must either match a candidate key value of a tuple in the referenced relation or be wholly `NULL`.

### 2.2 Entity Integrity: Primary Keys (Single, Surrogate, Composite)

A **Candidate Key** is a minimal superkey—a set of attributes that uniquely identifies every tuple in the relation, with no extraneous attributes. The database designer designates one candidate key as the **Primary Key (PK)**.

#### Mathematical Implication
Without a primary key, a table is technically a **multiset (bag)** rather than a mathematical **set**. Two completely identical rows can be inserted. This leads to:
1. Inability to address individual rows deterministically in `UPDATE` or `DELETE` statements without mutating duplicates.
2. Inefficient replication and synchronization in distributed engines (e.g., MySQL row-based replication without a PK must perform full table scans or fall back to internal row IDs).
3. Unclustered physical organization in storage engines like MySQL InnoDB, which forcibly creates an invisible 6-byte `GEN_CLUST_INDEX` on tables lacking an explicit PK or unique non-null key, sacrificing performance.

#### Composite vs Surrogate Keys
- **Natural Key**: Consists of attributes present in the real-world business domain (e.g., `(country_code, passport_number)`).
- **Composite Key**: A primary key comprising two or more columns (e.g., in a junction table representing an M:N relationship: `(student_id, course_id)`).
- **Surrogate Key**: An artificial identifier devoid of business meaning (e.g., an auto-incrementing integer or UUID).

### 2.3 Referential Integrity: Foreign Keys & Relational Consistency

A **Foreign Key (FK)** enforces directed relationships between tables. Let $R_1$ be the referencing relation and $R_2$ be the referenced relation:
$$\forall t_1 \in R_1, \quad (t_1[FK] \text{ is NULL}) \lor (\exists t_2 \in R_2 \text{ such that } t_1[FK] = t_2[PK])$$

#### Failure Modes of Unresolved References
When a DDL script contains an unresolved foreign key:
- The referenced table does not exist in the DDL.
- The referenced column does not exist or has a mismatched column count.
- The target column is not backed by a primary key or unique index.

In production, applying DDL with missing references halts migration scripts with syntax/catalog errors (`1215: Cannot add foreign key constraint` in MySQL).

### 2.4 Normalization Theory & Design Smells

Normalization is a formal process for evaluating and decomposing relational schemas to minimize redundancy and prevent **insertion, update, and deletion anomalies**.

#### Normal Forms
1. **First Normal Form (1NF)**:
   - Each attribute must contain only atomic (indivisible) values.
   - There must be no repeating groups or arrays embedded within a single row.
2. **Second Normal Form (2NF)**:
   - The relation must be in 1NF.
   - All non-key attributes must be fully functionally dependent on the entire primary key (no partial key dependencies).
3. **Third Normal Form (3NF)**:
   - The relation must be in 2NF.
   - No non-key attribute may be transitively dependent on the primary key (no $X \rightarrow Y \rightarrow Z$ where $Z$ is non-prime).

#### Normalization Smells Detected via Static Analysis
While full formal normalization proofs require knowing all semantic functional dependencies (which DDL alone does not encode), structural heuristics reliably identify classic anti-patterns:
- **Numbered Repeating Attributes (1NF Violation)**: Columns such as `phone_1`, `phone_2`, `phone_3` or `address_line1`, `address_line2`. This design limits capacity (what happens when a user has 4 phones?), requires schema alterations to scale, wastes disk space for nulls, and makes searching complicated (`WHERE phone_1 = x OR phone_2 = x OR phone_3 = x`).
- **Embedded Parent Entity Attributes (Transitive Dependency Smell)**: Including `customer_name`, `customer_email`, `customer_address` inside an `Orders` table alongside `customer_id`. Unless intended as an immutable historical invoice snapshot, updating the customer's email requires mutating thousands of historical order rows.

---

## 3. Physical Storage & Indexing Mechanics

### 3.1 B-Tree Index Architecture & Search Complexity

Modern relational databases (specifically MySQL InnoDB) organize table indexes as **$B^+$-Trees**.
- Balanced multi-way search tree with balanced leaf nodes.
- Leaf nodes are doubly linked lists sorted by the index key.
- Primary keys define the **Clustered Index**, where leaf nodes contain the actual physical table row data.
- Secondary indexes store the indexed columns plus the primary key pointer.

Searching an indexed column requires $\mathcal{O}(\log N)$ page accesses, compared to $\mathcal{O}(N)$ for a full table scan.

```
                  [Root Node]
                 /     |     \
         [Branch 1] [Branch 2] [Branch 3]
         /    \        /   \       /    \
     [Leaf1]-[Leaf2]-[Leaf3]-[Leaf4]-[Leaf5]  <-- Doubly-linked sorted list
```

### 3.2 The Left-Prefix Rule for Composite Indexes

When an index spans multiple columns $(C_1, C_2, C_3)$, the entries in the $B^+$-Tree are ordered lexicographically:
First by $C_1$, then for identical values of $C_1$ by $C_2$, and then by $C_3$.

#### The Leftmost Prefix Rule
- A query filtering on $(C_1)$ can use the index.
- A query filtering on $(C_1, C_2)$ can use the index.
- A query filtering on $(C_1, C_2, C_3)$ can use the index.
- **However**, a query filtering on $(C_2)$ or $(C_3)$ **cannot** perform a binary search on the index, because the tree is not ordered by $C_2$ globally. It can only be scanned as an index-scan, not a range seek.

### 3.3 Why Foreign Keys Need Index Coverage

When table `Orders` references `Customers(customer_id)`, queries frequently perform:
1. **Joins**: `SELECT * FROM Customers c JOIN Orders o ON c.customer_id = o.customer_id WHERE c.customer_id = ?;`
2. **Cascade Checks**: When a row in `Customers` is updated or deleted:
   `DELETE FROM Customers WHERE customer_id = 42;`
   The database engine must verify whether corresponding rows exist in `Orders`.

#### Consequences of an Unindexed Foreign Key:
- Without an index on `Orders(customer_id)`, the engine must perform a **Full Table Scan** of `Orders` for every single customer deletion or update.
- On storage engines with locking (like InnoDB), a full table scan during a foreign key integrity check can trigger **table-level lock escalation** or lock thousands of rows via Next-Key locking, causing catastrophic deadlocks and throughput collapse.

### 3.4 MySQL InnoDB Dialect Nuances: Automatic vs Declared Indexes

In MySQL's InnoDB storage engine:
- If a foreign key is declared and no suitable index exists, **InnoDB automatically generates an index** behind the scenes.
- **Why then does SchemaGuardian audit this in DDL?**
  1. Other database engines (e.g., PostgreSQL, Oracle, SQLite) **do not** automatically create foreign key indexes!
  2. Relying on auto-generated indexes loses control over explicit composite index design, custom naming conventions, and migration repeatability across environments.
  3. DDL scripts should explicitly document index coverage for architectural visibility.
  4. The audit engine explicitly documents this nuance: it flags the omission as a **DDL-level design finding** rather than an assertion that the live runtime is unindexed.

---

## 4. Data Typing, Domain Constraints & Capacity Planning

### 4.1 Discrete vs Continuous Types & Controlled Domains

Attributes in database modeling have domains:
- **Free-text domains**: Descriptions, comments, articles, user-generated notes.
- **Controlled scalar domains**: Order status (`PENDING`, `SHIPPED`, `DELIVERED`), user roles (`ADMIN`, `EDITOR`, `VIEWER`), priority levels (`LOW`, `MEDIUM`, `HIGH`).

#### The Anti-Pattern: Unconstrained Broad Text on Controlled Fields
Declaring `status TEXT` or `status VARCHAR(255)` with no constraints:
- Allows garbage values (e.g. `'shipped'`, `'Shipped'`, `'SHIPPED'`, `'shpd'`).
- Prevents database-level optimization (enums or small integers fit into CPU cache lines; wide varchars consume variable buffer space).
- Fails to leverage schema-level enforcement via `ENUM(...)` or `CHECK (status IN (...))`.

### 4.2 Numeric Boundaries and Integer Overflow

In computer architecture, fixed-width integers have distinct bit boundaries. In MySQL:

| Type | Bytes | Signed Minimum | Signed Maximum | Unsigned Maximum |
| :--- | :--- | :--- | :--- | :--- |
| `TINYINT` | 1 | -128 | 127 | 255 |
| `SMALLINT` | 2 | -32,768 | 32,767 | 65,535 |
| `MEDIUMINT` | 3 | -8,388,608 | 8,388,607 | 16,777,215 |
| `INT` | 4 | -2,147,483,648 | **2,147,483,647** (~2.14B) | **4,294,967,295** (~4.29B) |
| `BIGINT` | 8 | $-2^{63}$ | **$9,223,372,036,854,775,807$** (~9.22 Quintillion) | $18,446,744,073,709,551,615$ |

#### The Silent Catastrophe of Integer Overflow
When an `AUTO_INCREMENT INT` reaches `2,147,483,647`:
- MySQL throws: `ERROR 1062 (23000): Duplicate entry '2147483647' for key 'PRIMARY'`
- Subsequent inserts **fail permanently** until the table is altered.
- Migrating a 2-billion row table from `INT` to `BIGINT` in production locks tables or requires hours of online schema change (`pt-online-schema-change` / `gh-ost`).

### 4.3 Primary Key Architecture: INT vs BIGINT vs UUID

| Metric / Attribute | 4-byte `INT` | 8-byte `BIGINT` | 16-byte `UUID` (v4 / random) | 16-byte `UUID` (v7 / time-ordered) |
| :--- | :--- | :--- | :--- | :--- |
| **Max Capacity** | 2.14 Billion | 9.22 Quintillion | $\approx 3.4 \times 10^{38}$ | $\approx 3.4 \times 10^{38}$ |
| **Storage per row (PK)** | 4 bytes | 8 bytes | 16 bytes (binary) / 36 (char) | 16 bytes (binary) / 36 (char) |
| **Storage in Secondary Indexes** | 4 bytes per pointer | 8 bytes per pointer | 16–36 bytes per pointer | 16–36 bytes per pointer |
| **B-Tree Fragmentation** | None (sequential) | None (sequential) | **Severe** (random page splits) | Low (monotonically increasing) |
| **Distributed Generation** | Needs coordination | Needs coordination | Decentralized (no coordination) | Decentralized (no coordination) |

*Auditing Principle*: A generic rule should not declare `INT` inherently defective. For reference lookup tables (e.g. `Countries`, `Categories`), `INT` or `SMALLINT` is optimal. For event streams, orders, or click logs, `BIGINT` is imperative.

---

## 5. Security, Privacy, and Defense-in-Depth

### 5.1 Personally Identifiable Information (PII) & Compliance

Regulatory frameworks worldwide (GDPR Art. 32, CCPA, HIPAA, PCI-DSS) impose statutory duties on data controllers regarding:
- **Authentication Secrets**: Passwords, API tokens, session secrets.
- **Sensitive Identifiers**: Social Security Numbers (SSN), national ID, passport numbers.
- **Contact & PII**: Plaintext email addresses, phone numbers, home addresses.
- **Financial Instruments**: Primary Account Numbers (PAN / credit card numbers), CVVs.

### 5.2 OWASP Guidelines on Authentication Secrets

The **OWASP Password Storage Cheat Sheet** defines industry standards:
1. Passwords must **never** be stored in plaintext.
2. Passwords must **never** be stored using reversible encryption (AES, DES, RSA) because key compromise exposes all passwords.
3. Passwords must be hashed using a dedicated, memory-hard, salted one-way hashing function:
   - **Argon2id** (Recommended by OWASP and RFC 9106)
   - **bcrypt** (Work factor $\ge 12$)
   - **scrypt** or **PBKDF2-HMAC-SHA256**

### 5.3 What DDL Reveals vs What DDL Cannot Prove

An explainable audit tool must maintain scientific integrity:
- **What DDL reveals**: Column identifiers (e.g., `password VARCHAR(255)`), data types, nullability, default values, character sets.
- **What DDL CANNOT prove**:
  - Whether `password VARCHAR(255)` contains an Argon2id hash or raw cleartext `"hunter2"`.
  - Whether `credit_card VARCHAR(30)` is encrypted at rest using envelope encryption.
  - Whether database user grants restrict read access to authorized roles.

Therefore, SchemaGuardian AI categorizes column-name detections as **Heuristic Privacy Warnings for Review**, providing explicit remediation guidance without making unsubstantiated claims of confirmed data compromise.

---

## 6. Operational Engineering & Audit Trails

### 6.1 Entity Lifecycle Tracking (`created_at` / `updated_at`)

In operational databases, having reliable row-level audit timestamps is foundational for:
1. **Debugging & Incident Forensics**: Pinpointing when corrupted rows were introduced.
2. **Incremental Data Synchronization & ETL**: Pulling records modified since last sync (`WHERE updated_at > :last_watermark`).
3. **Change Data Capture (CDC)**: Powering downstream analytical pipelines.
4. **Optimistic Locking**: Detecting concurrent write conflicts via version or timestamp matching.

Standard MySQL idiom:
```sql
created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
```

### 6.2 Append-Only Logs vs Mutable Relational Entities

Not every table requires `updated_at`:
- **Immutable / Append-Only tables** (e.g., `audit_logs`, `sensor_readings`, `ledger_transactions`, `event_stream`) are write-once, read-many. Mutating existing records is strictly forbidden by architectural policy.
- For these entities, `updated_at` is extraneous; only `created_at` / `timestamp` is meaningful.
- SchemaGuardian accommodates this reality by classifying missing timestamps as an **Informational / Configurable Convention** rather than an absolute defect.

---

## 7. Workload Taxonomy: OLTP vs OLAP vs Document Paradigms

Understanding how schema design relates to workloads maps directly to foundational data concepts (such as Microsoft DP-900 and standard DBMS curricula).

### 7.1 Online Transaction Processing (OLTP) Characteristics
- **Access Patterns**: High-frequency, low-latency, concurrent single-row or small-batch reads and writes (`INSERT`, `UPDATE`, `DELETE`).
- **Data Normalization**: Highly normalized (3NF / BCNF) to eliminate write anomalies and minimize row lock footprints.
- **Indexing Strategy**: Narrow, selective B-Tree indexes on primary and foreign keys; avoid over-indexing to maintain fast write speeds.
- **Consistency**: Strong ACID guarantees (Atomicity, Consistency, Isolation, Durability).

### 7.2 Online Analytical Processing (OLAP) & Denormalization
- **Access Patterns**: Low-frequency, long-running queries scanning millions of rows to compute aggregates (`SUM`, `AVG`, `GROUP BY`).
- **Data Modeling**: Star schema, Snowflake schema, or wide denormalized tables (fact and dimension tables).
- **Storage Engines**: Columnar storage (ClickHouse, Snowflake, BigQuery) rather than row-oriented B-Trees.
- **Redundancy**: Intentional redundancy is accepted to eliminate expensive multi-table joins.

### 7.3 Relational vs NoSQL / Document Store Trade-offs

| Criterion | Relational (RDBMS / MySQL) | Document Store (MongoDB) | Key-Value / Wide Column (Redis / Cassandra) |
| :--- | :--- | :--- | :--- |
| **Schema Structure** | Rigid, explicitly declared DDL | Schema-flexible / polymorphic JSON | Semi-structured / Key-bound |
| **Relationship Model** | Native Foreign Keys and Relational Joins | Denormalized embedded sub-documents | Application-level joins |
| **Integrity Enforcement** | Engine-level constraints (PK, FK, Check) | Application-level validation | Application-level validation |
| **Evolution Pattern** | Formal schema migration scripts | Add fields on write; backward compatibility in code | Partition key design |

---

## 8. Automated Schema Auditing Architecture

### 8.1 Why AST-Based Parsing Outperforms Regex & Black-Box LLMs

Traditional static analysis of SQL DDL often suffers from two opposing flaws:

```
[SQL DDL Text]
      │
      ├───> Regular Expressions (Regex) ──> Fragile! Fails on comments, quoted identifiers,
      │                                     nested constraints, composite keys.
      │
      ├───> Raw LLM Prompting ────────────> Non-deterministic, hallucinates nonexistent errors,
      │                                     high latency, requires external paid API keys.
      │
      └───> Abstract Syntax Tree (AST) ───> Deterministic, dialect-aware, reproducible,
            (SQLGlot Engine)                100% offline, zero hallucinations.
```

1. **SQLGlot AST Parsing**: SQLGlot parses input text into an AST representing exact grammar nodes (`Create`, `Table`, `ColumnDef`, `PrimaryKey`, `ForeignKey`, `Index`). It handles edge cases effortlessly:
   - MySQL backtick identifier quoting: `` `order` ``
   - Inline comments: `/* audit comment */`
   - Inline constraints vs separate `CONSTRAINT ... FOREIGN KEY` blocks
   - Multi-column composite keys
2. **Deterministic Rules**: Every rule executes mathematically proven assertions against normalized Python dataclasses, guaranteeing identical output across identical inputs.

### 8.2 The Explainability Contract: Fact vs Heuristic vs Unverifiable

SchemaGuardian AI categorizes every finding into one of three evidentiary confidence levels:

```
┌────────────────────────────────────────────────────────────────────────┐
│                        EVIDENTIARY TAXONOMY                            │
├────────────────────────────────────────────────────────────────────────┤
│ 1. DETECTED FACT: Directly verified in DDL AST                         │
│    (e.g., Table has zero primary key declarations)                    │
├────────────────────────────────────────────────────────────────────────┤
│ 2. HEURISTIC WARNING: Pattern implies probable risk                    │
│    (e.g., status is unconstrained TEXT; phone_1, phone_2 suggests 1NF) │
├────────────────────────────────────────────────────────────────────────┤
│ 3. UNVERIFIABLE FROM DDL: Runtime / Data / Infrastructure limit         │
│    (e.g., DDL cannot verify password hashing or InnoDB runtime indexes)│
└────────────────────────────────────────────────────────────────────────┘
```

### 8.3 The 8 Core Rules of SchemaGuardian AI Explained

| Rule ID | Name | Category | Default Severity | Underlying Theoretical Rationale |
| :--- | :--- | :--- | :--- | :--- |
| **SG-001** | Missing Primary Key | Structural | Medium | Enforces Codd's Entity Integrity. Prevents row duplication and unclustered table degradation in InnoDB. |
| **SG-002** | Unresolved Foreign Key Reference | Integrity | High | Enforces Codd's Referential Integrity. Detects invalid table or column targets that would abort DDL migrations. |
| **SG-003** | No Declared Index Coverage for FK | Performance | Medium | Prevents full table scans, table lock escalation, and deadlocks during child lookups and parent delete/update cascades. |
| **SG-004** | Potentially Sensitive Column | Privacy | High (Review) | Flags authentication secrets and PII for compliance with OWASP, GDPR, and PCI-DSS data protection standards. |
| **SG-005** | Broad Text on Controlled-Value Field | Design | Low / Info | Promotes domain constraint hygiene (Enums / Check constraints) over unconstrained text storage. |
| **SG-006** | Missing Audit Timestamps | Design | Informational | Enforces entity lifecycle and provenance tracking conventions for debugging, auditing, and replication. |
| **SG-007** | Primary Key Capacity Advisory | Scalability | Informational | Prevents catastrophic integer overflow on auto-increment identifiers by comparing projected growth to bit-depth limits. |
| **SG-008** | Possible Normalization Smell | Modeling | Informational | Identifies repeating column groups (1NF smell) and potential embedded entity attributes (3NF smell). |

---

*End of Theory Reference Document. Proceed to the implementation codebase and verification test suite.*
