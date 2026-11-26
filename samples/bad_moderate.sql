-- ============================================================================
-- Bad Schema #1: Moderate Issues (Structural + Indexing + PII)
-- Triggers:
--   - SG-001: Missing Primary Key on 'audit_events'
--   - SG-003: Unindexed Foreign Key 'customer_id' on 'support_cases'
--   - SG-004: Sensitive PII columns ('email', 'phone')
-- Expected with default policy (fail_on: high): EXIT 0 (medium findings only)
-- Expected with schemaguardian.yaml (SG-001/SG-004 = high): EXIT 1
-- ============================================================================

CREATE TABLE customers (
    customer_id INT AUTO_INCREMENT PRIMARY KEY,
    full_name VARCHAR(120) NOT NULL,
    email VARCHAR(255) NOT NULL,
    phone VARCHAR(30)
);

CREATE TABLE support_cases (
    case_id INT AUTO_INCREMENT PRIMARY KEY,
    customer_id INT NOT NULL,
    subject VARCHAR(200) NOT NULL,
    CONSTRAINT fk_case_customer FOREIGN KEY (customer_id) REFERENCES customers(customer_id)
);

CREATE TABLE audit_events (
    event_type VARCHAR(50) NOT NULL,
    actor_id INT NOT NULL,
    occurred_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
