-- ============================================================================
-- Bad Schema #2: Severe Issues (Critical Integrity + High Security + Missing PKs)
-- Triggers:
--   - SG-001: Missing Primary Keys on 'temp_imports' and 'payment_tokens'
--   - SG-002 (Critical): Unresolved FK table 'tenants' & column count mismatch
--   - SG-003: Unindexed Foreign Keys
--   - SG-004 (High): Plaintext 'password', 'api_key', 'ssn', 'cvv', 'credit_card'
-- Expected with both default policy and schemaguardian.yaml: EXIT 1
-- ============================================================================

CREATE TABLE users_insecure (
    user_id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) NOT NULL,
    password VARCHAR(100) NOT NULL,
    api_key VARCHAR(128),
    ssn VARCHAR(20)
);

CREATE TABLE temp_imports (
    batch_id VARCHAR(64),
    raw_line TEXT
);

CREATE TABLE payment_tokens (
    user_id INT NOT NULL,
    credit_card VARCHAR(32) NOT NULL,
    cvv VARCHAR(4) NOT NULL,
    CONSTRAINT fk_pay_user FOREIGN KEY (user_id) REFERENCES users_insecure(user_id)
);

CREATE TABLE tenant_orders (
    order_id INT AUTO_INCREMENT PRIMARY KEY,
    tenant_id INT NOT NULL,
    user_id INT NOT NULL,
    CONSTRAINT fk_order_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id),
    CONSTRAINT fk_order_bad_cols FOREIGN KEY (tenant_id, user_id) REFERENCES users_insecure(user_id)
);
