-- ============================================================================
-- Good Schema #2: Realistic SaaS Billing (Clean structure, hashed auth)
-- Explicit PKs, indexed FKs, password_hash (informational), contact_email (medium).
-- Expected with default policy (fail_on: high): EXIT 0
-- Expected with schemaguardian.yaml (SG-004 overridden to high): EXIT 1 (unless baselined)
-- ============================================================================

CREATE TABLE organizations (
    org_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    org_slug VARCHAR(80) NOT NULL UNIQUE,
    plan_tier ENUM('FREE', 'PRO', 'ENTERPRISE') NOT NULL DEFAULT 'FREE',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
);

CREATE TABLE org_members (
    member_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    org_id BIGINT UNSIGNED NOT NULL,
    username VARCHAR(60) NOT NULL UNIQUE,
    email_address VARCHAR(255) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_member_org FOREIGN KEY (org_id) REFERENCES organizations(org_id) ON DELETE CASCADE,
    INDEX idx_member_org (org_id)
);

CREATE TABLE invoices (
    invoice_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    org_id BIGINT UNSIGNED NOT NULL,
    amount_cents BIGINT UNSIGNED NOT NULL,
    status ENUM('DRAFT', 'OPEN', 'PAID', 'VOID') NOT NULL DEFAULT 'DRAFT',
    issued_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_inv_org FOREIGN KEY (org_id) REFERENCES organizations(org_id),
    INDEX idx_inv_org_status (org_id, status)
);
