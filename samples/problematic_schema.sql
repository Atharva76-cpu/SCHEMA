-- ============================================================================
-- SchemaGuardian AI Sample: Problematic Schema
-- Intentionally designed to exercise and trigger audit rules SG-001 through SG-008
-- ============================================================================

-- SG-001: Missing primary key
-- SG-006: Missing audit timestamps
CREATE TABLE staging_logs (
    raw_message TEXT,
    severity_level VARCHAR(20),
    received_epoch BIGINT
);

-- Valid referenced table
CREATE TABLE accounts (
    account_id INT AUTO_INCREMENT PRIMARY KEY,
    account_name VARCHAR(100) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
);

-- SG-002: Unresolved FK table reference (references missing 'warehouses' table)
-- SG-003: No declared index coverage for foreign key (account_id has no index)
-- SG-006: Missing updated_at timestamp
CREATE TABLE inventory (
    item_id INT AUTO_INCREMENT PRIMARY KEY,
    account_id INT NOT NULL,
    warehouse_id INT NOT NULL,
    quantity INT NOT NULL DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_inv_acc FOREIGN KEY (account_id) REFERENCES accounts(account_id),
    CONSTRAINT fk_inv_wh FOREIGN KEY (warehouse_id) REFERENCES warehouses(warehouse_id)
);

-- SG-004: Potentially sensitive column (password, ssn, credit_card, phone)
-- SG-006: Missing audit timestamps
CREATE TABLE user_profiles (
    profile_id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50),
    password VARCHAR(255),
    ssn VARCHAR(20),
    credit_card VARCHAR(30),
    phone VARCHAR(20)
);

-- SG-005: Broad text type on controlled-value fields (status TEXT, priority VARCHAR(255))
-- SG-006: Missing audit timestamps
CREATE TABLE support_tickets (
    ticket_id INT AUTO_INCREMENT PRIMARY KEY,
    account_id INT NOT NULL,
    status TEXT,
    priority VARCHAR(255),
    subject VARCHAR(200)
);

-- SG-007: Primary-key capacity advisory (TINYINT max 127/255 rows)
CREATE TABLE telemetry_events (
    event_id TINYINT AUTO_INCREMENT PRIMARY KEY,
    event_payload TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- SG-008: Possible normalization smell:
--   1) Repeating numbered groups: phone_1, phone_2, phone_3
--   2) Embedded entity attributes: customer_name, customer_email, customer_city alongside customer_id
CREATE TABLE student_registrations (
    registration_id INT AUTO_INCREMENT PRIMARY KEY,
    student_name VARCHAR(100),
    phone_1 VARCHAR(20),
    phone_2 VARCHAR(20),
    phone_3 VARCHAR(20),
    customer_id INT,
    customer_name VARCHAR(100),
    customer_email VARCHAR(100),
    customer_city VARCHAR(100),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
);
