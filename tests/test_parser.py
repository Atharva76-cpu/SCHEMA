"""Unit tests for the SQLGlot MySQL DDL parser adapter."""

import pytest
from parser.sql_parser import SchemaParserError, parse_mysql_ddl, validate_sql_input


def test_empty_sql_raises_error():
    """Test that empty or whitespace SQL raises a clear validation error."""
    with pytest.raises(SchemaParserError) as exc_info:
        validate_sql_input("")
    assert "empty" in str(exc_info.value).lower()

    with pytest.raises(SchemaParserError):
        parse_mysql_ddl("   \n\t  ")


def test_malformed_sql_raises_error():
    """Test that invalid SQL syntax produces a controlled parser error."""
    with pytest.raises(SchemaParserError) as exc_info:
        parse_mysql_ddl("CREATE TABLE (id INT);")
    assert "syntax parsing failed" in str(exc_info.value).lower()


def test_single_table_basic_parsing():
    """Test parsing a single table with inline PK and columns."""
    sql = """
    CREATE TABLE customers (
        customer_id INT PRIMARY KEY,
        full_name VARCHAR(100) NOT NULL,
        email VARCHAR(255) UNIQUE,
        is_active BOOLEAN DEFAULT TRUE
    );
    """
    schema = parse_mysql_ddl(sql)
    assert len(schema.tables) == 1
    assert "customers" in schema.tables
    table = schema.tables["customers"]

    assert table.name == "customers"
    assert table.primary_key == ["customer_id"]
    assert len(table.columns) == 4

    cid = table.columns["customer_id"]
    assert cid.is_primary_key is True
    assert cid.nullable is False

    email = table.columns["email"]
    assert email.is_unique is True


def test_composite_primary_key_and_backticks():
    """Test table-level composite primary keys and backtick quoted identifiers."""
    sql = """
    CREATE TABLE `course_enrollments` (
        `student_id` INT NOT NULL,
        `course_id` INT NOT NULL,
        `enrolled_date` DATE,
        PRIMARY KEY (`student_id`, `course_id`)
    );
    """
    schema = parse_mysql_ddl(sql)
    table = schema.get_table("course_enrollments")
    assert table is not None
    assert table.primary_key == ["student_id", "course_id"]
    # Verify PRIMARY index is present
    pk_idx = [idx for idx in table.indexes if idx.is_primary]
    assert len(pk_idx) == 1
    assert pk_idx[0].columns == ["student_id", "course_id"]


def test_foreign_key_and_table_indexes():
    """Test foreign key constraint extraction and explicit indexes."""
    sql = """
    CREATE TABLE departments (
        dept_id INT PRIMARY KEY,
        dept_name VARCHAR(50)
    );

    CREATE TABLE employees (
        emp_id INT PRIMARY KEY,
        dept_id INT NOT NULL,
        hire_date DATE,
        CONSTRAINT fk_emp_dept FOREIGN KEY (dept_id) REFERENCES departments(dept_id),
        INDEX idx_emp_dept (dept_id)
    );
    """
    schema = parse_mysql_ddl(sql)
    assert len(schema.tables) == 2

    emp = schema.get_table("employees")
    assert emp is not None
    assert len(emp.foreign_keys) == 1
    fk = emp.foreign_keys[0]
    assert fk.source_columns == ["dept_id"]
    assert fk.target_table == "departments"
    assert fk.target_columns == ["dept_id"]

    # Verify explicit index
    idx = [i for i in emp.indexes if i.name == "idx_emp_dept"]
    assert len(idx) == 1
    assert idx[0].columns == ["dept_id"]


def test_standalone_create_index():
    """Test that standalone CREATE INDEX statements are attached to the target table."""
    sql = """
    CREATE TABLE products (
        product_id INT PRIMARY KEY,
        category_id INT,
        sku VARCHAR(50)
    );

    CREATE INDEX idx_products_sku ON products (sku);
    """
    schema = parse_mysql_ddl(sql)
    prod = schema.get_table("products")
    assert prod is not None
    sku_idx = [i for i in prod.indexes if i.name == "idx_products_sku"]
    assert len(sku_idx) == 1
    assert sku_idx[0].columns == ["sku"]


def test_non_ddl_and_unsupported_statements():
    """Test that INSERT/SELECT statements are ignored with warnings without crashing."""
    sql = """
    CREATE TABLE test_tbl (id INT PRIMARY KEY);
    INSERT INTO test_tbl VALUES (1);
    SELECT * FROM test_tbl;
    """
    schema = parse_mysql_ddl(sql)
    assert len(schema.tables) == 1
    assert len(schema.parse_warnings) >= 2
    assert any("non-ddl" in w.lower() for w in schema.parse_warnings)
