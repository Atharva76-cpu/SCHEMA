CREATE TABLE employees (
    id INT PRIMARY KEY,
    name VARCHAR(100),
    ssn VARCHAR(20),
    salary DECIMAL(10,2),
    password VARCHAR(255)
);

CREATE TABLE customers (
    id INT PRIMARY KEY,
    email VARCHAR(255),
    credit_card VARCHAR(30)
);