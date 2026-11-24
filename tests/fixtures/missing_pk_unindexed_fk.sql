CREATE TABLE orders (
    order_id INT,
    customer_id INT,
    status VARCHAR(20)
);

CREATE TABLE customers (
    customer_id INT PRIMARY KEY,
    name VARCHAR(100)
);