import sqlite3

conn = sqlite3.connect(':memory:')
with open('dataset/evidence/databases/ecommerce_primary_catalog_and_users_20260715.sql', 'r', encoding='utf-8') as f:
    conn.executescript(f.read())
for row in conn.execute("SELECT o.user_id, o.order_id, p.name FROM orders o JOIN order_items oi ON o.order_id = oi.order_id JOIN products p ON oi.product_id = p.product_id WHERE o.user_id IN ('user_21', 'user_25', 'user_26', 'user_27', 'user_28', 'user_04')"):
    print(row)
