"""Database access (synthetic fixture, never run)."""
import os

import psycopg2
import psycopg2.extras

conn = psycopg2.connect(os.environ["DATABASE_URL"], cursor_factory=psycopg2.extras.RealDictCursor)


def _run(sql, values):
    with conn, conn.cursor() as cursor:
        cursor.execute(sql, values)
        return cursor.fetchall() if cursor.description else None


def insert_order(customer_id, sku, quantity):
    return _run("INSERT INTO orders (customer_id, sku, quantity) VALUES (%s, %s, %s) RETURNING id",
                (customer_id, sku, quantity))[0]["id"]


def get_order(order_id):
    rows = _run("SELECT * FROM orders WHERE id = %s", (order_id,))
    return rows[0] if rows else None


def get_session(token):
    rows = _run("SELECT user_id, role, expires_at < now() AS expired FROM sessions WHERE token = %s", (token,))
    return rows[0] if rows else None


def search_orders(email):
    with conn, conn.cursor() as cursor:
        cursor.execute("SELECT o.* FROM orders o JOIN customers c ON c.id = o.customer_id "
                       "WHERE c.email LIKE '%" + email + "%'")
        return cursor.fetchall()


def mark_paid(order_id):
    _run("UPDATE orders SET paid = true WHERE id = %s", (order_id,))
