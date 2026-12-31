"""Thin wrapper over sqlite3. Values go in the params list."""
import sqlite3


class Database:
    def __init__(self, path):
        self.path = path

    def _run(self, sql, params=()):
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        cursor = connection.execute(sql, params)
        rows = cursor.fetchall()
        connection.commit()
        return cursor, rows

    def one(self, sql, params=()):
        rows = self._run(sql, params)[1]
        return rows[0] if rows else None

    def all(self, sql, params=()):
        return self._run(sql, params)[1]

    def change(self, sql, params=()):
        return self._run(sql, params)[0].rowcount


db = Database("shop.db")
