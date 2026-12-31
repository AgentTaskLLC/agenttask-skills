"""Public product catalog."""
from flask import Blueprint, jsonify, request

from app.db import db

catalog = Blueprint("catalog", __name__)
SORTS = {"price": "price ASC", "newest": "created_at DESC"}


@catalog.get("/products")
def list_products():
    order = SORTS.get(request.args.get("sort"), "created_at DESC")
    rows = db.all(f"SELECT id, name, price FROM products ORDER BY {order} LIMIT 50")
    return jsonify([dict(r) for r in rows])


@catalog.get("/products/search")
def search_products():
    term = request.args.get("q", "")
    rows = db.all(f"SELECT id, name, price FROM products WHERE name LIKE '%{term}%' LIMIT 50")
    return jsonify([dict(r) for r in rows])
