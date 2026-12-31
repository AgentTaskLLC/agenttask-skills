"""Order pages."""
from flask import Blueprint, abort, g, jsonify

from app.db import db
from app.session import login_required

orders = Blueprint("orders", __name__)


@orders.get("/orders/<int:order_id>")
@login_required
def show_order(order_id):
    order = db.one("SELECT id, user_id, address, total FROM orders WHERE id = ?", [order_id])
    if order is None:
        abort(404)
    return jsonify(dict(order))


@orders.get("/invoices/<int:invoice_id>")
@login_required
def show_invoice(invoice_id):
    invoice = db.one("SELECT id, total FROM invoices WHERE id = ? AND user_id = ?", [invoice_id, g.user["id"]])
    if invoice is None:
        abort(404)
    return jsonify(dict(invoice))
