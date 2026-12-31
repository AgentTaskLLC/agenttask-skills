"""HTTP routes for the orders API (synthetic fixture, never run)."""
from flask import Flask, abort, g, jsonify, request

from orders import db, payments
from orders.auth import limiter, login_required, role_required

app = Flask(__name__)


@app.post("/orders")
@login_required
@limiter.limit("20/minute")
def create_order():
    body = request.get_json()
    quantity = int(body["quantity"])
    if quantity < 1 or quantity > 100:
        abort(400)
    order_id = db.insert_order(g.user_id, body["sku"], quantity)
    payments.charge(order_id, body["payment_method"])
    return jsonify({"id": order_id}), 201


@app.get("/orders/<int:order_id>")
@login_required
def read_order(order_id):
    order = db.get_order(order_id)
    if order is None or order["customer_id"] != g.user_id:
        abort(404)
    return jsonify(order)


@app.get("/admin/orders")
@role_required("support")
def list_orders():
    return jsonify(db.search_orders(request.args.get("email", "")))


@app.post("/webhooks/payment")
def payment_webhook():
    if not payments.signature_is_valid(request.headers, request.get_data()):
        abort(401)
    event = request.get_json()
    db.mark_paid(event["order_id"])
    return "", 204
