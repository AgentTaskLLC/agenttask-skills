"""Store credit and gift cards."""
from flask import Blueprint, abort, g, request

from app.db import db
from app.session import login_required

credit = Blueprint("credit", __name__)


@credit.post("/credit/transfer")
@login_required
def transfer():
    amount = int(request.form["amount"])
    if amount <= 0:
        abort(400)
    row = db.one("SELECT credit FROM users WHERE id = ?", [g.user["id"]])
    if row["credit"] < amount:
        abort(409)
    db.change("UPDATE users SET credit = credit - ? WHERE id = ?", [amount, g.user["id"]])
    db.change("UPDATE users SET credit = credit + ? WHERE email = ?", [amount, request.form["to"]])
    return "", 204


@credit.post("/gift-cards/redeem")
@login_required
def redeem():
    code = request.form["code"]
    if db.change("UPDATE gift_cards SET redeemed_by = ? WHERE code = ? AND redeemed_by IS NULL", [g.user["id"], code]) != 1:
        abort(409)
    card = db.one("SELECT amount FROM gift_cards WHERE code = ?", [code])
    db.change("UPDATE users SET credit = credit + ? WHERE id = ?", [card["amount"], g.user["id"]])
    return "", 204
