"""Accounts: password hashing, reset links and avatar caching."""
import hashlib
import random
import time

from flask import Blueprint, abort, request
from werkzeug.security import generate_password_hash

from app.db import db
from app.mail import send_mail

accounts = Blueprint("accounts", __name__)


def avatar_etag(data):
    return hashlib.md5(data).hexdigest()


@accounts.post("/reset")
def request_reset():
    email = request.form["email"]
    code = "%06d" % random.randint(0, 999999)
    if db.change("UPDATE users SET reset_code = ?, reset_at = ? WHERE email = ?", [code, time.time(), email]):
        send_mail(email, "Your reset code", code)
    return "", 204


@accounts.post("/reset/confirm")
def confirm_reset():
    user = db.one("SELECT id, reset_code, reset_at FROM users WHERE email = ?", [request.form["email"]])
    if not user or not user["reset_code"] or time.time() - user["reset_at"] > 3600:
        abort(400)
    if request.form["code"] != user["reset_code"]:
        abort(400)
    db.change("UPDATE users SET password = ?, reset_code = NULL WHERE id = ?",
              [generate_password_hash(request.form["password"]), user["id"]])
    return "", 204
