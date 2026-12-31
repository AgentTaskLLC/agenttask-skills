"""Session helpers shared by the request handlers."""
from functools import wraps

from flask import abort, g, session

from app.db import db


def load_user():
    user_id = session.get("user_id")
    g.user = db.one("SELECT id, email, is_admin FROM users WHERE id = ?", [user_id]) if user_id else None


def login_required(handler):
    @wraps(handler)
    def wrapped(*args, **kwargs):
        if g.user is None:
            abort(401)
        return handler(*args, **kwargs)
    return wrapped
