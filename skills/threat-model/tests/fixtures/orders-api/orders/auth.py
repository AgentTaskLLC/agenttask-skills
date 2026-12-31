"""Session checks (synthetic fixture, never run)."""
from functools import wraps

from flask import abort, g, request
from flask_limiter import Limiter

from orders import db

limiter = Limiter(key_func=lambda: getattr(g, "user_id", request.remote_addr))


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        session = db.get_session(request.cookies.get("session", ""))
        if session is None or session["expired"]:
            abort(401)
        g.user_id, g.role = session["user_id"], session["role"]
        return view(*args, **kwargs)
    return wrapped


def role_required(role):
    def decorate(view):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            if g.role != role:
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorate
