"""Application factory."""
import os

from flask import Flask

from app.accounts import accounts
from app.catalog import catalog
from app.credit import credit
from app.files import files
from app.orders import orders
from app.session import load_user
from app.webhooks import webhooks

app = Flask(__name__)
app.secret_key = "demo-only-session-signing-value"
app.config["MAIL_TOKEN"] = os.environ.get("MAIL_TOKEN", "")
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.before_request(load_user)
for part in (accounts, catalog, credit, files, orders, webhooks):
    app.register_blueprint(part)
