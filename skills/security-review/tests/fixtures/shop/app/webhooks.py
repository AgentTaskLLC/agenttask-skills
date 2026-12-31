"""Shop owners can test a webhook address. Exchange rates come from a fixed provider."""
import requests
from flask import Blueprint, jsonify, request

from app.session import login_required

webhooks = Blueprint("webhooks", __name__)
RATES = "https://rates.example.test/latest"


@webhooks.post("/webhooks/test")
@login_required
def test_webhook():
    reply = requests.post(request.json["url"], json={"event": "test"}, timeout=5)
    return jsonify(status=reply.status_code, body=reply.text[:2000])


@webhooks.get("/rates")
def rates():
    reply = requests.get(RATES, params={"base": request.args.get("base", "EUR")}, timeout=5)
    return jsonify(reply.json())
