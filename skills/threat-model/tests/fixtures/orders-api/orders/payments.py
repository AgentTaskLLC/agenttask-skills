"""Payment provider client (synthetic fixture, never run)."""
import hashlib
import hmac
import os

import requests

API = "https://api.payments.example/v1/charges"


def charge(order_id, payment_method):
    response = requests.post(API, timeout=5, json={"reference": order_id, "method": payment_method},
                             headers={"Authorization": "Bearer " + os.environ["PAYMENTS_KEY"]})
    response.raise_for_status()


def signature_is_valid(headers, payload):
    expected = hmac.new(os.environ["WEBHOOK_KEY"].encode(), payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, headers.get("X-Signature", ""))
