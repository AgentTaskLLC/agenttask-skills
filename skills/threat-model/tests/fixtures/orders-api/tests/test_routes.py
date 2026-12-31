"""Route checks (synthetic fixture, never run)."""


def test_customer_cannot_read_another_customers_order(client, other_order):
    assert client.get("/orders/%d" % other_order).status_code == 404


def test_webhook_rejects_bad_signature(client):
    reply = client.post("/webhooks/payment", data=b"{}", headers={"X-Signature": "wrong"})
    assert reply.status_code == 401


def test_customer_cannot_open_admin_list(client):
    assert client.get("/admin/orders").status_code == 403
