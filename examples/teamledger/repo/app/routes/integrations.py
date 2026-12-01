import hashlib
import hmac

import requests
from flask import Blueprint, current_app, g, jsonify, request

from ..db import fetch_expense, get_db
from ..decorators import login_required

bp = Blueprint("integrations", __name__, url_prefix="/api/integrations")


@bp.post("/import-receipt/<int:expense_id>")
@login_required
def import_receipt(expense_id):
    """Fetch a receipt from a vendor portal link and attach its text to the expense."""
    expense = fetch_expense(expense_id)
    if expense is None or expense["owner_id"] != g.user["id"]:
        return jsonify(error="not found"), 404
    url = request.get_json()["url"]
    resp = requests.get(url, timeout=10)
    get_db().execute("UPDATE expenses SET receipt_text = ? WHERE id = ?", (resp.text, expense_id))
    get_db().commit()
    return jsonify(ok=True, bytes=len(resp.content))


@bp.post("/payments/webhook")
def payment_webhook():
    secret = current_app.config["WEBHOOK_SECRET"].encode()
    expected = hmac.new(secret, request.get_data(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, request.headers.get("X-Signature", "")):
        return jsonify(error="bad signature"), 401
    event = request.get_json()
    get_db().execute("UPDATE expenses SET status = 'paid' WHERE id = ?", (event["expense_id"],))
    get_db().commit()
    return jsonify(ok=True)
