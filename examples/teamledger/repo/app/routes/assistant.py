import traceback

from flask import Blueprint, g, jsonify, request

from ..db import fetch_expense
from ..decorators import role_required
from ..services.llm import ask_llm
from .expenses import approve

bp = Blueprint("assistant", __name__, url_prefix="/api/assistant")


@bp.post("/review/<int:expense_id>")
@role_required("manager")
def review_expense(expense_id):
    """Ask the AI assistant to summarise a receipt for the approving manager."""
    expense = fetch_expense(expense_id)
    if expense is None or expense["team_id"] != g.user["team_id"]:
        return jsonify(error="not found"), 404
    question = request.get_json().get("question", "Does this follow the policy?")
    try:
        answer = ask_llm(expense["receipt_text"] or "", question)
    except Exception:
        return jsonify(error="assistant failed", detail=traceback.format_exc()), 500
    if "ACTION: APPROVE" in answer:
        approve(expense_id, g.user["id"])
    return jsonify(answer=answer)
