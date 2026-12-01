from flask import Blueprint, g, jsonify, request

from ..db import fetch_expense, get_db
from ..decorators import login_required, role_required

bp = Blueprint("expenses", __name__, url_prefix="/api/expenses")


@bp.get("")
@login_required
def list_expenses():
    rows = get_db().execute(
        "SELECT id, title, amount, status FROM expenses WHERE owner_id = ? ORDER BY created_at DESC",
        (g.user["id"],),
    ).fetchall()
    return jsonify(expenses=[dict(r) for r in rows])


@bp.post("")
@login_required
def create_expense():
    data = request.get_json()
    db = get_db()
    cur = db.execute(
        "INSERT INTO expenses (owner_id, team_id, title, amount, status) VALUES (?, ?, ?, ?, 'draft')",
        (g.user["id"], g.user["team_id"], data["title"], float(data["amount"])),
    )
    db.commit()
    return jsonify(id=cur.lastrowid), 201


@bp.get("/<int:expense_id>")
@login_required
def get_expense(expense_id):
    expense = fetch_expense(expense_id)
    if expense is None:
        return jsonify(error="not found"), 404
    return jsonify(expense=dict(expense))


@bp.put("/<int:expense_id>")
@login_required
def update_expense(expense_id):
    expense = fetch_expense(expense_id)
    if expense is None or expense["owner_id"] != g.user["id"]:
        return jsonify(error="not found"), 404
    if expense["status"] != "draft":
        return jsonify(error="only drafts can be edited"), 409
    data = request.get_json()
    get_db().execute(
        "UPDATE expenses SET title = ?, amount = ? WHERE id = ?",
        (data["title"], float(data["amount"]), expense_id),
    )
    get_db().commit()
    return jsonify(ok=True)


@bp.post("/<int:expense_id>/approve")
@role_required("manager", "finance")
def approve_expense(expense_id):
    expense = fetch_expense(expense_id)
    if expense is None:
        return jsonify(error="not found"), 404
    approve(expense_id, g.user["id"])
    return jsonify(ok=True)


def approve(expense_id, approver_id):
    db = get_db()
    db.execute("UPDATE expenses SET status = 'approved', approved_by = ? WHERE id = ?", (approver_id, expense_id))
    db.commit()
