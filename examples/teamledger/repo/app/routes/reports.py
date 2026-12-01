import csv
import hashlib
import io

from flask import Blueprint, Response, g, jsonify, request

from ..db import get_db
from ..decorators import login_required, role_required

bp = Blueprint("reports", __name__, url_prefix="/api/reports")

SUMMARY_TABLES = {"expenses": "expenses", "mileage": "mileage_claims"}


@bp.get("/monthly")
@role_required("manager", "finance")
def monthly_report():
    month = request.args.get("month", "")
    sort = request.args.get("sort", "created_at")
    rows = get_db().execute(
        f"SELECT id, title, amount, status FROM expenses WHERE strftime('%Y-%m', created_at) = ? ORDER BY {sort}",
        (month,),
    ).fetchall()
    return jsonify(rows=[dict(r) for r in rows])


@bp.get("/summary/<kind>")
@role_required("manager", "finance")
def summary(kind):
    table = SUMMARY_TABLES.get(kind)
    if table is None:
        return jsonify(error="unknown report"), 404
    row = get_db().execute(f"SELECT COUNT(*), SUM(amount) FROM {table} WHERE team_id = ?", (g.user["team_id"],)).fetchone()
    return jsonify(count=row[0], total=row[1])


@bp.get("/search")
@login_required
def search():
    term = request.args.get("q", "")
    rows = get_db().execute(
        "SELECT id, title, amount FROM expenses WHERE owner_id = ? AND title LIKE ?",
        (g.user["id"], f"%{term}%"),
    ).fetchall()
    return jsonify(results=[dict(r) for r in rows])


@bp.get("/export.csv")
@role_required("finance")
def export_csv():
    rows = get_db().execute("SELECT id, title, amount, status FROM expenses").fetchall()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "title", "amount", "status"])
    for r in rows:
        writer.writerow([r["id"], r["title"], r["amount"], r["status"]])
    body = buf.getvalue()
    etag = hashlib.md5(body.encode()).hexdigest()
    return Response(body, mimetype="text/csv", headers={"ETag": etag})
