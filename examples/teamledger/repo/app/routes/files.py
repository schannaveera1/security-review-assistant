import os
import uuid

from flask import Blueprint, current_app, g, jsonify, request, send_file
from werkzeug.utils import secure_filename

from ..db import fetch_expense, get_db
from ..decorators import login_required

bp = Blueprint("files", __name__, url_prefix="/api/receipts")


@bp.post("/<int:expense_id>")
@login_required
def upload_receipt(expense_id):
    expense = fetch_expense(expense_id)
    if expense is None or expense["owner_id"] != g.user["id"]:
        return jsonify(error="not found"), 404
    upload = request.files["receipt"]
    name = f"{uuid.uuid4().hex}_{secure_filename(upload.filename)}"
    upload.save(os.path.join(current_app.config["UPLOAD_DIR"], name))
    get_db().execute("UPDATE expenses SET receipt_file = ? WHERE id = ?", (name, expense_id))
    get_db().commit()
    return jsonify(file=name), 201


@bp.get("/download")
@login_required
def download_receipt():
    name = request.args["file"]
    return send_file(os.path.join(current_app.config["UPLOAD_DIR"], name))
