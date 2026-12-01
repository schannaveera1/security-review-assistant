from flask import Blueprint, current_app, jsonify

from ..db import get_db

bp = Blueprint("debug", __name__, url_prefix="/debug")


@bp.get("/config")
def show_config():
    return jsonify({k: str(v) for k, v in current_app.config.items()})


@bp.get("/users")
def dump_users():
    rows = get_db().execute("SELECT id, email, role, password_hash FROM users").fetchall()
    return jsonify(users=[dict(r) for r in rows])
