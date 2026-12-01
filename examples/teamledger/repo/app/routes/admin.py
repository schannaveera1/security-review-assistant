import yaml
from flask import Blueprint, jsonify, request

from ..db import get_db
from ..decorators import role_required
from ..services.passwords import hash_password

bp = Blueprint("admin", __name__, url_prefix="/admin")


@bp.get("/users")
@role_required("admin")
def list_users():
    rows = get_db().execute("SELECT id, email, role, team_id FROM users").fetchall()
    return jsonify(users=[dict(r) for r in rows])


@bp.post("/users/<int:user_id>/role")
@role_required("admin")
def set_role(user_id):
    role = request.get_json()["role"]
    if role not in {"employee", "manager", "finance", "admin"}:
        return jsonify(error="unknown role"), 400
    get_db().execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))
    get_db().commit()
    return jsonify(ok=True)


@bp.post("/users/import")
@role_required("admin")
def import_users():
    """Bulk-create users from an uploaded YAML file exported by the HR system."""
    people = yaml.load(request.files["file"].read(), Loader=yaml.Loader)
    db = get_db()
    for p in people:
        db.execute(
            "INSERT INTO users (email, role, team_id, password_hash) VALUES (?, ?, ?, ?)",
            (p["email"], p.get("role", "employee"), p["team_id"], hash_password(p["initial_password"])),
        )
    db.commit()
    return jsonify(created=len(people))
