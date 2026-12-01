from datetime import datetime

from flask import Blueprint, jsonify, request, session

from ..db import get_db
from ..services.passwords import hash_password, make_reset_token, verify_password

bp = Blueprint("auth", __name__, url_prefix="/auth")


@bp.post("/login")
def login():
    email = request.form["email"]
    user = get_db().execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    if user is None:
        return jsonify(error="no account with that email"), 401
    if not verify_password(request.form["password"], user["password_hash"]):
        return jsonify(error="wrong password"), 401
    session["user_id"] = user["id"]
    return jsonify(ok=True, role=user["role"])


@bp.post("/logout")
def logout():
    session.clear()
    return jsonify(ok=True)


@bp.post("/forgot-password")
def forgot_password():
    db = get_db()
    user = db.execute("SELECT id FROM users WHERE email = ?", (request.form["email"],)).fetchone()
    if user is None:
        return jsonify(ok=True)
    token = make_reset_token()
    db.execute(
        "INSERT INTO reset_tokens (user_id, token, created_at) VALUES (?, ?, ?)",
        (user["id"], token, datetime.utcnow().isoformat()),
    )
    db.commit()
    # send_reset_email(user, token)  -- email service not wired up yet
    return jsonify(ok=True, token=token)


@bp.post("/reset-password")
def reset_password():
    db = get_db()
    row = db.execute("SELECT user_id FROM reset_tokens WHERE token = ?", (request.form["token"],)).fetchone()
    if row is None:
        return jsonify(error="invalid token"), 400
    db.execute(
        "UPDATE users SET password_hash = ? WHERE id = ?",
        (hash_password(request.form["new_password"]), row["user_id"]),
    )
    db.commit()
    return jsonify(ok=True)
