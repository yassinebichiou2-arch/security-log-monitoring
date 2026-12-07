from flask import current_app, g, jsonify, request
from werkzeug.security import check_password_hash

from . import api
from .decorators import COOKIE, login_required
from ..services import mongo_service, redis_service


@api.post("/auth/login")
def login():
    client_ip = request.headers.get("X-Forwarded-For", request.remote_addr or "").split(",")[0].strip()
    if redis_service.r.exists(f"blocked:{client_ip}"):
        return jsonify(error="Votre adresse IP est bloquée suite à trop d'échecs de connexion"), 403
    data = request.get_json(silent=True) or request.form
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    user = mongo_service.db.users.find_one({"username": username, "active": True})
    if not user or not check_password_hash(user["password_hash"], password):
        return jsonify(error="Identifiants invalides"), 401

    ttl = current_app.config["SESSION_TTL"]
    sid = redis_service.create_session(user, ttl)
    resp = jsonify(message="Connexion réussie", username=user["username"], role=user["role"], session_id=sid)
    resp.set_cookie(COOKIE, sid, max_age=ttl, httponly=True, samesite="Lax")
    return resp


@api.post("/auth/logout")
@login_required()
def logout():
    redis_service.delete_session(g.session_id)
    resp = jsonify(message="Déconnexion réussie")
    resp.delete_cookie(COOKIE)
    return resp


@api.get("/auth/me")
@login_required()
def me():
    return jsonify(username=g.user["username"], role=g.user["role"])
