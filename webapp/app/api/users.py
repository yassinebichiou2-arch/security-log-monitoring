from datetime import datetime, timezone

from flask import jsonify, request
from pymongo.errors import DuplicateKeyError
from werkzeug.security import generate_password_hash

from . import api
from .common import audit, oid, to_json
from .decorators import login_required
from ..services import mongo_service

ROLES = {"admin", "analyste", "auditeur"}


def _public(user):
    user = to_json(user)
    user.pop("password_hash", None)
    return user


@api.get("/users")
@login_required("admin")
def list_users():
    return jsonify([_public(u) for u in mongo_service.db.users.find().sort("username", 1)])


@api.post("/users")
@login_required("admin")
def create_user():
    data = request.get_json(silent=True) or {}
    if not data.get("username") or len(data.get("password", "")) < 8 or data.get("role") not in ROLES:
        return jsonify(error="username, password (8 caractères min) et role (admin, analyste, auditeur) requis"), 400
    user = {"username": data["username"], "email": data.get("email", ""),
            "password_hash": generate_password_hash(data["password"]), "role": data["role"],
            "active": True, "created_at": datetime.now(timezone.utc)}
    try:
        user["_id"] = mongo_service.db.users.insert_one(dict(user)).inserted_id
    except DuplicateKeyError:
        return jsonify(error="Ce nom d'utilisateur existe déjà"), 409
    audit("CREATE_USER", user["username"], {"role": user["role"]})
    return jsonify(_public(user)), 201


@api.put("/users/<user_id>")
@login_required("admin")
def update_user(user_id):
    data = request.get_json(silent=True) or {}
    update = {k: data[k] for k in ("email", "active") if k in data}
    if "role" in data:
        if data["role"] not in ROLES:
            return jsonify(error="Rôle inconnu"), 400
        update["role"] = data["role"]
    if data.get("password"):
        if len(data["password"]) < 8:
            return jsonify(error="Mot de passe trop court (8 caractères min)"), 400
        update["password_hash"] = generate_password_hash(data["password"])
    _id = oid(user_id)
    res = mongo_service.db.users.update_one({"_id": _id}, {"$set": update}) if _id and update else None
    if not res or res.matched_count == 0:
        return jsonify(error="Utilisateur introuvable ou rien à modifier"), 404
    audit("UPDATE_USER", user_id, {k: v for k, v in update.items() if k != "password_hash"})
    return jsonify(_public(mongo_service.db.users.find_one({"_id": _id})))
