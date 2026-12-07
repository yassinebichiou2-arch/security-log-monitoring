from datetime import datetime, timezone

from flask import g, jsonify, request

from . import api
from .common import audit, oid, to_json
from .decorators import login_required
from ..services import mongo_service, redis_service

SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}


# ---------------- Alertes ----------------
@api.get("/alerts")
@login_required("analyste", "admin")
def list_alerts():
    query = {}
    for field in ("status", "severity", "type"):
        if request.args.get(field):
            query[field] = request.args[field].upper()
    docs = mongo_service.db.alerts.find(query).sort("created_at", -1).limit(200)
    return jsonify([to_json(d) for d in docs])


@api.patch("/alerts/<alert_id>")
@login_required("analyste", "admin")
def update_alert(alert_id):
    """Actions : {"action": "ack"} prise en charge, {"action": "resolve"} résolution, {"comment": "..."}."""
    _id = oid(alert_id)
    alert = mongo_service.db.alerts.find_one({"_id": _id}) if _id else None
    if not alert:
        return jsonify(error="Alerte introuvable"), 404
    data = request.get_json(silent=True) or {}
    update, now = {}, datetime.now(timezone.utc)
    action = data.get("action")
    if action == "ack":
        if alert["status"] != "OPEN":
            return jsonify(error=f"Alerte déjà au statut {alert['status']}"), 409
        update = {"status": "ACKNOWLEDGED", "ack_by": g.user["username"], "ack_at": now}
    elif action == "resolve":
        if alert["status"] == "RESOLVED":
            return jsonify(error="Alerte déjà résolue"), 409
        update = {"status": "RESOLVED", "resolved_at": now}
        if not alert.get("ack_by"):
            update.update(ack_by=g.user["username"], ack_at=now)
    elif action:
        return jsonify(error="Action inconnue (ack ou resolve)"), 400
    ops = {"$set": update} if update else {}
    if data.get("comment"):
        ops["$push"] = {"comments": {"by": g.user["username"], "text": data["comment"], "at": now}}
    if not ops:
        return jsonify(error="Rien à modifier"), 400
    mongo_service.db.alerts.update_one({"_id": _id}, ops)
    return jsonify(to_json(mongo_service.db.alerts.find_one({"_id": _id})))


# ---------------- IP bloquées ----------------
@api.get("/blocked-ips")
@login_required("analyste", "admin")
def list_blocked_ips():
    docs = mongo_service.db.blocked_ips.find({"unblocked_by": None}).sort("blocked_at", -1)
    result = []
    for d in docs:
        item = to_json(d)
        item["active"] = bool(redis_service.r.exists(f"blocked:{d['ip']}"))
        result.append(item)
    return jsonify(result)


@api.delete("/blocked-ips/<ip>")
@login_required("admin")
def unblock_ip(ip):
    res = mongo_service.db.blocked_ips.update_one(
        {"ip": ip, "unblocked_by": None},
        {"$set": {"unblocked_by": g.user["username"], "unblocked_at": datetime.now(timezone.utc)}})
    redis_service.r.delete(f"blocked:{ip}", f"fail:{ip}")
    if res.matched_count == 0:
        return jsonify(error="IP non bloquée"), 404
    audit("UNBLOCK_IP", ip)
    return jsonify(message=f"IP {ip} débloquée")


# ---------------- Liste blanche des pays ----------------
@api.get("/allowed-countries")
@login_required("admin")
def get_countries():
    return jsonify([to_json(c) for c in mongo_service.db.allowed_countries.find().sort("iso_code", 1)])


@api.put("/allowed-countries")
@login_required("admin")
def set_countries():
    """Remplace la liste : [{"iso_code": "TN", "name": "Tunisie"}, ...]"""
    data = request.get_json(silent=True)
    if not isinstance(data, list) or not all(isinstance(c, dict) and len(c.get("iso_code", "")) == 2 for c in data):
        return jsonify(error="Format attendu : liste de {iso_code (2 lettres), name}"), 400
    col = mongo_service.db.allowed_countries
    col.delete_many({})
    col.insert_many([{"iso_code": c["iso_code"].upper(), "name": c.get("name", "")} for c in data])
    audit("UPDATE_ALLOWED_COUNTRIES", ",".join(c["iso_code"].upper() for c in data))
    return get_countries()


# ---------------- Règles d'alerte ----------------
RULE_TYPES = {"BRUTE_FORCE", "COUNTRY"}


def _check_rule(data, partial=False):
    if not partial or "type" in data:
        if data.get("type") not in RULE_TYPES:
            return "type doit être BRUTE_FORCE ou COUNTRY"
    if "severity" in data and data["severity"] not in SEVERITIES:
        return "severity doit être LOW, MEDIUM, HIGH ou CRITICAL"
    for f in ("threshold", "window_min"):
        if f in data and (not isinstance(data[f], int) or data[f] < 0):
            return f"{f} doit être un entier positif"
    return None


@api.get("/alert-rules")
@login_required("admin")
def list_rules():
    return jsonify([to_json(r) for r in mongo_service.db.alert_rules.find()])


@api.post("/alert-rules")
@login_required("admin")
def create_rule():
    data = request.get_json(silent=True) or {}
    err = _check_rule(data)
    if err:
        return jsonify(error=err), 400
    rule = {"name": data.get("name", data["type"]), "type": data["type"], "threshold": data.get("threshold", 5),
            "window_min": data.get("window_min", 15), "severity": data.get("severity", "HIGH"),
            "active": data.get("active", True)}
    rule["_id"] = mongo_service.db.alert_rules.insert_one(dict(rule)).inserted_id
    audit("CREATE_ALERT_RULE", rule["name"], {"type": rule["type"], "threshold": rule["threshold"]})
    return jsonify(to_json(rule)), 201


@api.put("/alert-rules/<rule_id>")
@login_required("admin")
def update_rule(rule_id):
    _id = oid(rule_id)
    data = {k: v for k, v in (request.get_json(silent=True) or {}).items()
            if k in ("name", "type", "threshold", "window_min", "severity", "active")}
    err = _check_rule(data, partial=True)
    if err:
        return jsonify(error=err), 400
    res = mongo_service.db.alert_rules.update_one({"_id": _id}, {"$set": data}) if _id and data else None
    if not res or res.matched_count == 0:
        return jsonify(error="Règle introuvable ou rien à modifier"), 404
    audit("UPDATE_ALERT_RULE", rule_id, data)
    return jsonify(to_json(mongo_service.db.alert_rules.find_one({"_id": _id})))
