import json
from collections import Counter
from datetime import datetime, timedelta, timezone
from string import Template

from flask import g, jsonify, request

from . import api
from .common import audit, oid, to_json
from .decorators import login_required
from ..services import es_service, mongo_service, redis_service
from ..services import rules_engine as engine

ACTIVE = ["OPEN", "ACKNOWLEDGED", "SNOOZED"]
SNOOZE_MINUTES = [15, 30, 60, 240, 1440]


def _utc(dt):
    return dt.replace(tzinfo=timezone.utc) if dt and dt.tzinfo is None else dt


# ---------------- Alertes ----------------
@api.get("/alerts")
@login_required("analyste", "admin")
def list_alerts():
    query = {}
    status = request.args.get("status", "").upper()
    if status == "ACTIVE":
        query["status"] = {"$in": ACTIVE}
    elif status and status != "ALL":
        query["status"] = status
    for field in ("severity", "type"):
        if request.args.get(field):
            query[field] = request.args[field].upper()
    limit = min(int(request.args.get("limit", 200)), 1000)
    docs = mongo_service.db.alerts.find(query).sort("created_at", -1).limit(limit)
    return jsonify([to_json(d) for d in docs])


@api.get("/alerts/stats")
@login_required("analyste", "admin")
def alerts_stats():
    """Statistiques du tableau de bord des alertes : par jour, top 10, MTTR, gravité."""
    db = mongo_service.db
    since = datetime.now(timezone.utc) - timedelta(days=14)
    recent = list(db.alerts.find({"created_at": {"$gte": since}}, {"created_at": 1}))
    per_day = Counter(_utc(a["created_at"]).strftime("%Y-%m-%d") for a in recent)
    days = [(since + timedelta(days=i + 1)).strftime("%Y-%m-%d") for i in range(14)]
    alerts = list(db.alerts.find({}, {"rule_name": 1, "type": 1, "source_ip": 1, "severity": 1, "status": 1,
                                      "created_at": 1, "resolved_at": 1, "escalation_level": 1, "occurrences": 1}))
    top_rules = Counter()
    for a in alerts:
        top_rules[a.get("rule_name") or a.get("type")] += a.get("occurrences", 1)
    top_ips = Counter(a["source_ip"] for a in alerts if a.get("source_ip"))
    durations = [(_utc(a["resolved_at"]) - _utc(a["created_at"])).total_seconds() / 60
                 for a in alerts if a.get("resolved_at") and a.get("created_at")]
    return jsonify(
        per_day=[{"day": d, "count": per_day.get(d, 0)} for d in days],
        top_rules=[{"name": k, "count": v} for k, v in top_rules.most_common(10)],
        top_ips=[{"ip": k, "count": v} for k, v in top_ips.most_common(10)],
        by_severity=dict(Counter(a["severity"] for a in alerts if a.get("status") in ACTIVE)),
        by_status=dict(Counter(a.get("status") for a in alerts)),
        active=sum(1 for a in alerts if a.get("status") in ACTIVE),
        escalated=sum(1 for a in alerts if a.get("status") in ACTIVE and a.get("escalation_level", 1) > 1),
        total=len(alerts),
        mttr_minutes=round(sum(durations) / len(durations), 1) if durations else None,
    )


@api.patch("/alerts/<alert_id>")
@login_required("analyste", "admin")
def update_alert(alert_id):
    """Actions : ack (vu), resolve (résolue), snooze (pause, minutes), reopen ; et/ou un commentaire."""
    _id = oid(alert_id)
    alert = mongo_service.db.alerts.find_one({"_id": _id}) if _id else None
    if not alert:
        return jsonify(error="Alerte introuvable"), 404
    data = request.get_json(silent=True) or {}
    update, now = {}, datetime.now(timezone.utc)
    action = data.get("action")
    if action == "ack":
        if alert["status"] not in ("OPEN", "SNOOZED"):
            return jsonify(error=f"Alerte déjà au statut {alert['status']}"), 409
        update = {"status": "ACKNOWLEDGED", "ack_by": g.user["username"], "ack_at": now, "snoozed_until": None}
    elif action == "resolve":
        if alert["status"] == "RESOLVED":
            return jsonify(error="Alerte déjà résolue"), 409
        update = {"status": "RESOLVED", "resolved_at": now, "snoozed_until": None}
        if not alert.get("ack_by"):
            update.update(ack_by=g.user["username"], ack_at=now)
    elif action == "snooze":
        minutes = data.get("minutes")
        if minutes not in SNOOZE_MINUTES:
            return jsonify(error=f"Durée de pause : {SNOOZE_MINUTES} minutes"), 400
        if alert["status"] == "RESOLVED":
            return jsonify(error="Une alerte résolue ne peut pas être mise en pause"), 409
        update = {"status": "SNOOZED", "snoozed_until": now + timedelta(minutes=minutes), "snoozed_by": g.user["username"]}
    elif action == "reopen":
        update = {"status": "OPEN", "resolved_at": None, "snoozed_until": None, "escalation_ref": now}
    elif action:
        return jsonify(error="Action inconnue (ack, resolve, snooze, reopen)"), 400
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
RULE_FIELDS = ("name", "description", "type", "query", "threshold", "window_min", "severity", "cooldown_min",
               "group_by", "pattern", "active")


def _normalize(data, base=None):
    """Complète une règle avec les valeurs par défaut et formate la requête Elasticsearch."""
    rule = {"description": "", "query": "", "threshold": 0, "window_min": 15, "severity": "HIGH",
            "cooldown_min": 30, "group_by": "", "pattern": "", "active": True}
    rule.update(base or {})
    rule.update({k: v for k, v in data.items() if k in RULE_FIELDS})
    for f in ("threshold", "window_min", "cooldown_min"):
        if isinstance(rule.get(f), str) and rule[f].strip().lstrip("-").replace(".", "", 1).isdigit():
            rule[f] = float(rule[f]) if "." in rule[f] else int(rule[f])
    if isinstance(rule.get("query"), dict):
        rule["query"] = json.dumps(rule["query"], indent=2, ensure_ascii=False)
    return rule


@api.get("/alert-rules")
@login_required("admin")
def list_rules():
    return jsonify([to_json(r) for r in mongo_service.db.alert_rules.find()])


@api.post("/alert-rules/test")
@login_required("admin")
def test_rule():
    """Évalue une règle sur les données actuelles, sans la créer ni envoyer d'alerte."""
    rule = _normalize(request.get_json(silent=True) or {})
    rule.setdefault("name", "Règle de test")
    err = engine.validate_rule(rule)
    if err:
        return jsonify(error=err), 400
    allowed = [c["iso_code"] for c in mongo_service.db.allowed_countries.find()]
    try:
        result = engine.evaluate(es_service.es, es_service.INDEX, rule, allowed)
    except Exception as e:
        return jsonify(error=f"Erreur Elasticsearch : {e}"), 400
    result["findings"] = result["findings"][:10]
    result["es_query"] = engine.window_filter(rule, engine.now_utc())
    return jsonify(result)


@api.post("/alert-rules")
@login_required("admin")
def create_rule():
    rule = _normalize(request.get_json(silent=True) or {})
    err = engine.validate_rule(rule)
    if err:
        return jsonify(error=err), 400
    rule["created_by"] = g.user["username"]
    rule["_id"] = mongo_service.db.alert_rules.insert_one(dict(rule)).inserted_id
    audit("CREATE_ALERT_RULE", rule["name"], {"type": rule["type"], "threshold": rule["threshold"]})
    return jsonify(to_json(rule)), 201


@api.put("/alert-rules/<rule_id>")
@login_required("admin")
def update_rule(rule_id):
    _id = oid(rule_id)
    current = mongo_service.db.alert_rules.find_one({"_id": _id}) if _id else None
    if not current:
        return jsonify(error="Règle introuvable"), 404
    rule = _normalize(request.get_json(silent=True) or {}, base={k: v for k, v in current.items() if k != "_id"})
    err = engine.validate_rule(rule)
    if err:
        return jsonify(error=err), 400
    mongo_service.db.alert_rules.update_one({"_id": _id}, {"$set": rule})
    audit("UPDATE_ALERT_RULE", rule["name"], {k: rule[k] for k in ("threshold", "window_min", "severity", "active")})
    return jsonify(to_json(mongo_service.db.alert_rules.find_one({"_id": _id})))


@api.delete("/alert-rules/<rule_id>")
@login_required("admin")
def delete_rule(rule_id):
    _id = oid(rule_id)
    rule = mongo_service.db.alert_rules.find_one({"_id": _id}) if _id else None
    if not rule:
        return jsonify(error="Règle introuvable"), 404
    if rule["type"] in ("BRUTE_FORCE", "COUNTRY"):
        return jsonify(error="Règle système : désactivez-la plutôt que de la supprimer"), 409
    mongo_service.db.alert_rules.delete_one({"_id": _id})
    audit("DELETE_ALERT_RULE", rule["name"])
    return jsonify(message="Règle supprimée")


# ---------------- Paramètres des notifications ----------------
SETTINGS_FIELDS = ("email_to_l1", "email_to_l2", "email_to_l3", "email_subject", "email_template",
                   "webhook_url", "webhook_type", "webhook_payload", "escalation_l2_min", "escalation_l3_min")
SETTINGS_DEFAULTS = {"email_to_l1": "soc@security.local", "email_to_l2": "soc-lead@security.local",
                     "email_to_l3": "rssi@security.local", "email_subject": "[SOC][$severity] $message",
                     "email_template": "", "webhook_url": "", "webhook_type": "generic", "webhook_payload": "",
                     "escalation_l2_min": 15, "escalation_l3_min": 60}


@api.get("/settings/notifications")
@login_required("admin")
def get_settings():
    s = dict(SETTINGS_DEFAULTS)
    s.update({k: v for k, v in (mongo_service.db.settings.find_one({"_id": "notifications"}) or {}).items() if k != "_id"})
    return jsonify(s)


@api.put("/settings/notifications")
@login_required("admin")
def set_settings():
    data = {k: v for k, v in (request.get_json(silent=True) or {}).items() if k in SETTINGS_FIELDS}
    if data.get("webhook_type", "generic") not in ("generic", "slack", "discord", "teams"):
        return jsonify(error="webhook_type : generic, slack, discord ou teams"), 400
    if data.get("webhook_url") and not str(data["webhook_url"]).startswith(("http://", "https://")):
        return jsonify(error="L'URL du webhook doit commencer par http:// ou https://"), 400
    if data.get("webhook_payload"):
        try:
            json.loads(Template(data["webhook_payload"]).safe_substitute(
                {k: "x" for k in ("severity", "rule", "message", "source_ip", "country", "username",
                                  "created_at", "link", "escalation", "occurrences", "color")}))
        except json.JSONDecodeError as e:
            return jsonify(error=f"Payload JSON invalide : {e}"), 400
    try:
        l2, l3 = int(data.get("escalation_l2_min", 15)), int(data.get("escalation_l3_min", 60))
    except (TypeError, ValueError):
        return jsonify(error="Délais d'escalade : nombres entiers de minutes"), 400
    if not 0 < l2 < l3:
        return jsonify(error="Le niveau 3 doit arriver après le niveau 2"), 400
    data.update(escalation_l2_min=l2, escalation_l3_min=l3)
    mongo_service.db.settings.update_one({"_id": "notifications"}, {"$set": data}, upsert=True)
    audit("UPDATE_NOTIFICATION_SETTINGS", "notifications", {k: v for k, v in data.items() if k != "email_template"})
    return get_settings()
