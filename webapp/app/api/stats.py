import hashlib
import json

from flask import jsonify, request

from . import api
from .decorators import login_required
from ..services import es_service, mongo_service, redis_service


@api.get("/stats/overview")
@login_required()
def stats_overview():
    args = {k: request.args[k] for k in ("from", "to", "service") if request.args.get(k)}
    key = "cache:stats:" + hashlib.md5(json.dumps(args, sort_keys=True).encode()).hexdigest()
    cached = redis_service.cache_get(key)
    if cached:
        return jsonify(cached=True, **cached)
    data = es_service.overview(args)
    data.update(alert_kpis())
    redis_service.cache_set(key, data, ttl=60)
    return jsonify(cached=False, **data)


def alert_kpis():
    """KPI d'alerting : alertes ouvertes, IP bloquées et MTTR (temps moyen de résolution, en minutes)."""
    db = mongo_service.db
    resolved = list(db.alerts.find({"status": "RESOLVED"}, {"created_at": 1, "resolved_at": 1}))
    durations = [(a["resolved_at"] - a["created_at"]).total_seconds() / 60
                 for a in resolved if a.get("resolved_at") and a.get("created_at")]
    return {
        "alerts_open": db.alerts.count_documents({"status": {"$ne": "RESOLVED"}}),
        "alerts_total": db.alerts.count_documents({}),
        "blocked_ips": db.blocked_ips.count_documents({"unblocked_by": None}),
        "files_total": db.files.count_documents({}),
        "mttr_minutes": round(sum(durations) / len(durations), 1) if durations else None,
    }
