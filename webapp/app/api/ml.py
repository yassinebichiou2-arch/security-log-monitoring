"""
Module I : Machine Learning — API de la page « Machine Learning ».
Les modèles tournent dans le worker (scikit-learn + Elasticsearch ML) ; ici on lit leurs résultats
dans MongoDB (collection ml_forecasts), on règle leurs paramètres (settings, _id "ml")
et on demande un réentraînement (clé Redis ml:retrain lue par le worker).
"""
from flask import jsonify, request

from . import api
from .common import audit, to_json
from .decorators import login_required
from ..services import mongo_service, redis_service

DEFAULTS = {"enabled": True, "history_days": 14, "horizon_h": 24, "alpha": 1.0, "interval_min": 10,
            "alert_enabled": True, "threshold": 20, "severity": "MEDIUM", "cooldown_min": 180, "es_ml_enabled": True}
LIMITS = {"history_days": (3, 90), "horizon_h": (6, 72), "alpha": (0.01, 100), "interval_min": (1, 1440),
          "threshold": (0, 100000), "cooldown_min": (0, 10080)}
SEVERITIES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]


def ml_settings():
    s = dict(DEFAULTS)
    s.update({k: v for k, v in (mongo_service.db.settings.find_one({"_id": "ml"}) or {}).items() if k != "_id"})
    return s


@api.get("/ml/forecast")
@login_required()
def ml_forecast():
    """Dernière prévision : historique, prévision Python avec intervalle, forecast et anomalies Elasticsearch ML."""
    doc = mongo_service.db.ml_forecasts.find_one(sort=[("created_at", -1)])
    pending = bool(redis_service.r.exists("ml:retrain"))
    if not doc:
        return jsonify(status="PENDING", settings=ml_settings(), retrain_pending=pending,
                       message="Aucune prévision pour l'instant : le worker calcule la première dans quelques minutes.")
    out = to_json(doc)
    out.update(settings=ml_settings(), retrain_pending=pending)
    return jsonify(out)


@api.get("/ml/runs")
@login_required()
def ml_runs():
    """Historique des entraînements : évolution de l'erreur du modèle (MAE) contre les références."""
    limit = min(int(request.args.get("limit", 30)), 100)
    docs = mongo_service.db.ml_forecasts.find({}, {"created_at": 1, "status": 1, "metrics": 1, "peak": 1,
                                                    "duration_ms": 1, "es_ml.available": 1, "alert": 1}
                                              ).sort("created_at", -1).limit(limit)
    return jsonify([{"created_at": d["created_at"].isoformat(), "status": d.get("status"),
                     "mae": (d.get("metrics") or {}).get("mae"),
                     "baseline_mae": min(filter(None, [(d.get("metrics") or {}).get("baseline_mean_mae"),
                                                       (d.get("metrics") or {}).get("baseline_seasonal_mae")]),
                                         default=None),
                     "peak": (d.get("peak") or {}).get("yhat"), "duration_ms": d.get("duration_ms"),
                     "es_ml": (d.get("es_ml") or {}).get("available", False), "alert": d.get("alert")}
                    for d in docs])


@api.post("/ml/train")
@login_required("analyste", "admin")
def ml_train():
    """Demande au worker de réentraîner les modèles tout de suite (au lieu d'attendre 10 min)."""
    redis_service.r.set("ml:retrain", 1, ex=3600)
    audit("ML_RETRAIN", "ml_forecasts")
    return jsonify(message="Réentraînement demandé : résultat dans 30 secondes environ", retrain_pending=True), 202


@api.get("/ml/settings")
@login_required()
def get_ml_settings():
    return jsonify(ml_settings())


def validate(body):
    clean = {}
    for key, (low, high) in LIMITS.items():
        if key in body:
            try:
                value = float(body[key]) if key == "alpha" else int(body[key])
            except (TypeError, ValueError):
                return None, f"{key} doit être un nombre"
            if not low <= value <= high:
                return None, f"{key} doit être entre {low} et {high}"
            clean[key] = value
    for key in ("enabled", "alert_enabled", "es_ml_enabled"):
        if key in body:
            clean[key] = bool(body[key])
    if "severity" in body:
        if body["severity"] not in SEVERITIES:
            return None, f"gravité : {', '.join(SEVERITIES)}"
        clean["severity"] = body["severity"]
    return clean, None


@api.put("/ml/settings")
@login_required("admin")
def put_ml_settings():
    clean, error = validate(request.get_json(silent=True) or {})
    if error:
        return jsonify(error=error), 400
    mongo_service.db.settings.update_one({"_id": "ml"}, {"$set": clean}, upsert=True)
    redis_service.r.set("ml:retrain", 1, ex=3600)          # les nouveaux paramètres s'appliquent tout de suite
    audit("UPDATE_ML_SETTINGS", "settings.ml", clean)
    return jsonify(ml_settings())
