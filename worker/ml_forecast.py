"""
Module I : Machine Learning — prédiction des erreurs futures.

Deux moteurs fonctionnent côte à côte et sont comparés dans la page « Machine Learning » :

1. Modèle Python (scikit-learn), exécuté par ce worker toutes les 10 minutes :
   - série : nombre de logs ERROR + CRITICAL par heure sur les 14 derniers jours (paramétrable) (date_histogram Elasticsearch) ;
   - variables : profil horaire (24 indicatrices), jour de la semaine (7 indicatrices) et tendance linéaire ;
   - modèle : régression Ridge ; validation sur les 24 dernières heures contre deux références
     (moyenne et « même heure la veille ») ;
   - intervalle de confiance à 95 % : prévision ± 1,96 × écart-type des erreurs de validation ;
   - alerte préventive si le pic prévu dépasse le seuil (silencing, cooldown, email et webhook du worker).

2. Elasticsearch Machine Learning (licence d'essai) : job de détection d'anomalies « errors-hourly »
   (fonction count, bucket de 1 h) alimenté en continu par un datafeed, puis API _forecast sur 24 h.
   Le job est visible dans Kibana > Machine Learning > Single Metric Viewer.
"""
import logging
from datetime import datetime, timedelta, timezone

import numpy as np
from sklearn.linear_model import Ridge

log = logging.getLogger("ml")

ERROR_QUERY = {"terms": {"level": ["ERROR", "CRITICAL"]}}
JOB_ID = "errors-hourly"
DATAFEED_ID = "datafeed-errors-hourly"
DEFAULT_ML_SETTINGS = {
    "_id": "ml", "enabled": True, "history_days": 14, "horizon_h": 24, "alpha": 1.0, "interval_min": 10,
    "alert_enabled": True, "threshold": 20, "severity": "MEDIUM", "cooldown_min": 180, "es_ml_enabled": True,
}
MODEL_NAME = "Ridge (profil horaire + jour de la semaine + tendance)"


def utc_now():
    return datetime.now(timezone.utc)


def floor_hour(dt):
    return dt.replace(minute=0, second=0, microsecond=0)


def parse_ts(value):
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value / 1000, tz=timezone.utc)
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


# ---------- 1. Données ----------
def hourly_errors(es, index, days=30, end=None):
    """[(heure UTC, nombre d'erreurs)] pour chaque heure complète des `days` derniers jours (0 si aucune)."""
    end = floor_hour(end or utc_now())                 # l'heure en cours n'est pas encore complète
    start = end - timedelta(days=days)
    res = es.search(index=index, size=0, query={"bool": {"filter": [ERROR_QUERY, {"range": {"@timestamp": {
        "gte": start.isoformat(), "lt": end.isoformat()}}}]}}, aggs={"h": {"date_histogram": {
            "field": "@timestamp", "fixed_interval": "1h", "min_doc_count": 0, "time_zone": "UTC",
            "extended_bounds": {"min": start.isoformat(), "max": (end - timedelta(hours=1)).isoformat()}}}})
    counts = {floor_hour(parse_ts(b["key"])): b["doc_count"] for b in res["aggregations"]["h"]["buckets"]}
    hours = [start + timedelta(hours=i) for i in range(days * 24)]
    return [(h, counts.get(h, 0)) for h in hours]


# ---------- 2. Modèle ----------
def features(times, origin, span_hours):
    """Une ligne par heure : 24 indicatrices d'heure, 7 indicatrices de jour, tendance dans [0, 1]."""
    X = np.zeros((len(times), 24 + 7 + 1))
    for i, t in enumerate(times):
        X[i, t.hour] = 1
        X[i, 24 + t.weekday()] = 1
        X[i, 31] = (t - origin).total_seconds() / 3600 / max(span_hours, 1)
    return X


def _mae(a, b):
    return float(np.mean(np.abs(np.asarray(a, float) - np.asarray(b, float))))


def _rmse(a, b):
    return float(np.sqrt(np.mean((np.asarray(a, float) - np.asarray(b, float)) ** 2)))


def train_predict(series, horizon=24, alpha=1.0, holdout=24):
    """
    Entraîne le modèle sur la série horaire et prévoit les `horizon` prochaines heures.
    Renvoie un dict sérialisable : statut, métriques, prévision avec intervalle de confiance, profil horaire appris.
    """
    first = next((i for i, (_, v) in enumerate(series) if v), len(series))
    series = series[first:]               # les heures avant le tout premier log ne sont pas des observations
    times = [t for t, _ in series]
    y = np.array([v for _, v in series], dtype=float)
    if len(series) < 48 or y.sum() == 0:
        return {"status": "INSUFFICIENT_DATA", "n_points": len(series), "total_errors": int(y.sum()),
                "message": "Il faut au moins 48 heures d'historique contenant des erreurs pour entraîner le modèle."}
    origin, span = times[0], len(times)
    X = features(times, origin, span)

    # Validation : on cache les `holdout` dernières heures, on entraîne sur le reste, on compare
    holdout = holdout if len(series) >= 72 else 0
    metrics = {"n_points": len(series), "n_train": len(series) - holdout, "n_validation": holdout}
    if holdout:
        model = Ridge(alpha=alpha).fit(X[:-holdout], y[:-holdout])
        pred = np.clip(model.predict(X[-holdout:]), 0, None)
        truth = y[-holdout:]
        mean_baseline = np.full(holdout, y[:-holdout].mean())
        seasonal_baseline = y[-holdout - 24:-24] if len(y) >= holdout + 24 else mean_baseline
        residuals = truth - pred
        metrics.update(mae=_mae(truth, pred), rmse=_rmse(truth, pred),
                       baseline_mean_mae=_mae(truth, mean_baseline),
                       baseline_seasonal_mae=_mae(truth, seasonal_baseline))
        best_baseline = min(metrics["baseline_mean_mae"], metrics["baseline_seasonal_mae"])
        metrics["gain_vs_baseline_pct"] = round(100 * (1 - metrics["mae"] / best_baseline), 1) if best_baseline else None
        validation = [{"t": t.isoformat(), "y": float(a), "yhat": round(float(p), 2)}
                      for t, a, p in zip(times[-holdout:], truth, pred)]
    else:
        residuals, validation = None, []

    # Modèle final, entraîné sur tout l'historique
    model = Ridge(alpha=alpha).fit(X, y)
    fitted = model.predict(X)
    if residuals is None:
        residuals = y - fitted
    sigma = float(np.std(residuals)) or 1.0
    metrics["sigma"] = round(sigma, 3)
    metrics["r2_train"] = round(float(model.score(X, y)), 3)

    future = [times[-1] + timedelta(hours=i + 1) for i in range(horizon)]
    yhat = np.clip(model.predict(features(future, origin, span)), 0, None)
    forecast = [{"t": t.isoformat(), "yhat": round(float(v), 2), "lower": round(max(0.0, float(v) - 1.96 * sigma), 2),
                 "upper": round(float(v) + 1.96 * sigma, 2)} for t, v in zip(future, yhat)]
    peak = max(forecast, key=lambda f: f["yhat"])
    profile = [round(float(c), 3) for c in model.coef_[:24]]                      # effet de chaque heure de la journée
    return {
        "status": "OK", "model": MODEL_NAME, "alpha": alpha, "horizon_h": horizon,
        "metrics": {k: (round(v, 3) if isinstance(v, float) else v) for k, v in metrics.items()},
        "history": [{"t": t.isoformat(), "y": int(v)} for t, v in series[-7 * 24:]],
        "validation": validation, "forecast": forecast, "peak": peak,
        "hourly_profile": profile, "risk_hours": sorted(range(24), key=lambda h: -profile[h])[:3],
        "total_errors": int(y.sum()),
    }


# ---------- 3. Elasticsearch Machine Learning ----------
class EsMl:
    """Job de détection d'anomalies + forecast dans Elasticsearch (nécessite la licence d'essai)."""

    def __init__(self, es, index):
        self.es, self.index = es, index

    def body(self, res):
        return getattr(res, "body", res)

    def license(self):
        """Active la licence d'essai (30 jours) si la licence est « basic ». Renvoie le type de licence."""
        kind = self.body(self.es.license.get())["license"]["type"]
        if kind == "basic":
            res = self.body(self.es.license.post_start_trial(acknowledge=True))
            if res.get("trial_was_started"):
                log.info("Licence d'essai Elasticsearch activée (Machine Learning disponible 30 jours)")
                return "trial"
            raise RuntimeError(res.get("error_message") or "licence d'essai déjà utilisée sur ce cluster")
        return kind

    def ensure_job(self):
        """Crée (une seule fois) le job errors-hourly et son datafeed, puis les démarre."""
        try:
            self.es.ml.get_jobs(job_id=JOB_ID)
        except Exception:
            self.es.ml.put_job(job_id=JOB_ID, description="Nombre de logs ERROR/CRITICAL par heure",
                               analysis_config={"bucket_span": "1h", "detectors": [{
                                   "function": "count", "detector_description": "Erreurs par heure"}]},
                               data_description={"time_field": "@timestamp"},
                               analysis_limits={"model_memory_limit": "32mb"})
            self.es.ml.put_datafeed(datafeed_id=DATAFEED_ID, job_id=JOB_ID, indices=[self.index], query=ERROR_QUERY)
            log.info("Job Elasticsearch ML %s créé", JOB_ID)
        state = self.body(self.es.ml.get_job_stats(job_id=JOB_ID))["jobs"][0]["state"]
        if state != "opened":
            self.es.ml.open_job(job_id=JOB_ID)
        df = self.body(self.es.ml.get_datafeed_stats(datafeed_id=DATAFEED_ID))["datafeeds"][0]["state"]
        if df != "started":
            self.es.ml.start_datafeed(datafeed_id=DATAFEED_ID, start=(utc_now() - timedelta(days=30)).isoformat())

    def status(self):
        job = self.body(self.es.ml.get_job_stats(job_id=JOB_ID))["jobs"][0]
        df = self.body(self.es.ml.get_datafeed_stats(datafeed_id=DATAFEED_ID))["datafeeds"][0]
        counts = job.get("data_counts", {})
        return {"job_state": job["state"], "datafeed_state": df["state"],
                "processed_records": counts.get("processed_record_count", 0),
                "buckets": counts.get("bucket_count", 0),
                "latest_record": counts.get("latest_record_timestamp")}

    def start_forecast(self, hours=24):
        return self.body(self.es.ml.forecast(job_id=JOB_ID, duration=f"{hours}h", expires_in="7d"))["forecast_id"]

    def forecast_points(self, forecast_id):
        res = self.body(self.es.search(index=".ml-anomalies-*", size=500, sort=[{"timestamp": "asc"}], query={"bool": {
            "filter": [{"term": {"job_id": JOB_ID}}, {"term": {"result_type": "model_forecast"}},
                       {"term": {"forecast_id": forecast_id}}]}}))
        return [{"t": parse_ts(h["_source"]["timestamp"]).isoformat(),
                 "yhat": round(h["_source"]["forecast_prediction"], 2),
                 "lower": round(h["_source"]["forecast_lower"], 2), "upper": round(h["_source"]["forecast_upper"], 2)}
                for h in res["hits"]["hits"]]

    def anomalies(self, min_score=50, days=30):
        """Heures anormales détectées par le job (score d'anomalie 0-100)."""
        res = self.body(self.es.search(index=".ml-anomalies-*", size=200, sort=[{"record_score": "desc"}],
                                       query={"bool": {"filter": [
                                           {"term": {"job_id": JOB_ID}}, {"term": {"result_type": "record"}},
                                           {"range": {"record_score": {"gte": min_score}}},
                                           {"range": {"timestamp": {"gte": (utc_now() - timedelta(days=days)).isoformat()}}}]}}))
        out = []
        for h in res["hits"]["hits"]:
            s = h["_source"]
            out.append({"t": parse_ts(s["timestamp"]).isoformat(), "score": round(s["record_score"], 1),
                        "actual": (s.get("actual") or [None])[0], "typical": (s.get("typical") or [None])[0]})
        return sorted(out, key=lambda a: a["t"])


# ---------- 4. Orchestration dans le worker ----------
class MlForecaster:
    def __init__(self, worker, es_ml=None):
        self.w = worker
        self.es_ml = es_ml if es_ml is not None else EsMl(worker.es, worker.index)

    def settings(self):
        s = dict(DEFAULT_ML_SETTINGS)
        s.update(self.w.db.settings.find_one({"_id": "ml"}) or {})
        return s

    def seed(self):
        if not self.w.db.settings.find_one({"_id": "ml"}):
            self.w.db.settings.insert_one(dict(DEFAULT_ML_SETTINGS))
        self.w.db.ml_forecasts.create_index([("created_at", -1)])

    def due(self, s):
        """Vrai si l'intervalle est écoulé ou si un réentraînement a été demandé depuis l'interface."""
        if self.w.r.get("ml:retrain"):
            return True
        return not self.w.r.exists("ml:last_run")

    def run_es_ml(self, s):
        """Partie Elasticsearch ML : ne bloque jamais le modèle Python en cas d'échec."""
        if not s.get("es_ml_enabled", True):
            return {"available": False, "error": "désactivé dans les paramètres"}
        try:
            out = {"available": True, "license": self.es_ml.license()}
            self.es_ml.ensure_job()
            out.update(self.es_ml.status())
            previous = self.w.r.get("ml:es_forecast_id")
            if previous:
                out["forecast"] = self.es_ml.forecast_points(previous)
            if not self.w.r.exists("ml:es_forecast_recent"):       # un nouveau forecast par heure au plus
                try:
                    self.w.r.set("ml:es_forecast_id", self.es_ml.start_forecast(s["horizon_h"]))
                    self.w.r.setex("ml:es_forecast_recent", 3600, 1)
                except Exception as e:   # pas encore assez de données traitées par le job
                    out["forecast_error"] = str(e)
            out["anomalies"] = self.es_ml.anomalies()
            return out
        except Exception as e:
            log.warning("Elasticsearch ML indisponible : %s", e)
            return {"available": False, "error": str(e)}

    def run(self, force=False):
        s = self.settings()
        if not s.get("enabled", True) or not (force or self.due(s)):
            return None
        self.w.r.delete("ml:retrain")
        self.w.r.setex("ml:last_run", int(s["interval_min"]) * 60, 1)
        started = utc_now()
        series = hourly_errors(self.w.es, self.w.index, int(s["history_days"]))
        result = train_predict(series, int(s["horizon_h"]), float(s["alpha"]))
        result.update(created_at=started, duration_ms=round((utc_now() - started).total_seconds() * 1000, 1),
                      history_days=int(s["history_days"]), es_ml=self.run_es_ml(s), alert=None)
        if result["status"] == "OK" and s.get("alert_enabled", True):
            result["alert"] = self.check_alert(result, s)
        result["_id"] = self.w.db.ml_forecasts.insert_one(dict(result)).inserted_id
        old = [d["_id"] for d in self.w.db.ml_forecasts.find({}, {"_id": 1}).sort("created_at", -1).skip(100)]
        if old:
            self.w.db.ml_forecasts.delete_many({"_id": {"$in": old}})
        log.info("Prédiction ML : %s, pic prévu %s erreurs/h", result["status"],
                 (result.get("peak") or {}).get("yhat"))
        return result

    def check_alert(self, result, s):
        """Alerte préventive : le pic prévu dépasse le seuil (une seule alerte ouverte à la fois)."""
        peak = result["peak"]
        if peak["yhat"] <= s["threshold"]:
            return None
        when = parse_ts(peak["t"])
        rule = {"_id": "ml_forecast", "name": "Prédiction ML des erreurs", "type": "ML_FORECAST",
                "severity": s["severity"], "cooldown_min": s["cooldown_min"], "window_min": 60,
                "query": ERROR_QUERY, "threshold": s["threshold"]}
        message = (f"Prévision ML : jusqu'à {peak['yhat']:.0f} erreurs/h attendues le {when:%d/%m à %H:00} UTC "
                   f"(seuil {s['threshold']}, intervalle 95 % [{peak['lower']:.0f} ; {peak['upper']:.0f}])")
        search = {"level": "ERROR", "from": (when - timedelta(hours=24)).isoformat(), "to": when.isoformat()}
        alert = self.w.raise_alert(rule, "forecast", message, value=peak["yhat"], search=search)
        return str(alert["_id"]) if alert else "déjà ouverte ou en cooldown"
