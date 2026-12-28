"""Tests du module I (Machine Learning) : données, modèle, Elasticsearch ML et alerte préventive."""
import math
import os
import sys
from datetime import datetime, timedelta, timezone

import fakeredis
import mongomock
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import ml_forecast as ml  # noqa: E402
from worker import AlertWorker, Notifier  # noqa: E402

END = datetime(2026, 12, 28, 12, tzinfo=timezone.utc)


def daily_series(days=14, noise=True, end=END):
    """Série réaliste : peu d'erreurs la nuit, un pic à 10 h et à 15 h, un peu plus en semaine."""
    start = end - timedelta(days=days)
    out = []
    for i in range(days * 24):
        t = start + timedelta(hours=i)
        base = 2 + 12 * math.exp(-((t.hour - 10) ** 2) / 4) + 8 * math.exp(-((t.hour - 15) ** 2) / 3)
        base *= 1.2 if t.weekday() < 5 else 0.6
        out.append((t, max(0, round(base + ((i * 7919) % 5 - 2 if noise else 0)))))
    return out


class HistogramES:
    """Elasticsearch simulé : date_histogram des erreurs + appels ML enregistrés."""
    def __init__(self, series, ml_api=None, license_type="basic"):
        self.series, self.calls = series, []
        self.ml = ml_api or FakeMlApi(self.calls)
        self.license = FakeLicense(license_type, self.calls)

    def search(self, **kw):
        self.calls.append(("search", kw))
        if kw.get("index") == ".ml-anomalies-*":
            rt = [f["term"]["result_type"] for f in kw["query"]["bool"]["filter"] if "term" in f and "result_type" in f["term"]][0]
            if rt == "model_forecast":
                return {"hits": {"hits": [{"_source": {"timestamp": 1798459200000, "forecast_prediction": 9.5,
                                                       "forecast_lower": 4.1, "forecast_upper": 14.9}}]}}
            return {"hits": {"hits": [{"_source": {"timestamp": 1798448400000, "record_score": 87.2,
                                                   "actual": [42], "typical": [6.3]}}]}}
        if "aggs" in kw and "h" in kw["aggs"] and kw["aggs"]["h"]["date_histogram"]["fixed_interval"] == "1h":
            return {"aggregations": {"h": {"buckets": [
                {"key": int(t.timestamp() * 1000), "doc_count": v} for t, v in self.series]}}}
        return {"aggregations": {"h": {"buckets": []}}, "hits": {"hits": []}}

    def count(self, **kw):
        return {"count": 0}


class FakeLicense:
    def __init__(self, kind, calls):
        self.kind, self.calls = kind, calls

    def get(self):
        return {"license": {"type": self.kind}}

    def post_start_trial(self, acknowledge):
        self.calls.append(("start_trial", acknowledge))
        self.kind = "trial"
        return {"trial_was_started": True}


class FakeMlApi:
    def __init__(self, calls):
        self.calls, self.created, self.state, self.df = calls, False, "closed", "stopped"

    def get_jobs(self, job_id):
        if not self.created:
            raise RuntimeError("resource_not_found_exception")
        return {"jobs": [{"job_id": job_id}]}

    def put_job(self, **kw):
        self.calls.append(("put_job", kw))
        self.created = True

    def put_datafeed(self, **kw):
        self.calls.append(("put_datafeed", kw))

    def get_job_stats(self, job_id):
        return {"jobs": [{"state": self.state, "data_counts": {"processed_record_count": 1200, "bucket_count": 336}}]}

    def open_job(self, job_id):
        self.calls.append(("open_job", job_id))
        self.state = "opened"

    def get_datafeed_stats(self, datafeed_id):
        return {"datafeeds": [{"state": self.df}]}

    def start_datafeed(self, datafeed_id, start):
        self.calls.append(("start_datafeed", start))
        self.df = "started"

    def forecast(self, job_id, duration, expires_in):
        self.calls.append(("forecast", duration))
        return {"forecast_id": "fc-1"}


@pytest.fixture
def make_ml():
    def _make(series, threshold=20, **kw):
        es = HistogramES(series, **kw)
        r = fakeredis.FakeRedis(decode_responses=True)
        db = mongomock.MongoClient().logs_monitoring
        w = AlertWorker(es, db, r, Notifier(r, db, sleep=lambda s: None))
        w.seed()
        f = ml.MlForecaster(w)
        f.seed()
        db.settings.update_one({"_id": "ml"}, {"$set": {"threshold": threshold}})
        return f
    return _make


# ---------- données ----------
def test_serie_horaire_complete_avec_zeros():
    es = HistogramES([(END - timedelta(hours=3), 5)])
    series = ml.hourly_errors(es, "logs-security-*", days=2, end=END + timedelta(minutes=40))
    assert len(series) == 48 and series[-1][0] == END - timedelta(hours=1)    # l'heure en cours est exclue
    assert dict(series)[END - timedelta(hours=3)] == 5 and sum(v for _, v in series) == 5
    query = es.calls[0][1]["query"]["bool"]["filter"][0]
    assert query == {"terms": {"level": ["ERROR", "CRITICAL"]}}


# ---------- modèle ----------
def test_modele_apprend_le_profil_horaire():
    r = ml.train_predict(daily_series(), horizon=24)
    assert r["status"] == "OK" and len(r["forecast"]) == 24
    m = r["metrics"]
    assert m["mae"] < m["baseline_mean_mae"]                      # meilleur que la moyenne
    assert 10 in r["risk_hours"] or 15 in r["risk_hours"]          # les heures de pic sont retrouvées
    assert parse(r["peak"]["t"]).hour in (9, 10, 11, 14, 15, 16)
    for f in r["forecast"]:
        assert 0 <= f["lower"] <= f["yhat"] <= f["upper"]          # intervalle de confiance cohérent


def test_donnees_insuffisantes():
    assert ml.train_predict([(END, 3)] * 10)["status"] == "INSUFFICIENT_DATA"
    assert ml.train_predict([(t, 0) for t, _ in daily_series(days=5)])["status"] == "INSUFFICIENT_DATA"


def parse(s):
    return datetime.fromisoformat(s)


# ---------- orchestration, Elasticsearch ML et alerte ----------
def test_execution_complete_et_alerte_preventive(make_ml):
    f = make_ml(daily_series(end=ml.floor_hour(ml.utc_now())), threshold=5)
    result = f.run()
    assert result["status"] == "OK" and result["alert"]
    doc = f.w.db.ml_forecasts.find_one()
    assert doc["forecast"] and doc["es_ml"]["available"] and doc["es_ml"]["license"] == "trial"
    alert = f.w.db.alerts.find_one({"type": "ML_FORECAST"})
    assert alert["severity"] == "MEDIUM" and "Prévision ML" in alert["message"] and alert["search"]["level"] == "ERROR"
    calls = [c[0] for c in f.w.es.calls]
    assert calls.count("put_job") == 1 and "start_trial" in calls and "forecast" in calls and "start_datafeed" in calls
    # 2e exécution forcée : le forecast ES précédent est lu, pas de 2e alerte (silencing)
    second = f.run(force=True)
    assert second["es_ml"]["forecast"][0]["yhat"] == 9.5 and second["es_ml"]["anomalies"][0]["score"] == 87.2
    assert f.w.db.alerts.count_documents({"type": "ML_FORECAST"}) == 1
    assert f.w.db.alerts.find_one({"type": "ML_FORECAST"})["occurrences"] == 2


def test_pas_d_alerte_sous_le_seuil_et_intervalle(make_ml):
    f = make_ml(daily_series(end=ml.floor_hour(ml.utc_now())), threshold=500)
    assert f.run()["alert"] is None
    assert f.run() is None                      # intervalle de 10 min pas écoulé
    f.w.r.set("ml:retrain", 1)                  # bouton « Réentraîner » de l'interface
    assert f.run() is not None and not f.w.r.exists("ml:retrain")


def test_es_ml_indisponible_ne_bloque_pas_python(make_ml):
    class BrokenLicense(FakeLicense):
        def post_start_trial(self, acknowledge):
            return {"trial_was_started": False, "error_message": "Operation failed: Trial was already activated."}
    f = make_ml(daily_series(end=ml.floor_hour(ml.utc_now())), threshold=500)
    f.w.es.license = BrokenLicense("basic", [])
    result = f.run()
    assert result["status"] == "OK" and result["es_ml"]["available"] is False
    assert "already activated" in result["es_ml"]["error"]
