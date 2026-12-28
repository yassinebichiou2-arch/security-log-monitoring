import json
import os
import sys
from datetime import datetime, timedelta, timezone
from unittest import mock

import fakeredis
import mongomock
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import rules_engine as engine  # noqa: E402
from worker import AlertWorker, Notifier, chart_png  # noqa: E402


class FakeES:
    """Elasticsearch simulé : renvoie les logs de connexion selon le statut demandé."""
    def __init__(self, docs):
        self.docs = docs

    def search(self, **kw):
        filters = kw["query"]["bool"]["filter"]
        status = [f["term"]["status"] for f in filters if "term" in f and "status" in f["term"]]
        if not status:            # requête du graphique : on renvoie un histogramme vide
            return {"aggregations": {"h": {"buckets": []}}}
        hits = [{"_id": str(i), "_source": d} for i, d in enumerate(self.docs) if d["status"] == status[0]]
        return {"hits": {"hits": hits}}


def ev(ip, status, country, user="root"):
    return {"@timestamp": datetime.now(timezone.utc).isoformat(), "event_type": "auth", "status": status,
            "source_ip": ip, "username": user, "geo": {"country_iso": country}}


@pytest.fixture
def make_worker():
    def _make(docs, es=None):
        r = fakeredis.FakeRedis(decode_responses=True)
        db = mongomock.MongoClient().logs_monitoring
        w = AlertWorker(es or FakeES(docs), db, r, Notifier(r, db, sleep=lambda s: None))
        w.seed()
        return w
    return _make


# ---------- règles de base (S6) ----------
def test_blocage_apres_5_echecs(make_worker):
    w = make_worker([ev("223.104.3.9", "failure", "CN") for _ in range(7)])
    assert w.run_once() == 1
    assert w.r.exists("blocked:223.104.3.9") and w.r.ttl("blocked:223.104.3.9") > 23 * 3600
    alert = w.db.alerts.find_one()
    assert alert["severity"] == "HIGH" and alert["type"] == "BRUTE_FORCE"
    assert alert["search"]["ip"] == "223.104.3.9"            # lien vers la recherche
    assert w.db.blocked_ips.find_one({"ip": "223.104.3.9"})["fail_count"] == 5


def test_4_echecs_pas_de_blocage(make_worker):
    w = make_worker([ev("1.1.1.1", "failure", "FR") for _ in range(4)])
    assert w.run_once() == 0 and not w.r.exists("blocked:1.1.1.1")


def test_logs_traites_une_seule_fois(make_worker):
    w = make_worker([ev("1.1.1.1", "failure", "FR") for _ in range(3)])
    w.run_once()
    w.run_once()
    assert w.r.get("fail:1.1.1.1") == "3"


def test_pays_non_autorise(make_worker):
    w = make_worker([ev("95.31.18.5", "success", "RU", "y.bichiou"), ev("41.226.12.5", "success", "TN")])
    assert w.run_once() == 1
    alert = w.db.alerts.find_one()
    assert alert["severity"] == "CRITICAL" and alert["country"] == "RU" and alert["status"] == "OPEN"


def test_notification_pubsub(make_worker):
    w = make_worker([ev("95.31.18.5", "success", "RU")])
    sub = w.r.pubsub()
    sub.subscribe("channel:alerts")
    sub.get_message(timeout=1)
    w.run_once()
    msg = sub.get_message(timeout=1)
    assert msg and "RU" in msg["data"]


# ---------- silencing, cooldown, snooze, escalade ----------
def test_silencing_meme_incident(make_worker):
    w = make_worker([])
    rule = w.rule("COUNTRY")
    assert w.raise_alert(rule, "bob@RU", "Connexion RU") is not None
    assert w.raise_alert(rule, "bob@RU", "Connexion RU") is None          # même incident ouvert : silence
    alert = w.db.alerts.find_one()
    assert w.db.alerts.count_documents({}) == 1 and alert["occurrences"] == 2


def test_cooldown_apres_resolution(make_worker):
    w = make_worker([])
    rule = w.rule("COUNTRY")
    w.raise_alert(rule, "bob@RU", "Connexion RU")
    w.db.alerts.update_many({}, {"$set": {"status": "RESOLVED"}})
    assert w.raise_alert(rule, "bob@RU", "Connexion RU") is None          # cooldown de 60 min
    w.r.delete(f"cooldown:{rule['_id']}:bob@RU")
    assert w.raise_alert(rule, "bob@RU", "Connexion RU") is not None      # cooldown expiré


def test_snooze_puis_reveil(make_worker):
    w = make_worker([])
    w.raise_alert(w.rule("COUNTRY"), "k", "test")
    past = datetime.now(timezone.utc) - timedelta(minutes=1)
    w.db.alerts.update_many({}, {"$set": {"status": "SNOOZED", "snoozed_until": past}})
    assert w.wake_snoozed() == 1 and w.db.alerts.find_one()["status"] == "OPEN"


def test_escalade_niveaux(make_worker):
    w = make_worker([])
    w.raise_alert(w.rule("BRUTE_FORCE"), "k", "attaque")                  # gravité HIGH
    w.db.alerts.update_many({}, {"$set": {"created_at": datetime.now(timezone.utc) - timedelta(minutes=20)}})
    assert w.escalate() == 1
    a = w.db.alerts.find_one()
    assert a["escalation_level"] == 2 and a["severity"] == "CRITICAL" and "Escalade" in a["comments"][0]["text"]
    w.db.alerts.update_many({}, {"$set": {"created_at": datetime.now(timezone.utc) - timedelta(minutes=70)}})
    assert w.escalate() == 1 and w.db.alerts.find_one()["escalation_level"] == 3
    assert w.escalate() == 0                                               # pas de double escalade


# ---------- règles personnalisées (moteur partagé) ----------
def rule(**kw):
    base = {"_id": "r1", "name": "Test", "type": "THRESHOLD", "threshold": 10, "window_min": 15, "severity": "HIGH",
            "cooldown_min": 0, "group_by": "", "pattern": "", "query": '{"term": {"level": "ERROR"}}', "active": True}
    base.update(kw)
    return base


def test_validation_regle():
    assert engine.validate_rule(rule()) is None
    assert "fenêtre" in engine.validate_rule(rule(window_min=7))
    assert "expression régulière" in engine.validate_rule(rule(type="PATTERN", pattern="([a-z"))
    assert "requête" in engine.validate_rule(rule(query="{pas du json"))


def test_seuil_numerique():
    es = mock.Mock()
    es.count.return_value = {"count": 42}
    res = engine.evaluate(es, "idx", rule())
    assert res["triggered"] and res["value"] == 42
    es.count.return_value = {"count": 3}
    assert not engine.evaluate(es, "idx", rule())["triggered"]


def test_seuil_par_ip():
    es = mock.Mock()
    es.search.return_value = {"aggregations": {"g": {"buckets": [{"key": "1.2.3.4", "doc_count": 25},
                                                                 {"key": "5.6.7.8", "doc_count": 2}]}}}
    res = engine.evaluate(es, "idx", rule(group_by="source_ip"))
    assert [f["key"] for f in res["findings"]] == ["source_ip=1.2.3.4"]


def test_motif_regex():
    es = mock.Mock()
    es.search.return_value = {"hits": {"hits": [{"_source": {"message": "IDS: sql_injection detected"}},
                                                {"_source": {"message": "Accepted password"}}]}}
    res = engine.evaluate(es, "idx", rule(type="PATTERN", pattern=r"sql_inj\w+", threshold=1))
    assert res["triggered"] and res["value"] == 1


def test_absence_de_logs():
    es = mock.Mock()
    es.count.return_value = {"count": 0}
    assert engine.evaluate(es, "idx", rule(type="SILENCE"))["findings"][0]["key"] == "silence"


def test_anomalie_de_volume():
    es = mock.Mock()
    buckets = [{"doc_count": 4}] * 24 + [{"doc_count": 40}]
    es.search.return_value = {"aggregations": {"h": {"buckets": buckets}}}
    assert engine.evaluate(es, "idx", rule(type="ANOMALY", threshold=3))["triggered"]


def test_regle_personnalisee_dans_le_worker(make_worker):
    es = mock.Mock()
    es.count.return_value = {"count": 50}
    es.search.return_value = {"hits": {"hits": []}, "aggregations": {"h": {"buckets": []}}}
    w = make_worker([], es=es)
    w.db.alert_rules.insert_one({k: v for k, v in rule().items() if k != "_id"})
    assert w.check_custom_rules() == 1
    assert w.check_custom_rules() == 0                                    # silencing au cycle suivant
    assert w.db.alerts.find_one({"type": "THRESHOLD"})["occurrences"] == 2


# ---------- notifications ----------
def test_webhook_formats_et_reessai(make_worker):
    w = make_worker([])
    alert = w.raise_alert(w.rule("COUNTRY"), "k", "Connexion RU", "1.2.3.4", "RU")
    n = w.notifier
    for kind, key in (("slack", "text"), ("discord", "content"), ("teams", "@type")):
        assert key in n.webhook_body(alert, {"webhook_type": kind})
    custom = n.webhook_body(alert, {"webhook_type": "generic", "webhook_payload": '{"alerte": "$message", "ip": "$source_ip"}'})
    assert custom == {"alerte": "Connexion RU", "ip": "1.2.3.4"}
    with mock.patch("worker.requests.post") as post:
        post.side_effect = [mock.Mock(status_code=500), mock.Mock(status_code=500), mock.Mock(status_code=200)]
        res = n.send_webhook(alert, {"webhook_url": "http://x", "webhook_type": "slack"})
    assert res == {"channel": "webhook", "ok": True, "attempts": 3}


def test_email_html_avec_graphique(make_worker):
    w = make_worker([])
    w.notifier.smtp_host = "mailpit"
    sent = []
    smtp = mock.MagicMock()
    smtp.__enter__.return_value.send_message.side_effect = sent.append
    with mock.patch("worker.smtplib.SMTP", return_value=smtp):
        w.raise_alert(w.rule("COUNTRY"), "k", "Connexion RU", "1.2.3.4", "RU", search={"ip": "1.2.3.4"})
    msg = sent[0]
    html = msg.get_body(("html",)).get_content()
    assert "search?ip=1.2.3.4" in html and msg["To"] == "soc@security.local"
    png = chart_png([("2026-12-10T10:00:00Z", 3), ("2026-12-10T10:01:00Z", 9)], "test")
    assert png.startswith(b"\x89PNG")
