import os
import sys
from datetime import datetime, timezone

import fakeredis
import mongomock
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from worker import AlertWorker, Notifier  # noqa: E402


class FakeES:
    def __init__(self, docs):
        self.docs = docs

    def search(self, **kw):
        status = [f["term"]["status"] for f in kw["query"]["bool"]["filter"] if "term" in f and "status" in f["term"]][0]
        hits = [{"_id": str(i), "_source": d} for i, d in enumerate(self.docs) if d["status"] == status]
        return {"hits": {"hits": hits}}


def ev(ip, status, country, user="root"):
    return {"@timestamp": datetime.now(timezone.utc).isoformat(), "event_type": "auth", "status": status,
            "source_ip": ip, "username": user, "geo": {"country_iso": country}}


@pytest.fixture
def make_worker():
    def _make(docs):
        r = fakeredis.FakeRedis(decode_responses=True)
        db = mongomock.MongoClient().logs_monitoring
        w = AlertWorker(FakeES(docs), db, r, Notifier(r))
        w.seed()
        return w
    return _make


def test_blocage_apres_5_echecs(make_worker):
    w = make_worker([ev("223.104.3.9", "failure", "CN") for _ in range(7)])
    assert w.run_once() == 1                               # une seule alerte, pas une par échec
    assert w.r.exists("blocked:223.104.3.9")
    assert w.r.ttl("blocked:223.104.3.9") > 23 * 3600      # bloquée pour 24 h
    alert = w.db.alerts.find_one()
    assert alert["severity"] == "HIGH" and alert["type"] == "BRUTE_FORCE"
    assert w.db.blocked_ips.find_one({"ip": "223.104.3.9"})["fail_count"] == 5


def test_4_echecs_pas_de_blocage(make_worker):
    w = make_worker([ev("1.1.1.1", "failure", "FR") for _ in range(4)])
    assert w.run_once() == 0 and not w.r.exists("blocked:1.1.1.1")


def test_logs_traites_une_seule_fois(make_worker):
    w = make_worker([ev("1.1.1.1", "failure", "FR") for _ in range(3)])
    w.run_once()
    w.run_once()                                           # mêmes logs relus : ne doivent pas recompter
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
    sub.get_message(timeout=1)                             # message de confirmation d'abonnement
    w.run_once()
    msg = sub.get_message(timeout=1)
    assert msg and "RU" in msg["data"]
