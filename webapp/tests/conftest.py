import os
import sys
from unittest import mock

import fakeredis
import mongomock
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class FakeES:
    """Remplace Elasticsearch dans les tests : renvoie des réponses fixes."""
    last_search = None

    def count(self, **kw):
        return {"count": 42}

    def search(self, **kw):
        if "suggest" in kw:  # correction orthographique : "acepted" -> "accepted"
            text = kw["suggest"]["fix"]["text"]
            i = text.find("acepted")
            return {"suggest": {"fix": [{"text": "acepted", "offset": i, "length": 7,
                                         "options": [{"text": "accepted", "score": 0.85, "freq": 900}]}] if i >= 0 else []}}
        FakeES.last_search = kw
        if "denied_access" in kw.get("aggs", {}):  # rapport mensuel
            def b(d):
                return {"buckets": [{"key": k, "doc_count": v} for k, v in d.items()]}
            return {"hits": {"total": {"value": 2000}}, "aggregations": {
                "by_level": b({"INFO": 1100, "CRITICAL": 60}), "by_event_type": b({"auth": 1400}),
                "intrusions": {"types": b({"xss": 10})}, "auth": {"status": b({"success": 832, "failure": 568})},
                "top_failed_ips": {"ips": b({"95.31.18.117": 17})}, "countries": b({"TN": 600, "CN": 200}),
                "denied_access": {"doc_count": 12}}}
        if kw.get("size") == 0:
            def b(d):
                return {"buckets": [{"key": k, "doc_count": v} for k, v in d.items()]}
            return {"hits": {"total": {"value": 2000}}, "aggregations": {
                "by_level": b({"INFO": 1100, "WARNING": 760, "ERROR": 70, "CRITICAL": 70}),
                "by_event_type": b({"auth": 1400}), "by_service": b({"ssh": 400}), "by_country": b({"TN": 623}),
                "top_failed_ips": {"ips": b({"95.31.18.117": 17})},
                "auth": {"doc_count": 1400, "success": {"doc_count": 832}},
                "per_hour": {"buckets": [{"key_as_string": "2026-12-01T10:00:00Z", "doc_count": 5}]},
                "today": {"doc_count": 42},
                "failures_per_hour": {"h": {"buckets": [{"key_as_string": "2026-12-01T10:00:00Z", "doc_count": 3}]}},
                }}
        return {"hits": {"total": {"value": 1}, "hits": [
            {"_id": "abc", "_score": 2.5, "highlight": {"message": ["IDS: <mark>xss</mark>"]},
             "_source": {"@timestamp": "2026-12-01T10:00:00Z", "level": "CRITICAL",
                         "event_type": "intrusion", "message": "IDS: xss"}}]}}

    class cluster:
        @staticmethod
        def health():
            return {"status": "green"}


@pytest.fixture
def app(tmp_path):
    os.environ["LOGS_INPUT_DIR"] = str(tmp_path)
    os.environ["STAGING_DIR"] = str(tmp_path / "staging")
    os.environ["REPORTS_DIR"] = str(tmp_path / "reports")
    from app.services import es_service, mongo_service, redis_service
    fake_redis = fakeredis.FakeRedis(decode_responses=True)
    with mock.patch.object(mongo_service, "MongoClient", mongomock.MongoClient), \
         mock.patch.object(redis_service.redis_lib, "Redis", lambda **k: fake_redis), \
         mock.patch.object(es_service, "Elasticsearch", lambda *a, **k: FakeES()):
        import importlib
        from app import config
        importlib.reload(config)
        from app import create_app
        application = create_app(config.Config)
        application.config["TESTING"] = True
        yield application


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def login(client):
    def _login(username):
        r = client.post("/api/auth/login", json={"username": username, "password": "Passw0rd!"})
        assert r.status_code == 200
        return r
    return _login
