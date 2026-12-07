"""
Moteur d'alerting (S6) - Security Log Monitoring Platform.

Toutes les CHECK_INTERVAL secondes (30 s par défaut), le worker :
  1. lit dans Elasticsearch les nouvelles connexions (event_type = auth) ;
  2. BRUTE_FORCE : cumule les échecs par IP dans Redis (fail:<ip>, TTL = fenêtre de la règle).
     Au seuil (5 par défaut), l'IP est bloquée 24 h (blocked:<ip> + collection blocked_ips),
     une alerte HIGH est créée et le SOC est notifié ;
  3. COUNTRY : toute connexion réussie depuis un pays absent de la liste blanche
     (collection allowed_countries) crée une alerte CRITICAL et une notification.
Les notifications partent par email (SMTP), webhook et Redis Pub/Sub (channel:alerts).
"""
import json
import logging
import os
import smtplib
import time
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage

import redis
import requests
from elasticsearch import Elasticsearch
from pymongo import MongoClient

logging.basicConfig(level=logging.INFO, format="%(asctime)s [worker] %(levelname)s %(message)s")
log = logging.getLogger("worker")

DEFAULT_RULES = [
    {"name": "Brute force (échecs de connexion)", "type": "BRUTE_FORCE", "threshold": 5,
     "window_min": 15, "severity": "HIGH", "active": True},
    {"name": "Connexion depuis un pays non autorisé", "type": "COUNTRY", "threshold": 1,
     "window_min": 0, "severity": "CRITICAL", "active": True},
]
DEFAULT_COUNTRIES = [{"iso_code": "TN", "name": "Tunisie"}, {"iso_code": "FR", "name": "France"}]
BLOCK_TTL = 24 * 3600


def now():
    return datetime.now(timezone.utc)


class Notifier:
    def __init__(self, r, smtp_host=None, smtp_port=25, mail_from=None, mail_to=None, webhook_url=None):
        self.r, self.smtp_host, self.smtp_port = r, smtp_host, smtp_port
        self.mail_from, self.mail_to, self.webhook_url = mail_from, mail_to, webhook_url

    def send(self, alert):
        payload = {k: (v.isoformat() if isinstance(v, datetime) else str(v) if k in ("_id", "rule_id") else v)
                   for k, v in alert.items()}
        self.r.publish("channel:alerts", json.dumps(payload))          # temps réel (WebSocket en S7)
        if self.smtp_host and self.mail_to:
            try:
                msg = EmailMessage()
                msg["Subject"] = f"[SOC][{alert['severity']}] {alert['message']}"
                msg["From"], msg["To"] = self.mail_from, self.mail_to
                msg.set_content(json.dumps(payload, indent=2, ensure_ascii=False))
                with smtplib.SMTP(self.smtp_host, self.smtp_port, timeout=10) as s:
                    s.send_message(msg)
            except Exception as e:
                log.warning("Email non envoyé : %s", e)
        if self.webhook_url:
            try:
                requests.post(self.webhook_url, json=payload, timeout=5)
            except Exception as e:
                log.warning("Webhook non envoyé : %s", e)


class AlertWorker:
    def __init__(self, es, db, r, notifier, index="logs-security-*", first_lookback_min=15):
        self.es, self.db, self.r, self.notifier = es, db, r, notifier
        self.index, self.first_lookback_min = index, first_lookback_min

    # ---------- initialisation ----------
    def seed(self):
        self.db.alert_rules.create_index("type")
        self.db.alerts.create_index([("status", 1), ("created_at", -1)])
        self.db.blocked_ips.create_index("ip", unique=True)
        self.db.allowed_countries.create_index("iso_code", unique=True)
        for rule in DEFAULT_RULES:
            if not self.db.alert_rules.find_one({"type": rule["type"]}):
                self.db.alert_rules.insert_one(dict(rule))
        if self.db.allowed_countries.count_documents({}) == 0:
            self.db.allowed_countries.insert_many([dict(c) for c in DEFAULT_COUNTRIES])

    def rule(self, rule_type):
        return self.db.alert_rules.find_one({"type": rule_type, "active": True})

    # ---------- lecture des nouveaux logs ----------
    def new_auth_events(self, since, status):
        res = self.es.search(index=self.index, size=1000, sort=[{"@timestamp": "asc"}], query={"bool": {"filter": [
            {"term": {"event_type": "auth"}},
            {"term": {"status": status}},
            {"range": {"@timestamp": {"gte": since.isoformat()}}},
        ]}})
        for hit in res["hits"]["hits"]:
            # chaque log n'est traité qu'une seule fois (clé seen:<id> conservée 2 h)
            if self.r.set(f"seen:{hit['_id']}", 1, nx=True, ex=7200):
                yield hit["_source"]

    # ---------- alertes ----------
    def create_alert(self, rule, message, source_ip, country=None, username=None):
        alert = {
            "rule_id": rule["_id"], "type": rule["type"], "message": message,
            "source_ip": source_ip, "country": country, "username": username,
            "severity": rule["severity"], "status": "OPEN", "created_at": now(),
            "ack_by": None, "ack_at": None, "resolved_at": None, "comments": [],
        }
        alert["_id"] = self.db.alerts.insert_one(dict(alert)).inserted_id
        log.info("ALERTE %s : %s", rule["severity"], message)
        self.notifier.send(alert)
        return alert

    def check_brute_force(self, since):
        rule = self.rule("BRUTE_FORCE")
        if not rule:
            return 0
        created = 0
        for ev in self.new_auth_events(since, "failure"):
            ip = ev.get("source_ip")
            if not ip:
                continue
            key = f"fail:{ip}"
            count = self.r.incr(key)
            if count == 1:
                self.r.expire(key, rule["window_min"] * 60)
            if count >= rule["threshold"] and not self.r.exists(f"blocked:{ip}"):
                self.block_ip(ip, count, rule)
                country = (ev.get("geo") or {}).get("country_iso")
                self.create_alert(rule, f"IP {ip} bloquée après {count} échecs de connexion en "
                                        f"{rule['window_min']} min", ip, country, ev.get("username"))
                created += 1
        return created

    def block_ip(self, ip, count, rule):
        self.r.setex(f"blocked:{ip}", BLOCK_TTL, f"brute force ({count} échecs)")
        self.db.blocked_ips.update_one({"ip": ip}, {"$set": {
            "ip": ip, "reason": f"Brute force : {count} échecs en {rule['window_min']} min",
            "fail_count": count, "blocked_at": now(), "expires_at": now() + timedelta(seconds=BLOCK_TTL),
            "unblocked_by": None,
        }}, upsert=True)

    def check_countries(self, since):
        rule = self.rule("COUNTRY")
        if not rule:
            return 0
        allowed = {c["iso_code"] for c in self.db.allowed_countries.find()}
        created = 0
        for ev in self.new_auth_events(since, "success"):
            country = (ev.get("geo") or {}).get("country_iso")
            if country and country not in allowed:
                self.create_alert(rule, f"Connexion réussie de {ev.get('username')} depuis un pays non autorisé "
                                        f"({country}, IP {ev.get('source_ip')})",
                                  ev.get("source_ip"), country, ev.get("username"))
                created += 1
        return created

    # ---------- boucle ----------
    def run_once(self):
        checkpoint = self.r.get("worker:checkpoint")
        if checkpoint:
            since = datetime.fromisoformat(checkpoint) - timedelta(minutes=5)   # recouvrement : logs arrivés en retard
        else:
            since = now() - timedelta(minutes=self.first_lookback_min)
        started = now()
        n = self.check_brute_force(since) + self.check_countries(since)
        self.r.set("worker:checkpoint", started.isoformat())
        return n


def main():
    r = redis.Redis(host=os.getenv("REDIS_HOST", "redis"), password=os.getenv("REDIS_PASSWORD"), decode_responses=True)
    db = MongoClient(os.getenv("MONGO_URI", "mongodb://mongodb:27017"))[os.getenv("MONGO_DB", "logs_monitoring")]
    es = Elasticsearch(os.getenv("ES_HOST", "http://elasticsearch:9200"), request_timeout=15)
    notifier = Notifier(r, os.getenv("SMTP_HOST"), int(os.getenv("SMTP_PORT", "25")),
                        os.getenv("MAIL_FROM", "soc-alerts@security.local"), os.getenv("MAIL_TO"),
                        os.getenv("WEBHOOK_URL"))
    worker = AlertWorker(es, db, r, notifier)
    interval = int(os.getenv("CHECK_INTERVAL", "30"))
    while True:
        try:
            worker.seed()
            break
        except Exception as e:
            log.warning("Services pas encore prêts (%s), nouvel essai dans 10 s", e)
            time.sleep(10)
    log.info("Worker démarré : vérification toutes les %s s", interval)
    while True:
        try:
            n = worker.run_once()
            if n:
                log.info("%s alerte(s) créée(s)", n)
        except Exception as e:
            log.error("Erreur pendant la vérification : %s", e)
        time.sleep(interval)


if __name__ == "__main__":
    main()
