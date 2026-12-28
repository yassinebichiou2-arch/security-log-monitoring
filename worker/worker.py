"""
Moteur d'alerting (S6 + module G avancé) - Security Log Monitoring Platform.

Toutes les CHECK_INTERVAL secondes (30 s par défaut), le worker :
  1. BRUTE_FORCE : cumule les échecs par IP dans Redis (fail:<ip>) ; au seuil, bloque l'IP 24 h ;
  2. COUNTRY     : alerte sur toute connexion réussie hors liste blanche ;
  3. THRESHOLD / PATTERN / SILENCE / ANOMALY : évalue les règles créées dans l'interface ;
  4. silencing  : un incident déjà ouvert n'est pas réalerté (compteur d'occurrences) ;
     cooldown   : après une alerte, pas de nouvelle alerte pour le même incident pendant N minutes ;
  5. snooze     : les alertes mises en pause redeviennent ouvertes à l'échéance ;
  6. escalade   : niveau 2 si non résolue après 15 min, niveau 3 après 1 h (gravité augmentée,
                  destinataires différents).
Notifications : email HTML (modèle personnalisable, graphique PNG en pièce jointe, lien vers la recherche),
webhook (Slack, Discord, Teams ou JSON personnalisé, 3 essais), Redis Pub/Sub (temps réel).
"""
import io
import json
import logging
import os
import smtplib
import time
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from string import Template
from urllib.parse import urlencode

import redis
import requests
from elasticsearch import Elasticsearch
from pymongo import MongoClient

import rules_engine as engine
from ml_forecast import MlForecaster

logging.basicConfig(level=logging.INFO, format="%(asctime)s [worker] %(levelname)s %(message)s")
logging.getLogger("elastic_transport").setLevel(logging.WARNING)
log = logging.getLogger("worker")

DEFAULT_RULES = [
    {"name": "Brute force (échecs de connexion)", "description": "Bloque l'IP après N échecs de connexion",
     "type": "BRUTE_FORCE", "threshold": 5, "window_min": 15, "severity": "HIGH", "cooldown_min": 60,
     "group_by": "source_ip", "pattern": "", "query": "", "active": True},
    {"name": "Connexion depuis un pays non autorisé", "description": "Connexion réussie hors liste blanche",
     "type": "COUNTRY", "threshold": 1, "window_min": 15, "severity": "CRITICAL", "cooldown_min": 60,
     "group_by": "", "pattern": "", "query": "", "active": True},
]
DEFAULT_COUNTRIES = [{"iso_code": "TN", "name": "Tunisie"}, {"iso_code": "FR", "name": "France"}]
DEFAULT_SETTINGS = {
    "_id": "notifications",
    "email_to_l1": "soc@security.local",
    "email_to_l2": "soc-lead@security.local",
    "email_to_l3": "rssi@security.local",
    "email_subject": "[SOC][$severity] $message",
    "email_template": "",                      # vide = modèle par défaut
    "webhook_url": "",
    "webhook_type": "generic",                 # generic, slack, discord, teams
    "webhook_payload": "",                     # vide = alerte complète en JSON
    "escalation_l2_min": 15,
    "escalation_l3_min": 60,
}
DEFAULT_EMAIL_TEMPLATE = """<html><body style="font-family:Arial,sans-serif;color:#1f2937">
<div style="max-width:620px;border:1px solid #e5e7eb;border-radius:8px;overflow:hidden">
  <div style="background:$color;color:#fff;padding:14px 18px;font-size:18px">
    <b>Alerte $severity</b> &middot; $rule</div>
  <div style="padding:18px">
    <p style="font-size:15px">$message</p>
    <table style="font-size:14px;border-collapse:collapse">
      <tr><td style="padding:3px 12px 3px 0;color:#6b7280">Date</td><td>$created_at</td></tr>
      <tr><td style="padding:3px 12px 3px 0;color:#6b7280">IP source</td><td>$source_ip</td></tr>
      <tr><td style="padding:3px 12px 3px 0;color:#6b7280">Pays</td><td>$country</td></tr>
      <tr><td style="padding:3px 12px 3px 0;color:#6b7280">Niveau d'escalade</td><td>$escalation</td></tr>
    </table>
    <p><a href="$link" style="background:#2563eb;color:#fff;padding:9px 14px;border-radius:6px;text-decoration:none">
      Voir les logs concernés</a></p>
    <p style="color:#6b7280;font-size:12px">Graphique de l'activité en pièce jointe.
      Security Log Monitoring &middot; SOC</p>
  </div></div></body></html>"""
SEV_COLOR = {"LOW": "#6b7280", "MEDIUM": "#0891b2", "HIGH": "#d97706", "CRITICAL": "#dc2626"}
BLOCK_TTL = 24 * 3600


def now():
    return datetime.now(timezone.utc)


def as_utc(dt):
    """MongoDB renvoie des dates sans fuseau (UTC) : on les rend comparables."""
    return dt.replace(tzinfo=timezone.utc) if dt and dt.tzinfo is None else dt


def chart_png(points, title):
    """Petit histogramme PNG (Pillow) de l'activité, joint à l'email."""
    from PIL import Image, ImageDraw
    w, h, m = 640, 260, 40
    img = Image.new("RGB", (w, h), "white")
    d = ImageDraw.Draw(img)
    d.text((m, 10), title[:90], fill="#111827")
    values = [v for _, v in points] or [0]
    top = max(values) or 1
    bw = (w - 2 * m) / max(len(values), 1)
    d.line([(m, h - m), (w - m, h - m)], fill="#9ca3af")
    for i, v in enumerate(values):
        x0 = m + i * bw + 1
        y0 = h - m - (h - 2 * m - 10) * v / top
        d.rectangle([x0, y0, x0 + bw - 2, h - m], fill="#dc2626" if i == len(values) - 1 else "#60a5fa")
    d.text((m, h - m + 6), points[0][0][11:16] if points else "", fill="#6b7280")
    d.text((w - m - 30, h - m + 6), points[-1][0][11:16] if points else "", fill="#6b7280")
    d.text((6, m), str(top), fill="#6b7280")
    buf = io.BytesIO()
    img.save(buf, "PNG")
    return buf.getvalue()


class Notifier:
    def __init__(self, r, db=None, smtp_host=None, smtp_port=25, mail_from=None, app_url="http://localhost:8000",
                 sleep=time.sleep):
        self.r, self.db, self.smtp_host, self.smtp_port = r, db, smtp_host, smtp_port
        self.mail_from, self.app_url, self.sleep = mail_from, app_url, sleep

    def settings(self):
        s = dict(DEFAULT_SETTINGS)
        if self.db is not None:
            s.update(self.db.settings.find_one({"_id": "notifications"}) or {})
        return s

    def variables(self, alert):
        link = f"{self.app_url}/search?" + urlencode(alert.get("search") or {})
        return {"severity": alert["severity"], "rule": alert.get("rule_name", alert.get("type", "")),
                "message": alert["message"], "source_ip": alert.get("source_ip") or "-",
                "country": alert.get("country") or "-", "username": alert.get("username") or "-",
                "created_at": as_utc(alert["created_at"]).strftime("%d/%m/%Y %H:%M:%S UTC"), "link": link,
                "escalation": f"niveau {alert.get('escalation_level', 1)}",
                "occurrences": alert.get("occurrences", 1), "color": SEV_COLOR.get(alert["severity"], "#2563eb")}

    def send(self, alert, chart=None):
        """Envoie l'alerte sur tous les canaux et renvoie le résultat de chaque canal."""
        s, results = self.settings(), []
        payload = {k: (v.isoformat() if isinstance(v, datetime) else str(v) if k in ("_id", "rule_id") else v)
                   for k, v in alert.items()}
        self.r.publish("channel:alerts", json.dumps(payload, default=str))       # temps réel (WebSocket)
        results.append({"channel": "realtime", "ok": True, "attempts": 1})
        results.append(self.send_email(alert, s, chart))
        if s.get("webhook_url"):
            results.append(self.send_webhook(alert, s))
        return results

    def send_email(self, alert, s, chart=None):
        level = alert.get("escalation_level", 1)
        to = s.get(f"email_to_l{level}") or s.get("email_to_l1")
        if not (self.smtp_host and to):
            return {"channel": "email", "ok": False, "attempts": 0, "error": "SMTP non configuré"}
        v = self.variables(alert)
        try:
            msg = EmailMessage()
            prefix = f"[ESCALADE N{level}] " if level > 1 else ""
            msg["Subject"] = prefix + Template(s.get("email_subject") or DEFAULT_SETTINGS["email_subject"]).safe_substitute(v)
            msg["From"], msg["To"] = self.mail_from, to
            msg.set_content(f"{v['message']}\nIP : {v['source_ip']}  Pays : {v['country']}\nLogs : {v['link']}")
            msg.add_alternative(Template(s.get("email_template") or DEFAULT_EMAIL_TEMPLATE).safe_substitute(v),
                                subtype="html")
            if chart:
                msg.add_attachment(chart, maintype="image", subtype="png", filename="activite.png")
            with smtplib.SMTP(self.smtp_host, self.smtp_port, timeout=10) as smtp:
                smtp.send_message(msg)
            return {"channel": "email", "ok": True, "attempts": 1, "to": to}
        except Exception as e:
            log.warning("Email non envoyé : %s", e)
            return {"channel": "email", "ok": False, "attempts": 1, "error": str(e)}

    def webhook_body(self, alert, s):
        v = self.variables(alert)
        text = f"🚨 [{v['severity']}] {v['message']} — IP {v['source_ip']} ({v['country']}) — {v['link']}"
        kind = s.get("webhook_type", "generic")
        if kind == "slack":
            return {"text": text}
        if kind == "discord":
            return {"content": text}
        if kind == "teams":
            return {"@type": "MessageCard", "@context": "http://schema.org/extensions",
                    "themeColor": v["color"].lstrip("#"), "summary": v["message"],
                    "sections": [{"activityTitle": f"Alerte {v['severity']} : {v['rule']}", "text": v["message"],
                                  "facts": [{"name": "IP", "value": v["source_ip"]}, {"name": "Pays", "value": v["country"]},
                                            {"name": "Date", "value": v["created_at"]}]}],
                    "potentialAction": [{"@type": "OpenUri", "name": "Voir les logs",
                                         "targets": [{"os": "default", "uri": v["link"]}]}]}
        if s.get("webhook_payload"):
            escaped = {k: json.dumps(str(val))[1:-1] for k, val in v.items()}   # valeurs sûres dans du JSON
            return json.loads(Template(s["webhook_payload"]).safe_substitute(escaped))
        return {k: (val.isoformat() if isinstance(val, datetime) else str(val) if k in ("_id", "rule_id") else val)
                for k, val in alert.items()}

    def send_webhook(self, alert, s, attempts=3):
        """Webhook avec 3 essais et attente croissante (1 s, 2 s) en cas d'échec."""
        try:
            body = self.webhook_body(alert, s)
        except (ValueError, json.JSONDecodeError) as e:
            return {"channel": "webhook", "ok": False, "attempts": 0, "error": f"payload invalide : {e}"}
        error = None
        for attempt in range(1, attempts + 1):
            try:
                resp = requests.post(s["webhook_url"], json=body, timeout=5)
                if resp.status_code < 300:
                    return {"channel": "webhook", "ok": True, "attempts": attempt}
                error = f"HTTP {resp.status_code}"
            except requests.RequestException as e:
                error = str(e)
            if attempt < attempts:
                self.sleep(2 ** (attempt - 1))
        log.warning("Webhook en échec après %s essais : %s", attempts, error)
        return {"channel": "webhook", "ok": False, "attempts": attempts, "error": error}


class AlertWorker:
    def __init__(self, es, db, r, notifier, index="logs-security-*", first_lookback_min=15):
        self.es, self.db, self.r, self.notifier = es, db, r, notifier
        self.index, self.first_lookback_min = index, first_lookback_min

    # ---------- initialisation ----------
    def seed(self):
        self.db.alert_rules.create_index("type")
        self.db.alerts.create_index([("status", 1), ("created_at", -1)])
        self.db.alerts.create_index([("rule_id", 1), ("group_key", 1), ("status", 1)])
        self.db.blocked_ips.create_index("ip", unique=True)
        self.db.allowed_countries.create_index("iso_code", unique=True)
        for rule in DEFAULT_RULES:
            existing = self.db.alert_rules.find_one({"type": rule["type"]})
            if not existing:
                self.db.alert_rules.insert_one(dict(rule))
            else:   # complète les règles créées par les versions précédentes
                missing = {k: v for k, v in rule.items() if k not in existing}
                if missing:
                    self.db.alert_rules.update_one({"_id": existing["_id"]}, {"$set": missing})
        if self.db.allowed_countries.count_documents({}) == 0:
            self.db.allowed_countries.insert_many([dict(c) for c in DEFAULT_COUNTRIES])
        if not self.db.settings.find_one({"_id": "notifications"}):
            self.db.settings.insert_one(dict(DEFAULT_SETTINGS))

    def rule(self, rule_type):
        return self.db.alert_rules.find_one({"type": rule_type, "active": True})

    # ---------- lecture des nouveaux logs (règles incrémentales) ----------
    def new_auth_events(self, since, status):
        res = self.es.search(index=self.index, size=1000, sort=[{"@timestamp": "asc"}], query={"bool": {"filter": [
            {"term": {"event_type": "auth"}},
            {"term": {"status": status}},
            {"range": {"@timestamp": {"gte": since.isoformat()}}},
        ]}})
        for hit in res["hits"]["hits"]:
            if self.r.set(f"seen:{status}:{hit['_id']}", 1, nx=True, ex=7200):
                yield hit["_source"]

    # ---------- création d'une alerte avec silencing et cooldown ----------
    def raise_alert(self, rule, key, message, source_ip=None, country=None, username=None, value=None, search=None):
        """Crée l'alerte, sauf si le même incident est déjà ouvert (silencing) ou en cooldown."""
        open_alert = self.db.alerts.find_one({"rule_id": rule["_id"], "group_key": key,
                                              "status": {"$in": ["OPEN", "ACKNOWLEDGED", "SNOOZED"]}})
        if open_alert:
            self.db.alerts.update_one({"_id": open_alert["_id"]},
                                      {"$inc": {"occurrences": 1}, "$set": {"last_seen": now(), "value": value}})
            return None
        cooldown_key = f"cooldown:{rule['_id']}:{key}"
        if self.r.exists(cooldown_key):
            return None
        alert = {
            "rule_id": rule["_id"], "rule_name": rule["name"], "type": rule["type"], "group_key": key,
            "message": message, "source_ip": source_ip, "country": country, "username": username,
            "value": value, "severity": rule["severity"], "status": "OPEN", "created_at": now(),
            "last_seen": now(), "occurrences": 1, "escalation_level": 1, "ack_by": None, "ack_at": None,
            "resolved_at": None, "snoozed_until": None, "comments": [], "search": search or {},
        }
        alert["_id"] = self.db.alerts.insert_one(dict(alert)).inserted_id
        if rule.get("cooldown_min"):
            self.r.setex(cooldown_key, int(rule["cooldown_min"] * 60), 1)
        log.info("ALERTE %s : %s", rule["severity"], message)
        chart = None
        try:
            chart = chart_png(engine.series(self.es, self.index, rule), message)
        except Exception as e:  # le graphique est un bonus : l'alerte part quand même
            log.warning("Graphique non généré : %s", e)
        results = self.notifier.send(alert, chart)
        self.db.alerts.update_one({"_id": alert["_id"]}, {"$set": {"notifications": results}})
        return alert

    # ---------- règles incrémentales ----------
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
                end = now()
                if self.raise_alert(rule, f"source_ip={ip}", f"IP {ip} bloquée après {count} échecs de connexion en "
                                    f"{rule['window_min']} min", ip, country, ev.get("username"), count,
                                    engine.search_link(rule, {"fields": {"source_ip": ip}}, end)):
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
                fields = {"username": ev.get("username"), "source_ip": ev.get("source_ip")}
                if self.raise_alert(rule, f"{ev.get('username')}@{country}",
                                    f"Connexion réussie de {ev.get('username')} depuis un pays non autorisé "
                                    f"({country}, IP {ev.get('source_ip')})", ev.get("source_ip"), country,
                                    ev.get("username"), 1, engine.search_link(rule, {"fields": fields}, now())):
                    created += 1
        return created

    # ---------- règles créées dans l'interface ----------
    def check_custom_rules(self):
        created = 0
        for rule in self.db.alert_rules.find({"active": True, "type": {"$in": ["THRESHOLD", "PATTERN", "SILENCE", "ANOMALY"]}}):
            try:
                result = engine.evaluate(self.es, self.index, rule)
            except Exception as e:
                log.error("Règle « %s » non évaluée : %s", rule.get("name"), e)
                continue
            end = now()
            for f in result["findings"]:
                fields = f.get("fields") or {}
                if self.raise_alert(rule, f["key"], f["message"], fields.get("source_ip"), fields.get("geo.country_iso"),
                                    fields.get("username"), f["value"], engine.search_link(rule, f, end)):
                    created += 1
        return created

    # ---------- snooze et escalade ----------
    def wake_snoozed(self):
        n = now()
        res = self.db.alerts.update_many({"status": "SNOOZED", "snoozed_until": {"$lte": n}},
                                         {"$set": {"status": "OPEN", "snoozed_until": None, "escalation_ref": n}})
        return res.modified_count

    def escalate(self):
        s = self.notifier.settings()
        l2, l3 = int(s.get("escalation_l2_min", 15)), int(s.get("escalation_l3_min", 60))
        escalated = 0
        for a in self.db.alerts.find({"status": {"$in": ["OPEN", "ACKNOWLEDGED"]}}):
            age = (now() - as_utc(a.get("escalation_ref") or a["created_at"])).total_seconds() / 60
            level = 3 if age >= l3 else 2 if age >= l2 else 1
            current = a.get("escalation_level", 1)
            if level <= current:
                continue
            idx = engine.SEVERITIES.index(a["severity"]) if a["severity"] in engine.SEVERITIES else 1
            severity = "CRITICAL" if level == 3 else engine.SEVERITIES[min(idx + 1, 3)]
            self.db.alerts.update_one({"_id": a["_id"]}, {"$set": {
                "escalation_level": level, "severity": severity, "escalated_at": now()},
                "$push": {"comments": {"by": "worker", "at": now(),
                                       "text": f"Escalade automatique niveau {level} : non résolue "
                                               f"après {int(age)} min, gravité {a['severity']} -> {severity}"}}})
            a.update(escalation_level=level, severity=severity)
            log.info("ESCALADE niveau %s : %s", level, a["message"])
            self.notifier.send(a)
            escalated += 1
        return escalated

    # ---------- boucle ----------
    def run_once(self):
        checkpoint = self.r.get("worker:checkpoint")
        if checkpoint:
            since = datetime.fromisoformat(checkpoint) - timedelta(minutes=5)   # recouvrement : logs arrivés en retard
        else:
            since = now() - timedelta(minutes=self.first_lookback_min)
        started = now()
        self.wake_snoozed()
        n = self.check_brute_force(since) + self.check_countries(since) + self.check_custom_rules()
        self.escalate()
        self.r.set("worker:checkpoint", started.isoformat())
        return n


def main():
    r = redis.Redis(host=os.getenv("REDIS_HOST", "redis"), password=os.getenv("REDIS_PASSWORD"), decode_responses=True)
    db = MongoClient(os.getenv("MONGO_URI", "mongodb://mongodb:27017"))[os.getenv("MONGO_DB", "logs_monitoring")]
    es = Elasticsearch(os.getenv("ES_HOST", "http://elasticsearch:9200"), request_timeout=15)
    notifier = Notifier(r, db, os.getenv("SMTP_HOST"), int(os.getenv("SMTP_PORT", "25")),
                        os.getenv("MAIL_FROM", "soc-alerts@security.local"), os.getenv("APP_URL", "http://localhost:8000"))
    worker = AlertWorker(es, db, r, notifier)
    ml = MlForecaster(worker)               # module I : prédiction ML des erreurs
    interval = int(os.getenv("CHECK_INTERVAL", "30"))
    while True:
        try:
            worker.seed()
            ml.seed()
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
        try:
            ml.run()                        # toutes les 10 min, ou tout de suite si réentraînement demandé
        except Exception as e:
            log.error("Erreur du module ML : %s", e)
        time.sleep(interval)


if __name__ == "__main__":
    main()
