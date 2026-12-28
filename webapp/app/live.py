"""Flux en direct /ws/live : nouveaux logs (Elasticsearch) et nouvelles alertes (Redis Pub/Sub)."""
import json
from datetime import datetime, timedelta, timezone

from flask import request
from flask_sock import ConnectionClosed, Sock

from .api.decorators import COOKIE
from .services import es_service, redis_service

sock = Sock()


@sock.route("/ws/live")
def live(ws):
    session = redis_service.get_session(request.cookies.get(COOKIE))
    if not session or session["role"] not in ("analyste", "admin"):
        ws.send(json.dumps({"type": "error", "message": "Accès réservé aux analystes et administrateurs"}))
        return
    alerts_only = request.args.get("alerts_only") == "1"     # notifications globales : pas de flux de logs
    pubsub = redis_service.r.pubsub()
    pubsub.subscribe("channel:alerts")
    seen = {}
    ws.send(json.dumps({"type": "hello", "user": session["username"]}))
    try:
        while True:
            msg = pubsub.get_message(ignore_subscribe_messages=True, timeout=0.1)
            while msg:
                ws.send(json.dumps({"type": "alert", "data": json.loads(msg["data"])}))
                msg = pubsub.get_message(ignore_subscribe_messages=True, timeout=0.1)
            since = datetime.now(timezone.utc) - timedelta(seconds=60)   # fenêtre glissante, doublons filtrés
            for log in ([] if alerts_only else es_service.recent_logs(since)):
                if log["id"] not in seen:
                    seen[log["id"]] = True
                    ws.send(json.dumps({"type": "log", "data": log}))
            if len(seen) > 5000:
                seen = dict(list(seen.items())[-2000:])
            ws.receive(timeout=2)        # attend 2 s (et détecte la fermeture par le navigateur)
    except ConnectionClosed:
        pass
    finally:
        pubsub.close()
