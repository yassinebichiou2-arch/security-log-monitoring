"""
Historique de démonstration pour le module Machine Learning.

Crée N jours (14 par défaut) d'erreurs de sécurité avec un rythme réaliste et apprenable :
  - peu d'erreurs la nuit ;
  - un pic d'intrusions vers 10 h (UTC) et un second vers 15 h ;
  - plus d'activité du lundi au vendredi que le week-end.
Le fichier JSON est déposé dans logs_input/ : Filebeat -> Kafka -> Logstash -> Elasticsearch.

Utilisation :  python generator/ml_history.py [jours]
"""
import json
import math
import os
import random
import sys
from datetime import datetime, timedelta, timezone

random.seed(42)                                   # même historique à chaque exécution (doublons ignorés par ES)
BAD = ["95.31.18", "223.104.3", "175.45.178", "5.160.12", "3.80.10", "185.220.101"]
ATTACKS = ["sql_injection", "xss", "port_scan", "path_traversal", "brute_force"]


def expected_errors(t):
    base = 1.5 + 22 * math.exp(-((t.hour - 10) ** 2) / 4) + 12 * math.exp(-((t.hour - 15) ** 2) / 3)
    return base * (1.15 if t.weekday() < 5 else 0.55)


def poisson(lam):
    limit, k, p = math.exp(-lam), 0, 1.0
    while True:
        p *= random.random()
        if p <= limit:
            return k
        k += 1


def event(t):
    ip = f"{random.choice(BAD)}.{random.randint(1, 254)}"
    attack = random.choice(ATTACKS)
    level = "CRITICAL" if random.random() < 0.2 else "ERROR"
    return {"timestamp": t.strftime("%Y-%m-%dT%H:%M:%SZ"), "level": level,
            "service": random.choice(["webmail", "erp", "vpn", "ssh"]), "event_type": "intrusion",
            "action": attack, "status": "detected", "username": "", "source_ip": ip,
            "resource": random.choice(["/login", "/api/search", "/admin", "/finance"]),
            "message": f"IDS: {attack} detected from {ip}"}


def main():
    days = int(sys.argv[1]) if len(sys.argv) > 1 else 14
    end = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    start = end - timedelta(days=days)
    events = []
    for i in range(days * 24):
        hour = start + timedelta(hours=i)
        for _ in range(poisson(expected_errors(hour))):
            events.append(event(hour + timedelta(seconds=random.randint(0, 3599))))
    os.makedirs("logs_input", exist_ok=True)
    path = os.path.join("logs_input", f"ml_history_{end:%Y%m%d%H}.json")
    with open(path, "w", encoding="utf-8") as f:
        f.writelines(json.dumps(e) + "\n" for e in sorted(events, key=lambda e: e["timestamp"]))
    print(f"{len(events)} erreurs sur {days} jours écrites dans {path}")


if __name__ == "__main__":
    main()
