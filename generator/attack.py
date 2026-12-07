"""
Simule une attaque EN DIRECT pour tester le worker d'alerting (S6).
- 7 échecs de connexion SSH depuis la même IP chinoise -> blocage de l'IP + alerte HIGH
- 1 connexion réussie depuis la Russie                -> alerte CRITICAL (pays non autorisé)
Usage : python generator/attack.py
"""
import json
import os
import random
from datetime import datetime, timedelta, timezone

now = datetime.now(timezone.utc)
attacker = f"223.104.3.{random.randint(1, 254)}"
foreign = f"95.31.18.{random.randint(1, 254)}"
events = []
for i in range(7):
    t = now - timedelta(seconds=60 - i * 5)
    events.append({"timestamp": t.strftime("%Y-%m-%dT%H:%M:%SZ"), "level": "WARNING", "service": "ssh",
                   "event_type": "auth", "action": "login", "status": "failure", "username": "root",
                   "source_ip": attacker, "resource": "", "message": f"Failed password for root from {attacker}"})
events.append({"timestamp": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "level": "WARNING", "service": "vpn",
               "event_type": "auth", "action": "login", "status": "success", "username": "y.bichiou",
               "source_ip": foreign, "resource": "", "message": f"Accepted password for y.bichiou from {foreign}"})

os.makedirs("logs_input", exist_ok=True)
path = f"logs_input/attack_{now:%Y%m%d_%H%M%S}.json"
with open(path, "w", encoding="utf-8") as f:
    f.writelines(json.dumps(e) + "\n" for e in events)
print(f"Attaque simulée écrite dans {path}")
print(f"  - 7 échecs depuis {attacker} (Chine)  -> blocage attendu")
print(f"  - 1 connexion réussie depuis {foreign} (Russie) -> alerte pays non autorisé")
