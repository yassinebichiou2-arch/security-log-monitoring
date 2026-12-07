"""
Trafic en direct pour la démo de la page « Live logs » (S7).
Ajoute 1 à 3 logs toutes les 2 secondes dans logs_input/live_<date>.json (lu par Filebeat).
Environ une fois par minute, une rafale de brute force déclenche une alerte du worker.
Arrêt : Ctrl + C.
"""
import json
import os
import random
import time
from datetime import datetime, timezone

OK = ["41.226.12", "41.230.45", "90.45.12", "90.12.80"]
BAD = ["95.31.18", "223.104.3", "175.45.178", "5.160.12", "3.80.10"]
USERS = ["admin", "y.bichiou", "a.sboui", "s.trabelsi", "analyste.soc"]


def ip(pool):
    return f"{random.choice(pool)}.{random.randint(1, 254)}"


def ev(level, service, typ, action, status, user, src, res, msg):
    return {"timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "level": level,
            "service": service, "event_type": typ, "action": action, "status": status, "username": user,
            "source_ip": src, "resource": res, "message": msg}


def random_event():
    r, u = random.random(), random.choice(USERS)
    if r < 0.6:
        s, ok = ip(OK), random.random() < 0.85
        return [ev("INFO" if ok else "WARNING", random.choice(["vpn", "webmail", "erp", "ssh"]), "auth", "login",
                   "success" if ok else "failure", u, s, "", f"{'Accepted' if ok else 'Failed'} password for {u} from {s}")]
    if r < 0.75:
        s, b = ip(BAD), random.random() < 0.8
        return [ev("WARNING" if b else "INFO", "firewall", "firewall", "deny" if b else "allow",
                   "blocked" if b else "allowed", "", s, "port:22", f"Firewall {'blocked' if b else 'allowed'} connection from {s}")]
    if r < 0.85:
        s, a = ip(BAD), random.choice(["sql_injection", "xss", "port_scan", "path_traversal"])
        return [ev(random.choice(["ERROR", "CRITICAL"]), "webmail", "intrusion", a, "detected", "", s, "/login",
                   f"IDS: {a} detected from {s}")]
    s = ip(OK)
    return [ev("INFO", "erp", "access", "read", "success", u, s, "/rh/contrats.pdf", f"Access granted to /rh/contrats.pdf for {u}")]


def brute_force():
    s = ip(BAD)
    return [ev("WARNING", "ssh", "auth", "login", "failure", "root", s, "", f"Failed password for root from {s}") for _ in range(6)]


os.makedirs("logs_input", exist_ok=True)
path = f"logs_input/live_{datetime.now():%Y%m%d}.json"
print(f"Trafic en direct vers {path} (Ctrl + C pour arrêter)")
last_attack, total = time.time(), 0
try:
    while True:
        events = [e for _ in range(random.randint(1, 3)) for e in random_event()]
        if time.time() - last_attack > 60:
            events += brute_force()
            last_attack = time.time()
            print("  -> rafale de brute force envoyée (alerte attendue d'ici 30 s)")
        with open(path, "a", encoding="utf-8") as f:
            f.writelines(json.dumps(e) + "\n" for e in events)
        total += len(events)
        print(f"\r{total} logs envoyés", end="", flush=True)
        time.sleep(2)
except KeyboardInterrupt:
    print(f"\nArrêt : {total} logs envoyés.")
