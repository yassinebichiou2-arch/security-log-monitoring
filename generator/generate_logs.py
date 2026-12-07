import csv, json, os, random, sys
from datetime import datetime, timedelta, timezone
OK = ["41.226.12", "41.230.45", "90.45.12", "90.12.80"]
BAD = ["95.31.18", "223.104.3", "175.45.178", "5.160.12", "3.80.10"]
USERS = ["admin", "root", "y.bichiou", "a.sboui", "s.trabelsi", "analyste.soc", "auditeur"]
F = ["timestamp", "level", "service", "event_type", "action", "status", "username", "source_ip", "resource", "message"]
def ip(pool):
    return f"{random.choice(pool)}.{random.randint(1, 254)}"
def ev(t, level, service, typ, action, status, user, src, res, msg):
    return dict(zip(F, [t.strftime("%Y-%m-%dT%H:%M:%SZ"), level, service, typ, action, status, user, src, res, msg]))
def one(t):
    r = random.random(); u = random.choice(USERS); svc = random.choice(["vpn", "webmail", "erp", "ssh"])
    if r < 0.55:
        s = ip(OK); ok = random.random() < 0.85
        return [ev(t, "INFO" if ok else "WARNING", svc, "auth", "login", "success" if ok else "failure", u, s, "", f"{'Accepted' if ok else 'Failed'} password for {u} from {s}")]
    if r < 0.58:
        s = ip(BAD); u = random.choice(["admin", "root"]); out = []
        for _ in range(random.randint(6, 12)):
            t += timedelta(seconds=random.randint(2, 15))
            out.append(ev(t, "WARNING", "ssh", "auth", "login", "failure", u, s, "", f"Failed password for {u} from {s}"))
        return out
    if r < 0.61:
        s = ip(BAD)
        return [ev(t, "WARNING", svc, "auth", "login", "success", u, s, "", f"Accepted password for {u} from {s}")]
    if r < 0.69:
        s = ip(BAD); a = random.choice(["sql_injection", "xss", "port_scan", "path_traversal"])
        return [ev(t, random.choice(["ERROR", "CRITICAL"]), random.choice(["webmail", "erp"]), "intrusion", a, "detected", "", s, random.choice(["/login", "/api/search", "/admin"]), f"IDS: {a} detected from {s}")]
    if r < 0.84:
        pool = random.choice([OK, BAD]); s = ip(pool); b = pool is BAD and random.random() < 0.8; port = random.choice([22, 23, 80, 443, 3389])
        return [ev(t, "WARNING" if b else "INFO", "firewall", "firewall", "deny" if b else "allow", "blocked" if b else "allowed", "", s, f"port:{port}", f"Firewall {'blocked' if b else 'allowed'} connection from {s} to port {port}")]
    if r < 0.94:
        s = ip(OK); g = u in ("admin", "root") or random.random() < 0.3; res = random.choice(["/finance/salaires.xlsx", "/rh/contrats.pdf", "/db/backup.sql", "/admin/config"])
        return [ev(t, "INFO" if g else "WARNING", "erp", "access", "read", "success" if g else "failure", u, s, res, f"Access {'granted' if g else 'denied'} to {res} for {u}")]
    s = ip(OK); a = random.choice(["user_created", "role_changed", "password_reset", "config_updated"])
    return [ev(t, "INFO", "admin", "audit", a, "success", "admin", s, f"user:{u}", f"Admin action {a} on user {u}")]
n = int(sys.argv[1]) if len(sys.argv) > 1 else 2000
now = datetime.now(timezone.utc); E = []
while len(E) < n:
    E += one(now - timedelta(seconds=random.randint(0, 7 * 86400)))
E = sorted(E[:n], key=lambda e: e["timestamp"]); os.makedirs("logs_input", exist_ok=True)
with open("logs_input/security_logs.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=F); w.writeheader(); w.writerows(E)
with open("logs_input/security_logs.json", "w", encoding="utf-8") as f:
    f.writelines(json.dumps(e) + "\n" for e in E)
print(len(E), "logs generes dans logs_input/ (CSV + JSON)")