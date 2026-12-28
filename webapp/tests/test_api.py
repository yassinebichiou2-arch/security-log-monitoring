import io

from app.services import mongo_service, redis_service

GOOD_CSV = (b"timestamp,level,service,event_type,action,status,username,source_ip,resource,message\n"
            b"2026-12-01T10:00:00Z,INFO,ssh,auth,login,success,admin,41.226.12.5,,ok\n")


# ---------- Santé et authentification ----------
def test_health(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.json["services"] == {"elasticsearch": "green", "mongodb": "ok", "redis": "ok"}


def test_comptes_par_defaut(app):
    assert {u["role"] for u in mongo_service.db.users.find()} == {"admin", "analyste", "auditeur"}


def test_login_mauvais_mot_de_passe(client):
    assert client.post("/api/auth/login", json={"username": "admin", "password": "faux"}).status_code == 401


def test_sans_session_401(client):
    assert client.get("/api/stats/overview").status_code == 401


def test_session_et_logout(client, login):
    login("analyste")
    assert client.get("/api/auth/me").json["role"] == "analyste"
    client.post("/api/auth/logout")
    assert client.get("/api/auth/me").status_code == 401


def test_ip_bloquee_refusee(client):
    redis_service.r.set("blocked:127.0.0.1", "brute force")
    r = client.post("/api/auth/login", json={"username": "admin", "password": "Passw0rd!"})
    assert r.status_code == 403


def test_rate_limit_429(client, login, app):
    app.config["RATE_LIMIT"] = 3
    login("admin")
    codes = [client.get("/api/auth/me").status_code for _ in range(4)]
    assert codes == [200, 200, 200, 429]


# ---------- Rôles ----------
def test_analyste_ne_peut_pas_uploader(client, login):
    login("analyste")
    r = client.post("/api/files", data={"file": (io.BytesIO(GOOD_CSV), "a.csv")})
    assert r.status_code == 403


def test_auditeur_ne_peut_pas_rechercher(client, login):
    login("auditeur")
    assert client.get("/api/logs/search").status_code == 403


# ---------- Fichiers ----------
def test_upload_preview_ingest(client, login, tmp_path):
    login("admin")
    r = client.post("/api/files", data={"file": (io.BytesIO(GOOD_CSV), "logs.csv")})
    assert r.status_code == 201 and r.json["status"] == "VALIDATED" and r.json["log_count"] == 1
    fid = r.json["id"]
    assert client.get(f"/api/files/{fid}/preview").json["preview"][0]["level"] == "INFO"
    assert client.post(f"/api/files/{fid}/ingest").json["status"] == "DONE"
    assert (tmp_path / f"upload_{fid}.csv").exists()


def test_upload_fichier_invalide(client, login):
    login("admin")
    bad = b'{"timestamp":"2026-12-01T10:00:00Z","level":"XX","event_type":"auth","source_ip":"1.1.1.1"}\nnot json\n'
    r = client.post("/api/files", data={"file": (io.BytesIO(bad), "bad.json")})
    assert r.status_code == 400 and r.json["status"] == "ERROR"


def test_upload_format_refuse(client, login):
    login("admin")
    assert client.post("/api/files", data={"file": (io.BytesIO(b"x"), "a.exe")}).status_code == 400


# ---------- Recherche et statistiques ----------
def test_recherche_et_historique(client, login):
    login("analyste")
    r = client.get("/api/logs/search?level=CRITICAL&q=xss")
    assert r.status_code == 200 and r.json["total"] == 1
    hist = client.get("/api/searches").json
    assert hist[0]["query"] == "xss" and hist[0]["filters"] == {"level": "CRITICAL"}


def test_export_csv(client, login):
    login("analyste")
    r = client.get("/api/logs/export")
    assert r.mimetype == "text/csv" and r.data.startswith(b"@timestamp,level")


def test_stats_cache_redis(client, login):
    login("auditeur")
    first, second = client.get("/api/stats/overview").json, client.get("/api/stats/overview").json
    assert first["cached"] is False and second["cached"] is True
    assert first["auth_success_rate"] == 59.43 and first["errors_critical"] == 140


# ---------- Alertes ----------
def test_cycle_de_vie_alerte_et_mttr(client, login):
    from datetime import datetime, timedelta, timezone
    _id = mongo_service.db.alerts.insert_one({
        "type": "COUNTRY", "severity": "CRITICAL", "status": "OPEN", "message": "test", "comments": [],
        "ack_by": None, "created_at": datetime.now(timezone.utc) - timedelta(minutes=30)}).inserted_id
    login("analyste")
    assert client.patch(f"/api/alerts/{_id}", json={"action": "ack"}).json["status"] == "ACKNOWLEDGED"
    r = client.patch(f"/api/alerts/{_id}", json={"action": "resolve", "comment": "Faux positif : VPN de l'employé"})
    assert r.json["status"] == "RESOLVED" and r.json["comments"][0]["by"] == "analyste"
    stats = client.get("/api/stats/overview").json
    assert stats["mttr_minutes"] >= 29 and stats["alerts_open"] == 0


def test_deblocage_ip_admin(client, login):
    mongo_service.db.blocked_ips.insert_one({"ip": "1.2.3.4", "unblocked_by": None})
    redis_service.r.set("blocked:1.2.3.4", "x")
    login("admin")
    assert client.delete("/api/blocked-ips/1.2.3.4").status_code == 200
    assert not redis_service.r.exists("blocked:1.2.3.4")


def test_liste_blanche_pays(client, login):
    login("admin")
    r = client.put("/api/allowed-countries", json=[{"iso_code": "tn", "name": "Tunisie"}])
    assert [c["iso_code"] for c in r.json] == ["TN"]
    assert client.put("/api/allowed-countries", json=[{"iso_code": "XYZ"}]).status_code == 400


def test_creation_utilisateur(client, login):
    login("admin")
    r = client.post("/api/users", json={"username": "a.sboui", "password": "Motdepasse1", "role": "analyste"})
    assert r.status_code == 201 and "password_hash" not in r.json
    assert client.post("/api/users", json={"username": "a.sboui", "password": "Motdepasse1",
                                           "role": "analyste"}).status_code == 409


def test_swagger(client):
    assert client.get("/api/docs").status_code == 200
    assert "/api/alerts" in client.get("/api/openapi.json").json["paths"]


# ---------- S7 : pages Web, audit, rapport PDF ----------
def test_pages_redirigent_vers_login_sans_session(client):
    r = client.get("/dashboard")
    assert r.status_code == 302 and r.headers["Location"].endswith("/login")
    assert client.get("/login").status_code == 200


def test_pages_selon_le_role(client, login):
    login("analyste")
    assert client.get("/dashboard").status_code == 200
    assert client.get("/search").status_code == 200
    assert client.get("/live").status_code == 200
    assert client.get("/upload").status_code == 403          # réservé à l'admin
    assert client.get("/compliance").status_code == 403      # réservé à l'auditeur et à l'admin
    html = client.get("/dashboard").get_data(as_text=True)
    assert "Recherche" in html and "Administration" not in html   # menu filtré selon le rôle


def test_toutes_les_pages_admin(client, login):
    login("admin")
    for url in ("/dashboard", "/upload", "/search", "/alerts", "/live", "/administration", "/compliance"):
        assert client.get(url).status_code == 200, url


def test_stats_tableau_de_bord(client, login):
    login("admin")
    s = client.get("/api/stats/overview").json
    assert s["logs_today"] == 42 and s["auth_failure"] == 568 and s["files_total"] == 0
    assert s["failures_per_hour"][0]["count"] == 3


def test_journal_audit(client, login):
    login("admin")
    client.post("/api/users", json={"username": "auditeur2", "password": "Motdepasse1", "role": "auditeur"})
    client.put("/api/allowed-countries", json=[{"iso_code": "TN", "name": "Tunisie"}])
    client.post("/api/auth/logout")
    login("auditeur")
    actions = [a["action"] for a in client.get("/api/audit").json]
    assert actions == ["UPDATE_ALLOWED_COUNTRIES", "CREATE_USER"]


def test_rapport_pdf(client, login):
    login("auditeur")
    months = client.get("/api/reports").json
    assert len(months) == 6
    r = client.get(f"/api/reports/{months[0]['month']}")
    assert r.status_code == 200 and r.mimetype == "application/pdf" and r.data.startswith(b"%PDF")
    assert client.get("/api/reports").json[0]["generated_at"] is not None
    assert client.get("/api/reports/2026-13").status_code == 400


def test_analyste_pas_de_rapport(client, login):
    login("analyste")
    assert client.get("/api/reports").status_code == 403


# ---------- Recherche plein texte ----------
def test_recherche_plein_texte_surlignage_et_pertinence(client, login):
    from conftest import FakeES
    login("analyste")
    r = client.get('/api/logs/search?q="Failed password" -accepted&level=WARNING').json
    assert r["results"][0]["highlight"]["message"] == ["IDS: <mark>xss</mark>"] and r["results"][0]["score"] == 2.5
    q = FakeES.last_search["query"]["bool"]
    sqs = q["must"][0]["simple_query_string"]
    assert sqs["query"] == '"Failed password" -accepted' and sqs["default_operator"] == "and" and "message^3" in sqs["fields"]
    assert FakeES.last_search["sort"][0] == "_score"                    # pertinence d'abord
    assert "message" in FakeES.last_search["highlight"]["fields"]


def test_tri_par_colonne(client, login):
    from conftest import FakeES
    login("analyste")
    client.get("/api/logs/search?q=root&sort=level&order=asc")
    assert FakeES.last_search["sort"][0] == {"level": "asc"}
    client.get("/api/logs/search")
    assert FakeES.last_search["sort"][0] == {"@timestamp": "desc"}


def test_page_historique(client, login):
    login("analyste")
    client.get("/api/logs/search?q=xss")
    assert client.get("/history").status_code == 200
    assert client.get("/api/searches").json[0]["query"] == "xss"


# ---------- Module d'alerting avancé ----------
RULE = {"name": "Pic d'erreurs", "description": "Plus de 20 ERROR", "type": "THRESHOLD",
        "query": {"terms": {"level": ["ERROR", "CRITICAL"]}}, "threshold": 20, "window_min": 5,
        "severity": "HIGH", "cooldown_min": 30}


def test_creation_test_et_suppression_de_regle(client, login):
    login("admin")
    t = client.post("/api/alert-rules/test", json=RULE).json
    assert t["triggered"] is True and t["value"] == 42 and "es_query" in t        # 42 > 20
    r = client.post("/api/alert-rules", json=RULE)
    assert r.status_code == 201 and '"terms"' in r.json["query"]
    rid = r.json["id"]
    assert client.put(f"/api/alert-rules/{rid}", json={"threshold": 100}).json["threshold"] == 100
    assert client.delete(f"/api/alert-rules/{rid}").status_code == 200


def test_validation_des_regles(client, login):
    login("admin")
    assert "fenêtre" in client.post("/api/alert-rules", json={**RULE, "window_min": 7}).json["error"]
    assert "regex" in client.post("/api/alert-rules", json={**RULE, "type": "PATTERN", "pattern": ""}).json["error"]
    assert "requête" in client.post("/api/alert-rules", json={**RULE, "query": "{faux"}).json["error"]
    login("analyste")
    assert client.post("/api/alert-rules", json=RULE).status_code == 403


def _alert(**kw):
    from datetime import datetime, timedelta, timezone
    doc = {"type": "THRESHOLD", "rule_name": "Pic d'erreurs", "severity": "HIGH", "status": "OPEN", "message": "m",
           "comments": [], "ack_by": None, "source_ip": "1.2.3.4", "occurrences": 3,
           "created_at": datetime.now(timezone.utc) - timedelta(minutes=10)}
    doc.update(kw)
    return mongo_service.db.alerts.insert_one(doc).inserted_id


def test_snooze_et_reouverture(client, login):
    _id = _alert()
    login("analyste")
    assert client.patch(f"/api/alerts/{_id}", json={"action": "snooze", "minutes": 7}).status_code == 400
    r = client.patch(f"/api/alerts/{_id}", json={"action": "snooze", "minutes": 30}).json
    assert r["status"] == "SNOOZED" and r["snoozed_until"]
    assert client.patch(f"/api/alerts/{_id}", json={"action": "ack"}).json["status"] == "ACKNOWLEDGED"
    assert client.patch(f"/api/alerts/{_id}", json={"action": "resolve"}).json["status"] == "RESOLVED"
    assert client.patch(f"/api/alerts/{_id}", json={"action": "reopen"}).json["status"] == "OPEN"


def test_statistiques_alertes(client, login):
    _alert()
    _alert(status="RESOLVED", rule_name="Brute force", source_ip="9.9.9.9", occurrences=1)
    login("analyste")
    s = client.get("/api/alerts/stats").json
    assert len(s["per_day"]) == 14 and s["per_day"][-1]["count"] == 2
    assert s["top_rules"][0] == {"name": "Pic d'erreurs", "count": 3} and s["active"] == 1
    assert client.get("/api/alerts?status=ACTIVE").json[0]["status"] == "OPEN"


def test_parametres_notifications(client, login):
    login("admin")
    assert client.get("/api/settings/notifications").json["webhook_type"] == "generic"
    ok = client.put("/api/settings/notifications", json={
        "webhook_type": "slack", "webhook_url": "https://hooks.slack.com/x", "escalation_l2_min": 10,
        "escalation_l3_min": 45, "webhook_payload": '{"t": "$message"}'})
    assert ok.status_code == 200 and ok.json["escalation_l2_min"] == 10
    assert client.put("/api/settings/notifications", json={"webhook_payload": "{pas json"}).status_code == 400
    assert client.put("/api/settings/notifications", json={"escalation_l2_min": 60, "escalation_l3_min": 30}).status_code == 400
    assert client.put("/api/settings/notifications", json={"webhook_url": "ftp://x"}).status_code == 400


# ---------- Ajouts : TXT, 404, fil d'Ariane ----------
GOOD_TXT = (b"# fichier de test\n"
            b"2026-12-07T23:15:22Z ERROR [ssh] type=auth action=login status=failure user=root ip=41.226.12.10 Failed password\n"
            b"2026-12-07T23:16:00Z INFO [webmail] Accepted password for admin from 90.45.12.77\n")


def test_upload_txt_converti_en_json(client, login, tmp_path):
    import json
    login("admin")
    r = client.post("/api/files", data={"file": (io.BytesIO(GOOD_TXT), "syslog.txt")})
    assert r.status_code == 201 and r.json["format"] == "txt" and r.json["log_count"] == 2
    fid = r.json["id"]
    rows = client.get(f"/api/files/{fid}/preview").json["preview"]
    assert rows[0]["username"] == "root" and rows[0]["status"] == "failure" and rows[0]["service"] == "ssh"
    assert rows[1]["source_ip"] == "90.45.12.77" and rows[1]["event_type"] == "auth"   # IP et type déduits du texte
    assert client.post(f"/api/files/{fid}/ingest").json["status"] == "DONE"
    out = tmp_path / f"upload_{fid}.json"                                            # lu par le pipeline auth-json
    assert out.exists() and json.loads(out.read_text().splitlines()[0])["level"] == "ERROR"


def test_upload_txt_invalide(client, login):
    login("admin")
    r = client.post("/api/files", data={"file": (io.BytesIO(b"ligne sans format\n"), "bad.txt")})
    assert r.status_code == 400 and "format TXT" in r.json["error"]


def test_page_404_personnalisee(client, login):
    r = client.get("/page-qui-nexiste-pas")
    assert r.status_code == 404 and "Page introuvable" in r.get_data(as_text=True)
    api = client.get("/api/route-inconnue")
    assert api.status_code == 404 and api.json["error"] == "Ressource introuvable"


def test_fil_d_ariane(client, login):
    login("admin")
    html = client.get("/upload").get_data(as_text=True)
    assert "breadcrumb" in html and "Accueil" in html
    assert "breadcrumb-item" not in client.get("/dashboard").get_data(as_text=True)
