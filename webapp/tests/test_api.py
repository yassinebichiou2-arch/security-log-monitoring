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


# ---------- Correction orthographique (« Essayez avec l'orthographe… ») ----------
def test_suggestion_orthographe():
    from app.services import es_service
    assert es_service.suggest("password acepted root") == "password accepted root"
    assert es_service.suggest("password root") is None


def test_correction_automatique_si_aucun_resultat(client, login, monkeypatch):
    from app.services import es_service
    calls = []

    def fake_search(args, page=1, size=20):
        calls.append(args["q"])
        return (0, []) if args["q"] == "acepted" else (7, [{"id": "x", "message": "Accepted password"}])
    monkeypatch.setattr(es_service, "search", fake_search)
    login("analyste")
    r = client.get("/api/logs/search?q=acepted").json
    assert r["corrected_from"] == "acepted" and r["query"] == "accepted" and r["total"] == 7
    assert calls == ["acepted", "accepted"]
    r = client.get("/api/logs/search?q=acepted&exact=1").json                 # « Rechercher plutôt acepted »
    assert r["total"] == 0 and r["corrected_from"] is None


def test_proposition_si_resultats(client, login, monkeypatch):
    from app.services import es_service
    monkeypatch.setattr(es_service, "search", lambda args, page=1, size=20: (3, []))
    login("analyste")
    r = client.get("/api/logs/search?q=acepted").json
    assert r["did_you_mean"] == "accepted" and r["corrected_from"] is None


# ---------- Intégration MongoDB : métadonnées, requêtes, graphiques, sauvegarde ----------
CSV_3 = (b"timestamp,level,service,event_type,action,status,username,source_ip,resource,message\n"
         b"2026-12-01T10:00:00Z,INFO,ssh,auth,login,success,admin,41.226.12.5,,ok\n"
         b"2026-12-01T11:00:00Z,ERROR,erp,intrusion,xss,detected,,95.31.18.2,/login,IDS\n"
         b"2026-12-01T12:00:00Z,INFO,vpn,auth,login,failure,root,95.31.18.2,,ko\n")


def test_metadonnees_completes_du_fichier(client, login):
    login("admin")
    f = client.post("/api/files", data={"file": (io.BytesIO(CSV_3), "lot.csv")}).json
    assert f["checksum_sha256"] and f["encoding"] == "utf-8" and f["distinct_ips"] == 2 and f["distinct_users"] == 2
    assert f["first_event_at"] == "2026-12-01T10:00:00Z" and f["last_event_at"] == "2026-12-01T12:00:00Z"
    assert {"value": "INFO", "count": 2} in f["level_counts"] and f["duplicate_of"] is None
    again = client.post("/api/files", data={"file": (io.BytesIO(CSV_3), "copie.csv")}).json
    assert again["duplicate_of"] == f["id"]                                   # même contenu détecté
    done = client.post(f"/api/files/{f['id']}/ingest").json
    doc = mongo_service.db.files.find_one({"filename": "lot.csv"})
    assert done["status"] == "DONE" and doc["ingested_by"] == "admin" and doc["ingest_duration_ms"] >= 0


def test_agregations_metadonnees(client, login):
    login("admin")
    client.post("/api/files", data={"file": (io.BytesIO(CSV_3), "lot.csv")})
    client.get("/api/logs/search?q=xss")
    client.get("/api/logs/search?q=xss")
    login("auditeur")
    r = client.get("/api/metadata/overview?days=30").json
    assert r["kpis"]["files"] == 1 and r["kpis"]["logs"] == 3 and r["kpis"]["searches"] == 2
    levels = {x["id"]: x["count"] for x in r["data"]["levels_in_files"]}
    assert levels == {"INFO": 2, "ERROR": 1}
    assert r["data"]["files_by_status"][0] == {"id": "VALIDATED", "count": 1}
    assert r["data"]["top_queries"][0]["id"] == "xss" and r["data"]["top_queries"][0]["count"] == 2
    assert r["data"]["searches_per_day"][0]["searches"] == 2
    assert r["pipelines"]["levels_in_files"]["pipeline"][0] == {"$unwind": "$level_counts"}   # requête affichée
    assert any(c["name"] == "files" for c in r["collections"])


def test_explorateur_de_requetes(client, login):
    login("admin")
    client.post("/api/files", data={"file": (io.BytesIO(CSV_3), "lot_securite.csv")})
    client.post("/api/files", data={"file": (io.BytesIO(b"x"), "a.txt")})
    r = client.get("/api/metadata/files?name=securite&level=ERROR&status=validated&min_kb=0").json
    assert r["total"] == 1 and r["results"][0]["filename"] == "lot_securite.csv"
    assert r["query"]["level_counts.value"] == "ERROR" and r["query"]["status"] == "VALIDATED"
    assert client.get("/api/metadata/files?name=inexistant").json["total"] == 0


def test_schemas_et_sauvegarde(client, login):
    import json
    import zipfile
    login("admin")
    client.post("/api/files", data={"file": (io.BytesIO(CSV_3), "lot.csv")})
    s = client.get("/api/metadata/schema").json
    assert "checksum_sha256" in s["files"]["schema"]["properties"] and "uploaded_at" in s["files"]["schema"]["required"]
    r = client.get("/api/metadata/backup")
    assert r.mimetype == "application/zip"
    z = zipfile.ZipFile(io.BytesIO(r.data))
    manifest = json.loads(z.read("manifest.json"))
    assert manifest["collections"]["files"] == 1 and "users.json" not in z.namelist()   # pas de mots de passe
    assert '"$date"' in z.read("files.json").decode()                                    # JSON étendu MongoDB
    login("analyste")
    assert client.get("/api/metadata/overview").status_code == 403
    assert client.get("/metadata").status_code == 403
    login("auditeur")
    assert client.get("/metadata").status_code == 200 and client.get("/api/metadata/backup").status_code == 403


# ---------- Module I : Machine Learning ----------
def _ml_doc(created_at, mae=2.0):
    return {"created_at": created_at, "status": "OK", "model": "Ridge", "duration_ms": 120.5,
            "metrics": {"mae": mae, "baseline_mean_mae": 5.5, "baseline_seasonal_mae": 4.4, "n_points": 336},
            "history": [{"t": "2026-12-28T09:00:00+00:00", "y": 12}],
            "forecast": [{"t": "2026-12-28T10:00:00+00:00", "yhat": 22.5, "lower": 15.0, "upper": 30.0}],
            "peak": {"t": "2026-12-28T10:00:00+00:00", "yhat": 22.5, "lower": 15.0, "upper": 30.0},
            "es_ml": {"available": True, "license": "trial", "job_state": "opened",
                      "forecast": [{"t": "2026-12-28T10:00:00+00:00", "yhat": 19.0, "lower": 9.0, "upper": 29.0}]},
            "alert": None}


def test_ml_prevision_et_historique(client, login):
    from datetime import datetime, timedelta, timezone
    from app.services import mongo_service
    login("auditeur")
    assert client.get("/api/ml/forecast").json["status"] == "PENDING"       # rien tant que le worker n'a pas tourné
    now = datetime.now(timezone.utc)
    mongo_service.db.ml_forecasts.insert_many([_ml_doc(now - timedelta(minutes=10), mae=3.0), _ml_doc(now, mae=2.0)])
    r = client.get("/api/ml/forecast").json
    assert r["status"] == "OK" and r["metrics"]["mae"] == 2.0 and r["peak"]["yhat"] == 22.5     # la plus récente
    assert r["es_ml"]["forecast"][0]["yhat"] == 19.0 and r["settings"]["history_days"] == 14
    runs = client.get("/api/ml/runs").json
    assert [x["mae"] for x in runs] == [2.0, 3.0] and runs[0]["baseline_mae"] == 4.4
    assert client.post("/api/ml/train").status_code == 403                   # l'auditeur consulte seulement


def test_ml_reentrainement_et_parametres(client, login):
    from app.services import mongo_service, redis_service
    login("analyste")
    r = client.post("/api/ml/train")
    assert r.status_code == 202 and redis_service.r.get("ml:retrain") == "1"
    assert client.put("/api/ml/settings", json={"threshold": 5}).status_code == 403
    client.post("/api/auth/logout")
    login("admin")
    assert client.put("/api/ml/settings", json={"horizon_h": 500}).status_code == 400
    assert client.put("/api/ml/settings", json={"severity": "URGENT"}).status_code == 400
    s = client.put("/api/ml/settings", json={"threshold": 15, "horizon_h": 48, "alpha": "0.5",
                                             "severity": "HIGH", "es_ml_enabled": False}).json
    assert s["threshold"] == 15 and s["horizon_h"] == 48 and s["alpha"] == 0.5 and s["es_ml_enabled"] is False
    assert mongo_service.db.settings.find_one({"_id": "ml"})["severity"] == "HIGH"
    assert mongo_service.db.audit.find_one({"action": "UPDATE_ML_SETTINGS"})


def test_ml_page_et_menu(client, login):
    login("auditeur")
    html = client.get("/ml").get_data(as_text=True)
    assert "Machine Learning" in html and "c_forecast" in html and "Réentraîner" not in html
    client.post("/api/auth/logout")
    login("analyste")
    assert "Réentraîner maintenant" in client.get("/ml").get_data(as_text=True)
