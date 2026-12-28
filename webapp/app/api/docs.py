"""Documentation Swagger de l'API : spécification OpenAPI sur /api/openapi.json, interface sur /api/docs."""
from flask import jsonify

from . import api


def op(summary, roles, tag, params=None, body=None, responses=None):
    o = {"summary": summary, "description": f"Rôles autorisés : {roles}", "tags": [tag],
         "responses": responses or {"200": {"description": "Succès"}, "401": {"description": "Non authentifié"},
                                    "403": {"description": "Rôle insuffisant"}}}
    if params:
        o["parameters"] = [{"name": n, "in": loc, "required": loc == "path", "schema": {"type": "string"},
                            "description": d} for n, loc, d in params]
    if body:
        o["requestBody"] = {"required": True, "content": body}
    return o


def json_body(example):
    return {"application/json": {"schema": {"type": "object"}, "example": example}}


SEARCH_PARAMS = [("q", "query", 'Recherche plein texte : mots, "phrase exacte", -exclusion, a | b, prefixe*, faute~'), ("level", "query", "INFO, WARNING, ERROR, CRITICAL"),
                 ("service", "query", "ssh, vpn, webmail, erp, firewall, admin"),
                 ("event_type", "query", "auth, intrusion, access, firewall, audit"),
                 ("status", "query", "success, failure, blocked..."), ("ip", "query", "IP source"),
                 ("country", "query", "Code ISO du pays (ex : CN)"), ("from", "query", "Date de début ISO 8601"),
                 ("to", "query", "Date de fin ISO 8601")]

SPEC = {
    "openapi": "3.0.3",
    "info": {"title": "Security Log Monitoring API", "version": "1.0",
             "description": "API du scénario C (sécurité et authentification). Authentification par session : "
                            "appelez d'abord POST /api/auth/login, le cookie session_id est ensuite envoyé "
                            "automatiquement. 401 = non authentifié, 403 = rôle insuffisant, 429 = plus de "
                            "100 requêtes par minute."},
    "paths": {
        "/api/auth/login": {"post": op("Connexion", "tous", "Authentification", body=json_body(
            {"username": "admin", "password": "Passw0rd!"}),
            responses={"200": {"description": "Connexion réussie"}, "401": {"description": "Identifiants invalides"},
                       "403": {"description": "IP bloquée"}})},
        "/api/auth/logout": {"post": op("Déconnexion", "tous", "Authentification")},
        "/api/auth/me": {"get": op("Utilisateur connecté", "tous", "Authentification")},
        "/api/health": {"get": op("État d'Elasticsearch, MongoDB et Redis", "public", "Supervision",
                                  responses={"200": {"description": "Tous les services répondent"},
                                             "503": {"description": "Un service est indisponible"}})},
        "/api/files": {
            "get": op("Liste des fichiers importés", "admin", "Fichiers",
                      [("status", "query", "VALIDATED, INGESTING, DONE, ERROR"), ("format", "query", "csv, json ou txt"),
                       ("sort", "query", "uploaded_at, filename, size, log_count"), ("order", "query", "asc ou desc")]),
            "post": op("Upload d'un fichier CSV ou JSON avec validation", "admin", "Fichiers", body={
                "multipart/form-data": {"schema": {"type": "object", "properties": {
                    "file": {"type": "string", "format": "binary"}}}}},
                responses={"201": {"description": "Fichier validé"}, "400": {"description": "Fichier invalide"},
                           "413": {"description": "Fichier trop volumineux (10 Mo max)"}})},
        "/api/files/{id}/preview": {"get": op("Aperçu des 10 premières lignes", "admin", "Fichiers",
                                              [("id", "path", "Identifiant du fichier")])},
        "/api/files/{id}/ingest": {"post": op("Envoi du fichier vers Filebeat pour indexation", "admin", "Fichiers",
                                              [("id", "path", "Identifiant du fichier")])},
        "/api/logs/search": {"get": op("Recherche plein texte multi-critères, paginée, avec surlignage", "analyste, admin", "Logs",
                                       SEARCH_PARAMS + [("sort", "query", "date, level, service, type ou ip"),
                                                        ("exact", "query", "1 = pas de correction orthographique automatique"),
                                                        ("order", "query", "asc ou desc"),
                                                        ("page", "query", "Numéro de page"),
                                                        ("size", "query", "Résultats par page (100 max)")])},
        "/api/logs/export": {"get": op("Export CSV d'une recherche", "analyste, admin", "Logs", SEARCH_PARAMS)},
        "/api/logs/{id}": {"get": op("Détail d'un log", "analyste, admin", "Logs", [("id", "path", "Identifiant")])},
        "/api/searches": {"get": op("Historique de mes recherches", "tous", "Logs")},
        "/api/stats/overview": {"get": op("Statistiques du tableau de bord (cache Redis 60 s)", "tous", "Statistiques",
                                          [("from", "query", "Date de début"), ("to", "query", "Date de fin"),
                                           ("service", "query", "Service")])},
        "/api/alerts": {"get": op("Liste des alertes", "analyste, admin", "Alertes",
                                  [("status", "query", "OPEN, ACKNOWLEDGED, RESOLVED"),
                                   ("severity", "query", "HIGH, CRITICAL..."), ("type", "query", "BRUTE_FORCE, COUNTRY")])},
        "/api/alerts/{id}": {"patch": op("Acknowledge, résolution, snooze (pause), réouverture ou commentaire",
                                         "analyste, admin", "Alertes", [("id", "path", "Identifiant de l'alerte")],
                                         body=json_body({"action": "snooze", "minutes": 30, "comment": "En attente du réseau"}))},
        "/api/alerts/stats": {"get": op("Statistiques : alertes par jour, top 10, MTTR, gravité", "analyste, admin", "Alertes")},
        "/api/blocked-ips": {"get": op("Liste des IP bloquées", "analyste, admin", "Alertes")},
        "/api/blocked-ips/{ip}": {"delete": op("Déblocage d'une IP", "admin", "Alertes", [("ip", "path", "Adresse IP")])},
        "/api/allowed-countries": {
            "get": op("Liste blanche des pays", "admin", "Configuration"),
            "put": op("Remplacement de la liste blanche", "admin", "Configuration",
                      body=json_body([{"iso_code": "TN", "name": "Tunisie"}, {"iso_code": "FR", "name": "France"}]))},
        "/api/alert-rules": {
            "get": op("Règles d'alerte", "admin", "Configuration"),
            "post": op("Création d'une règle (THRESHOLD, PATTERN, SILENCE, ANOMALY, BRUTE_FORCE, COUNTRY)", "admin",
                       "Configuration", body=json_body(
                {"name": "Pic d'erreurs", "description": "Plus de 20 ERROR en 5 min", "type": "THRESHOLD",
                 "query": {"terms": {"level": ["ERROR", "CRITICAL"]}}, "threshold": 20, "window_min": 5,
                 "group_by": "", "severity": "HIGH", "cooldown_min": 30, "active": True}))},
        "/api/alert-rules/test": {"post": op("Test d'une règle avant activation (aucune alerte créée)", "admin",
                                             "Configuration", body=json_body(
            {"name": "Injection SQL", "type": "PATTERN", "pattern": "sql_injection|union\\s+select",
             "query": {"term": {"event_type": "intrusion"}}, "threshold": 1, "window_min": 60, "severity": "CRITICAL",
             "cooldown_min": 30}))},
        "/api/alert-rules/{id}": {"put": op("Modification d'une règle", "admin", "Configuration",
                                            [("id", "path", "Identifiant")], body=json_body({"threshold": 5})),
                                  "delete": op("Suppression d'une règle personnalisée", "admin", "Configuration",
                                               [("id", "path", "Identifiant")])},
        "/api/settings/notifications": {
            "get": op("Paramètres des notifications (emails, webhook, escalade)", "admin", "Configuration"),
            "put": op("Modification des notifications", "admin", "Configuration", body=json_body(
                {"webhook_type": "slack", "webhook_url": "https://hooks.slack.com/services/...",
                 "email_to_l2": "soc-lead@security.local", "escalation_l2_min": 15, "escalation_l3_min": 60}))},
        "/api/metadata/overview": {"get": op("Statistiques MongoDB par agrégation (fichiers, recherches, collections)",
                                             "auditeur, admin", "Métadonnées", [("days", "query", "Période en jours (30 par défaut)")])},
        "/api/metadata/files": {"get": op("Explorateur des métadonnées de fichiers (renvoie le filtre MongoDB utilisé)",
                                          "auditeur, admin", "Métadonnées",
                                          [("status", "query", "VALIDATED, INGESTING, DONE, ERROR"), ("format", "query", "csv, json ou txt"),
                                           ("uploaded_by", "query", "Utilisateur"), ("name", "query", "Partie du nom du fichier"),
                                           ("level", "query", "Fichiers contenant ce niveau"), ("duplicates", "query", "1 = doublons seulement"),
                                           ("from", "query", "Importé après (ISO 8601)"), ("to", "query", "Importé avant"),
                                           ("min_kb", "query", "Taille minimale (Ko)"), ("max_kb", "query", "Taille maximale (Ko)"),
                                           ("sort", "query", "uploaded_at, filename, size, log_count"), ("order", "query", "asc ou desc")])},
        "/api/metadata/schema": {"get": op("Schémas $jsonSchema et index des collections de métadonnées", "auditeur, admin", "Métadonnées")},
        "/api/metadata/backup": {"get": op("Sauvegarde des collections MongoDB (zip JSON)", "admin", "Métadonnées")},
        "/api/ml/forecast": {"get": op("Dernière prévision ML des erreurs : historique, prévision scikit-learn avec "
                                       "intervalle de confiance 95 %, forecast et anomalies Elasticsearch ML",
                                       "tous", "Machine Learning")},
        "/api/ml/runs": {"get": op("Historique des entraînements (MAE du modèle contre la meilleure référence)", "tous",
                                   "Machine Learning", [("limit", "query", "Nombre d'entraînements (30 par défaut)")])},
        "/api/ml/train": {"post": op("Demande un réentraînement immédiat au worker", "analyste, admin", "Machine Learning")},
        "/api/ml/settings": {
            "get": op("Paramètres du module ML", "tous", "Machine Learning"),
            "put": op("Modifie les paramètres du module ML (puis réentraîne)", "admin", "Machine Learning", body=json_body(
                {"history_days": 30, "horizon_h": 24, "alpha": 1.0, "threshold": 20, "severity": "MEDIUM",
                 "cooldown_min": 180, "alert_enabled": True, "es_ml_enabled": True}))},
        "/api/users": {
            "get": op("Liste des utilisateurs", "admin", "Utilisateurs"),
            "post": op("Création d'un utilisateur", "admin", "Utilisateurs", body=json_body(
                {"username": "a.sboui", "email": "a.sboui@soc.local", "password": "Motdepasse1", "role": "analyste"}))},
        "/api/users/{id}": {"put": op("Modification d'un utilisateur", "admin", "Utilisateurs",
                                      [("id", "path", "Identifiant")], body=json_body({"role": "auditeur", "active": True}))},
    },
}

SWAGGER_PAGE = """<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8"><title>API - Security Log Monitoring</title>
<link rel="stylesheet" href="https://unpkg.com/swagger-ui-dist@5/swagger-ui.css"></head>
<body><div id="swagger"></div>
<script src="https://unpkg.com/swagger-ui-dist@5/swagger-ui-bundle.js"></script>
<script>SwaggerUIBundle({url: "/api/openapi.json", dom_id: "#swagger", withCredentials: true});</script>
</body></html>"""


@api.get("/openapi.json")
def openapi():
    return jsonify(SPEC)


@api.get("/docs")
def swagger_ui():
    return SWAGGER_PAGE
