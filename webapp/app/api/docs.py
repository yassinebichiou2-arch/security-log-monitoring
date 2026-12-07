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


SEARCH_PARAMS = [("q", "query", "Texte libre"), ("level", "query", "INFO, WARNING, ERROR, CRITICAL"),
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
                      [("status", "query", "VALIDATED, INGESTING, DONE, ERROR"), ("format", "query", "csv ou json"),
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
        "/api/logs/search": {"get": op("Recherche multi-critères paginée", "analyste, admin", "Logs",
                                       SEARCH_PARAMS + [("page", "query", "Numéro de page"),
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
        "/api/alerts/{id}": {"patch": op("Prise en charge, résolution ou commentaire", "analyste, admin", "Alertes",
                                         [("id", "path", "Identifiant de l'alerte")],
                                         body=json_body({"action": "ack", "comment": "Prise en charge par le SOC"}))},
        "/api/blocked-ips": {"get": op("Liste des IP bloquées", "analyste, admin", "Alertes")},
        "/api/blocked-ips/{ip}": {"delete": op("Déblocage d'une IP", "admin", "Alertes", [("ip", "path", "Adresse IP")])},
        "/api/allowed-countries": {
            "get": op("Liste blanche des pays", "admin", "Configuration"),
            "put": op("Remplacement de la liste blanche", "admin", "Configuration",
                      body=json_body([{"iso_code": "TN", "name": "Tunisie"}, {"iso_code": "FR", "name": "France"}]))},
        "/api/alert-rules": {
            "get": op("Règles d'alerte", "admin", "Configuration"),
            "post": op("Création d'une règle", "admin", "Configuration", body=json_body(
                {"name": "Brute force strict", "type": "BRUTE_FORCE", "threshold": 3, "window_min": 10,
                 "severity": "HIGH"}))},
        "/api/alert-rules/{id}": {"put": op("Modification d'une règle", "admin", "Configuration",
                                            [("id", "path", "Identifiant")], body=json_body({"threshold": 5}))},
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
