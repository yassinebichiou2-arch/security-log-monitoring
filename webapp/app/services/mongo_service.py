from datetime import datetime, timezone

from pymongo import ASCENDING, DESCENDING, MongoClient
from werkzeug.security import generate_password_hash

db = None

DEFAULT_USERS = [
    ("admin", "admin@soc.local", "admin"),
    ("analyste", "analyste@soc.local", "analyste"),
    ("auditeur", "auditeur@soc.local", "auditeur"),
]


# Schémas MongoDB ($jsonSchema) : documentent et contrôlent la structure des collections de métadonnées.
COUNT_ARRAY = {"bsonType": "array", "items": {"bsonType": "object", "required": ["value", "count"],
                                              "properties": {"value": {"bsonType": "string"},
                                                             "count": {"bsonType": ["int", "long"]}}}}
SCHEMAS = {
    "files": {
        "bsonType": "object",
        "title": "Métadonnées d'un fichier de logs importé",
        "required": ["filename", "format", "size", "status", "log_count", "uploaded_by", "uploaded_at"],
        "properties": {
            "filename": {"bsonType": "string", "description": "nom sécurisé du fichier"},
            "original_filename": {"bsonType": "string", "description": "nom d'origine envoyé par le navigateur"},
            "format": {"enum": ["csv", "json", "txt"], "description": "format du fichier"},
            "stage_format": {"enum": ["csv", "json"], "description": "format transmis a Logstash (TXT converti en JSON)"},
            "size": {"bsonType": ["int", "long"], "minimum": 0, "description": "taille en octets"},
            "status": {"enum": ["VALIDATED", "INGESTING", "DONE", "ERROR"], "description": "cycle de vie du fichier"},
            "log_count": {"bsonType": ["int", "long"], "minimum": 0, "description": "nombre de logs"},
            "error_count": {"bsonType": ["int", "long"], "description": "lignes en erreur"},
            "error": {"bsonType": ["string", "null"], "description": "erreurs de validation"},
            "uploaded_by": {"bsonType": "string", "description": "utilisateur qui a importé le fichier"},
            "uploaded_at": {"bsonType": "date", "description": "date d'import"},
            "ingested_at": {"bsonType": ["date", "null"], "description": "date d'envoi vers Filebeat"},
            "ingested_by": {"bsonType": ["string", "null"]},
            "ingest_duration_ms": {"bsonType": ["double", "int", "null"]},
            "checksum_sha256": {"bsonType": "string", "description": "empreinte du contenu (détection des doublons)"},
            "duplicate_of": {"bsonType": ["string", "null"], "description": "fichier identique déjà importé"},
            "encoding": {"bsonType": "string"},
            "line_count": {"bsonType": ["int", "long"]},
            "first_event_at": {"bsonType": ["string", "null"], "description": "premier événement du fichier"},
            "last_event_at": {"bsonType": ["string", "null"], "description": "dernier événement du fichier"},
            "level_counts": COUNT_ARRAY, "event_type_counts": COUNT_ARRAY, "service_counts": COUNT_ARRAY,
            "distinct_ips": {"bsonType": ["int", "long"]}, "distinct_users": {"bsonType": ["int", "long"]},
        },
    },
    "searches": {
        "bsonType": "object",
        "title": "Historique d'une recherche",
        "required": ["user_id", "username", "query", "filters", "result_count", "created_at"],
        "properties": {
            "user_id": {"bsonType": "string"}, "username": {"bsonType": "string"},
            "query": {"bsonType": "string", "description": "texte recherché"},
            "filters": {"bsonType": "object", "description": "filtres utilisés (niveau, service, dates...)"},
            "result_count": {"bsonType": ["int", "long"], "minimum": 0},
            "created_at": {"bsonType": "date"},
            "page": {"bsonType": ["int", "long", "null"]}, "sort": {"bsonType": ["string", "null"]},
            "corrected_from": {"bsonType": ["string", "null"], "description": "requête d'origine si corrigée"},
            "duration_ms": {"bsonType": ["double", "int", "null"], "description": "temps de réponse"},
        },
    },
}


def apply_schemas(database):
    """Applique les validateurs $jsonSchema (niveau moderate : les anciens documents restent acceptés)."""
    applied = []
    for name, schema in SCHEMAS.items():
        try:
            if name not in database.list_collection_names():
                database.create_collection(name)
            database.command("collMod", name, validator={"$jsonSchema": schema}, validationLevel="moderate")
            applied.append(name)
        except Exception:  # base de test ou droits insuffisants : l'application fonctionne sans validateur
            pass
    return applied


def init_mongo(uri, db_name, default_password):
    """Connexion, création des index et des 3 comptes par défaut."""
    global db
    db = MongoClient(uri, serverSelectionTimeoutMS=5000)[db_name]
    db.users.create_index("username", unique=True)
    db.files.create_index([("uploaded_at", DESCENDING)])
    db.files.create_index("status")
    db.searches.create_index([("user_id", ASCENDING), ("created_at", DESCENDING)])
    db.searches.create_index([("created_at", DESCENDING)])
    db.files.create_index("checksum_sha256")
    db.files.create_index("uploaded_by")
    apply_schemas(db)
    for username, email, role in DEFAULT_USERS:
        if not db.users.find_one({"username": username}):
            db.users.insert_one({
                "username": username,
                "email": email,
                "password_hash": generate_password_hash(default_password),
                "role": role,
                "active": True,
                "created_at": datetime.now(timezone.utc),
            })
    return db


def ping():
    db.client.admin.command("ping")
    return "ok"
