from datetime import datetime, timezone

from pymongo import ASCENDING, DESCENDING, MongoClient
from werkzeug.security import generate_password_hash

db = None

DEFAULT_USERS = [
    ("admin", "admin@soc.local", "admin"),
    ("analyste", "analyste@soc.local", "analyste"),
    ("auditeur", "auditeur@soc.local", "auditeur"),
]


def init_mongo(uri, db_name, default_password):
    """Connexion, création des index et des 3 comptes par défaut."""
    global db
    db = MongoClient(uri, serverSelectionTimeoutMS=5000)[db_name]
    db.users.create_index("username", unique=True)
    db.files.create_index([("uploaded_at", DESCENDING)])
    db.files.create_index("status")
    db.searches.create_index([("user_id", ASCENDING), ("created_at", DESCENDING)])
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
