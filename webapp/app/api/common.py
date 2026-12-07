from datetime import datetime

from bson import ObjectId
from bson.errors import InvalidId


def to_json(doc):
    """Convertit un document MongoDB en dict sérialisable (ObjectId -> str)."""
    out = {}
    for k, v in doc.items():
        if isinstance(v, ObjectId):
            v = str(v)
        elif isinstance(v, datetime):
            v = v.isoformat()
        elif isinstance(v, list):
            v = [to_json(x) if isinstance(x, dict) else x for x in v]
        out["id" if k == "_id" else k] = v
    return out


def oid(value):
    try:
        return ObjectId(value)
    except (InvalidId, TypeError):
        return None
