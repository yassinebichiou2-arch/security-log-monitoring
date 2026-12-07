from flask import jsonify

from . import api
from ..services import es_service, mongo_service, redis_service


@api.get("/health")
def health():
    result = {}
    for name, check in (("elasticsearch", es_service.ping),
                        ("mongodb", mongo_service.ping),
                        ("redis", redis_service.ping)):
        try:
            result[name] = check()
        except Exception as e:  # le service est indisponible
            result[name] = f"erreur: {e}"
    ok = all(v in ("ok", "green", "yellow") for v in result.values())
    return jsonify(status="ok" if ok else "degraded", services=result), (200 if ok else 503)
