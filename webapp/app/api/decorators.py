from functools import wraps

from flask import current_app, g, jsonify, request

from ..services import redis_service

COOKIE = "session_id"


def login_required(*roles):
    """Protège une route : 401 sans session, 403 si le rôle n'est pas autorisé, 429 si trop de requêtes."""
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            sid = request.cookies.get(COOKIE) or request.headers.get("X-Session-Id")
            session = redis_service.get_session(sid)
            if not session:
                return jsonify(error="Authentification requise"), 401
            if roles and session["role"] not in roles:
                return jsonify(error="Accès refusé pour le rôle " + session["role"]), 403
            if redis_service.hit_rate_limit(session["username"], current_app.config["RATE_LIMIT"]):
                return jsonify(error="Trop de requêtes, réessayez dans une minute"), 429
            g.user = session
            g.session_id = sid
            return view(*args, **kwargs)
        return wrapper
    return decorator
