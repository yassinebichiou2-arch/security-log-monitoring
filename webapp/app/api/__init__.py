from flask import Blueprint

api = Blueprint("api", __name__, url_prefix="/api")

from . import alerts, auth, docs, files, health, logs, metadata, ml, reports, stats, users  # noqa: E402,F401  (enregistre les routes)
