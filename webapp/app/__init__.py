from flask import Flask, jsonify, render_template, request

from .config import Config
from .services import es_service, mongo_service, redis_service


def create_app(config=Config):
    app = Flask(__name__)
    app.config.from_object(config)
    app.json.ensure_ascii = False

    es_service.init_es(app.config["ES_HOST"], app.config["ES_INDEX"])
    mongo_service.init_mongo(app.config["MONGO_URI"], app.config["MONGO_DB"], app.config["DEFAULT_PASSWORD"])
    redis_service.init_redis(app.config["REDIS_HOST"], app.config["REDIS_PASSWORD"])

    from .api import api
    from .live import sock
    from .web import web
    app.register_blueprint(api)
    app.register_blueprint(web)
    sock.init_app(app)

    @app.get("/health")
    def simple_health():  # utilisé par le health check Docker
        return jsonify(status="ok")

    @app.errorhandler(404)
    def not_found(_error):   # JSON pour l'API, page personnalisee pour le navigateur
        if request.path.startswith("/api/"):
            return jsonify(error="Ressource introuvable", path=request.path), 404
        return render_template("404.html", path=request.path), 404

    return app
