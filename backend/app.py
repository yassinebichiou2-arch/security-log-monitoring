import os
import requests
import redis
from flask import Flask, jsonify
from pymongo import MongoClient

app = Flask(__name__)

ES_HOST = os.getenv("ES_HOST", "http://localhost:9200")
MONGO_URI = os.getenv("MONGO_URI", "mongodb://localhost:27017")
REDIS_HOST = os.getenv("REDIS_HOST", "localhost")
REDIS_PASSWORD = os.getenv("REDIS_PASSWORD")


@app.route("/health")
def health():
    return jsonify(status="ok")


@app.route("/health/services")
def health_services():
    result = {}
    try:
        r = requests.get(f"{ES_HOST}/_cluster/health", timeout=3)
        result["elasticsearch"] = r.json().get("status")
    except Exception as e:
        result["elasticsearch"] = f"erreur: {e}"
    try:
        MongoClient(MONGO_URI, serverSelectionTimeoutMS=3000).admin.command("ping")
        result["mongodb"] = "ok"
    except Exception as e:
        result["mongodb"] = f"erreur: {e}"
    try:
        redis.Redis(host=REDIS_HOST, password=REDIS_PASSWORD, socket_timeout=3).ping()
        result["redis"] = "ok"
    except Exception as e:
        result["redis"] = f"erreur: {e}"
    return jsonify(result)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)