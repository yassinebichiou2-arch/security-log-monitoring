import csv
import io
import json
import os
import shutil
from datetime import datetime, timezone

from bson import ObjectId
from bson.errors import InvalidId
from flask import current_app, g, jsonify, request
from werkzeug.utils import secure_filename

from . import api
from .common import audit
from .decorators import login_required
from ..services import mongo_service

FIELDS = ["timestamp", "level", "service", "event_type", "action", "status",
          "username", "source_ip", "resource", "message"]
REQUIRED = {"timestamp", "level", "event_type", "source_ip"}
LEVELS = {"INFO", "WARNING", "ERROR", "CRITICAL"}


def _serialize(doc):
    doc["id"] = str(doc.pop("_id"))
    return doc


def _check_row(row, n):
    missing = [f for f in REQUIRED if not row.get(f)]
    if missing:
        return f"ligne {n} : champ(s) manquant(s) {', '.join(missing)}"
    if row["level"] not in LEVELS:
        return f"ligne {n} : niveau inconnu '{row['level']}'"
    try:
        datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00"))
    except ValueError:
        return f"ligne {n} : date invalide '{row['timestamp']}'"
    return None


def validate(content, fmt):
    """Vérifie le fichier et renvoie (nombre_de_logs, liste_d_erreurs)."""
    errors, count = [], 0
    if fmt == "csv":
        reader = csv.DictReader(io.StringIO(content))
        if reader.fieldnames != FIELDS:   # le pipeline Logstash lit les colonnes dans cet ordre
            return 0, [f"en-tête CSV invalide : colonnes attendues dans l'ordre {', '.join(FIELDS)}"]
        for n, row in enumerate(reader, start=2):
            count += 1
            err = _check_row(row, n)
            if err:
                errors.append(err)
    else:
        for n, line in enumerate(content.splitlines(), start=1):
            if not line.strip():
                continue
            count += 1
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                errors.append(f"ligne {n} : JSON invalide")
                continue
            err = _check_row(row, n)
            if err:
                errors.append(err)
    if count == 0:
        errors.append("le fichier ne contient aucun log")
    return count, errors[:20]


@api.post("/files")
@login_required("admin")
def upload_file():
    f = request.files.get("file")
    if not f or not f.filename:
        return jsonify(error="Aucun fichier envoyé (champ 'file')"), 400
    name = secure_filename(f.filename)
    fmt = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if fmt not in ("csv", "json"):
        return jsonify(error="Format refusé : seuls .csv et .json sont acceptés"), 400

    raw = f.read()
    if len(raw) > current_app.config["MAX_UPLOAD_MB"] * 1024 * 1024:
        return jsonify(error=f"Fichier trop volumineux (max {current_app.config['MAX_UPLOAD_MB']} Mo)"), 413
    try:
        content = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return jsonify(error="Le fichier doit être encodé en UTF-8"), 400

    count, errors = validate(content, fmt)
    doc = {
        "filename": name, "format": fmt, "size": len(raw),
        "status": "ERROR" if errors else "VALIDATED",
        "log_count": count, "uploaded_by": g.user["username"],
        "uploaded_at": datetime.now(timezone.utc),
        "error": "; ".join(errors) if errors else None,
    }
    doc_id = mongo_service.db.files.insert_one(doc).inserted_id
    audit("UPLOAD_FILE", name, {"status": doc["status"], "log_count": count})
    if not errors:
        os.makedirs(current_app.config["STAGING_DIR"], exist_ok=True)
        with open(os.path.join(current_app.config["STAGING_DIR"], f"{doc_id}.{fmt}"), "wb") as out:
            out.write(raw)
    return jsonify(_serialize(doc)), (400 if errors else 201)


def _get_file(file_id):
    try:
        return mongo_service.db.files.find_one({"_id": ObjectId(file_id)})
    except InvalidId:
        return None


@api.get("/files/<file_id>/preview")
@login_required("admin")
def preview_file(file_id):
    doc = _get_file(file_id)
    if not doc:
        return jsonify(error="Fichier introuvable"), 404
    path = os.path.join(current_app.config["STAGING_DIR"], f"{doc['_id']}.{doc['format']}")
    if not os.path.exists(path):
        return jsonify(error="Aperçu indisponible (fichier en erreur ou déjà ingéré)"), 409
    with open(path, encoding="utf-8-sig") as fh:
        if doc["format"] == "csv":
            rows = [row for _, row in zip(range(10), csv.DictReader(fh))]
        else:
            rows = [json.loads(line) for _, line in zip(range(10), fh) if line.strip()]
    return jsonify(filename=doc["filename"], log_count=doc["log_count"], preview=rows)


@api.post("/files/<file_id>/ingest")
@login_required("admin")
def ingest_file(file_id):
    doc = _get_file(file_id)
    if not doc:
        return jsonify(error="Fichier introuvable"), 404
    if doc["status"] != "VALIDATED":
        return jsonify(error=f"Ingestion impossible : statut {doc['status']}"), 409
    src = os.path.join(current_app.config["STAGING_DIR"], f"{doc['_id']}.{doc['format']}")
    dst = os.path.join(current_app.config["LOGS_INPUT_DIR"], f"upload_{doc['_id']}.{doc['format']}")
    files = mongo_service.db.files
    files.update_one({"_id": doc["_id"]}, {"$set": {"status": "INGESTING"}})
    try:
        shutil.move(src, dst)   # Filebeat détecte le nouveau fichier et l'envoie à Logstash
    except OSError as e:
        files.update_one({"_id": doc["_id"]}, {"$set": {"status": "ERROR", "error": str(e)}})
        return jsonify(error=f"Copie impossible : {e}"), 500
    files.update_one({"_id": doc["_id"]}, {"$set": {"status": "DONE", "ingested_at": datetime.now(timezone.utc)}})
    audit("INGEST_FILE", doc["filename"], {"log_count": doc["log_count"]})
    return jsonify(message="Fichier transmis à Filebeat pour indexation", status="DONE", path=dst)


@api.get("/files")
@login_required("admin")
def list_files():
    query = {}
    if request.args.get("status"):
        query["status"] = request.args["status"].upper()
    if request.args.get("format"):
        query["format"] = request.args["format"].lower()
    sort_field = request.args.get("sort", "uploaded_at")
    if sort_field not in ("uploaded_at", "filename", "size", "log_count"):
        sort_field = "uploaded_at"
    order = 1 if request.args.get("order") == "asc" else -1
    docs = mongo_service.db.files.find(query).sort(sort_field, order).limit(200)
    return jsonify([_serialize(d) for d in docs])
