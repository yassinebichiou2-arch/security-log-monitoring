import csv
import hashlib
import io
import json
import os
import re
import shutil
import time
from collections import Counter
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
LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
FORMATS = ("csv", "json", "txt")

# Format TXT (une ligne par log, style syslog) :
#   2026-12-07T23:15:22Z ERROR [ssh] type=auth action=login status=failure user=root ip=41.226.12.10 Failed password for root
TXT_LINE = re.compile(r"^(?P<timestamp>\S+)\s+(?P<level>[A-Z]+)\s+\[(?P<service>[^\]]+)\]\s*(?P<rest>.*)$")
TXT_PAIR = re.compile(r'(\w+)=("[^"]*"|\S+)')
TXT_KEYS = {"type": "event_type", "event_type": "event_type", "action": "action", "status": "status",
            "user": "username", "username": "username", "ip": "source_ip", "source_ip": "source_ip",
            "resource": "resource", "msg": "message", "message": "message"}
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def parse_txt_line(line):
    """Transforme une ligne TXT en dictionnaire avec les mêmes champs que le CSV, ou None si illisible."""
    m = TXT_LINE.match(line.strip())
    if not m:
        return None
    row = {f: "" for f in FIELDS}
    row.update(timestamp=m["timestamp"], level=m["level"], service=m["service"])
    rest = m["rest"]
    for key, value in TXT_PAIR.findall(rest):
        if key.lower() in TXT_KEYS:
            row[TXT_KEYS[key.lower()]] = value.strip('"')
    free_text = TXT_PAIR.sub("", rest).strip()
    if not row["message"]:
        row["message"] = free_text or rest
    if not row["source_ip"]:                       # IP trouvée dans le texte libre
        ip = IPV4.search(rest)
        row["source_ip"] = ip.group(0) if ip else ""
    if not row["event_type"]:                      # type deviné à partir du message
        low = row["message"].lower()
        row["event_type"] = "auth" if any(w in low for w in ("password", "login", "logon", "authentication")) else "system"
    return row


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


def validate(content, fmt, rows=None):
    """Vérifie le fichier et renvoie (nombre_de_logs, liste_d_erreurs). Les lignes valides vont dans `rows`."""
    errors, count = [], 0
    rows = rows if rows is not None else []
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
                rows.append(row)
    elif fmt == "txt":
        for n, line in enumerate(content.splitlines(), start=1):
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            count += 1
            row = parse_txt_line(line)
            if row is None:
                errors.append(f"ligne {n} : format TXT attendu « DATE NIVEAU [service] clé=valeur ... message »")
                continue
            err = _check_row(row, n)
            if err:
                errors.append(err)
            else:
                rows.append(row)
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
            err = _check_row(row, n) if isinstance(row, dict) else f"ligne {n} : objet JSON attendu"
            if err:
                errors.append(err)
            else:
                rows.append(row)
    if count == 0:
        errors.append("le fichier ne contient aucun log")
    return count, errors[:20]


def _counts(rows, field):
    """[{"value": "INFO", "count": 12}, ...] : format tableau, facile à agréger dans MongoDB ($unwind)."""
    return [{"value": k, "count": v} for k, v in Counter(r.get(field) or "-" for r in rows).most_common()]


def profile(rows, raw, content):
    """Métadonnées détaillées d'un fichier de logs, enregistrées dans la collection files."""
    dates = sorted(r["timestamp"] for r in rows if r.get("timestamp"))
    return {
        "checksum_sha256": hashlib.sha256(raw).hexdigest(),
        "encoding": "utf-8-sig" if raw.startswith(b"\xef\xbb\xbf") else "utf-8",
        "line_count": content.count("\n") + (0 if content.endswith("\n") else 1),
        "first_event_at": dates[0] if dates else None,
        "last_event_at": dates[-1] if dates else None,
        "level_counts": _counts(rows, "level"),
        "event_type_counts": _counts(rows, "event_type"),
        "service_counts": _counts(rows, "service"),
        "distinct_ips": len({r.get("source_ip") for r in rows if r.get("source_ip")}),
        "distinct_users": len({r.get("username") for r in rows if r.get("username")}),
    }


@api.post("/files")
@login_required("admin")
def upload_file():
    f = request.files.get("file")
    if not f or not f.filename:
        return jsonify(error="Aucun fichier envoyé (champ 'file')"), 400
    name = secure_filename(f.filename)
    fmt = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if fmt not in FORMATS:
        return jsonify(error="Format refusé : seuls .csv, .json et .txt sont acceptés"), 400

    raw = f.read()
    if len(raw) > current_app.config["MAX_UPLOAD_MB"] * 1024 * 1024:
        return jsonify(error=f"Fichier trop volumineux (max {current_app.config['MAX_UPLOAD_MB']} Mo)"), 413
    try:
        content = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return jsonify(error="Le fichier doit être encodé en UTF-8"), 400

    rows = []
    count, errors = validate(content, fmt, rows)
    meta = profile(rows, raw, content)
    twin = mongo_service.db.files.find_one({"checksum_sha256": meta["checksum_sha256"]}, {"_id": 1})
    doc = {
        "filename": name, "original_filename": f.filename, "format": fmt, "size": len(raw),
        "status": "ERROR" if errors else "VALIDATED",
        "log_count": count, "error_count": len(errors), "uploaded_by": g.user["username"],
        "uploaded_at": datetime.now(timezone.utc),
        "error": "; ".join(errors) if errors else None,
        "duplicate_of": str(twin["_id"]) if twin else None,     # même contenu déjà importé
        # Le TXT est converti en JSON (une ligne par log) : il passe ensuite par le pipeline Logstash auth-json
        "stage_format": "json" if fmt == "txt" else fmt,
        **meta,
    }
    doc_id = mongo_service.db.files.insert_one(doc).inserted_id
    audit("UPLOAD_FILE", name, {"status": doc["status"], "log_count": count})
    if not errors:
        os.makedirs(current_app.config["STAGING_DIR"], exist_ok=True)
        path = os.path.join(current_app.config["STAGING_DIR"], f"{doc_id}.{doc['stage_format']}")
        with open(path, "wb") as out:
            if fmt == "txt":
                out.write("".join(json.dumps({k: v for k, v in r.items() if v}, ensure_ascii=False) + "\n"
                                  for r in rows).encode("utf-8"))
            else:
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
    ext = doc.get("stage_format", doc["format"])
    path = os.path.join(current_app.config["STAGING_DIR"], f"{doc['_id']}.{ext}")
    if not os.path.exists(path):
        return jsonify(error="Aperçu indisponible (fichier en erreur ou déjà ingéré)"), 409
    with open(path, encoding="utf-8-sig") as fh:
        if ext == "csv":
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
    ext = doc.get("stage_format", doc["format"])
    src = os.path.join(current_app.config["STAGING_DIR"], f"{doc['_id']}.{ext}")
    dst = os.path.join(current_app.config["LOGS_INPUT_DIR"], f"upload_{doc['_id']}.{ext}")
    files = mongo_service.db.files
    files.update_one({"_id": doc["_id"]}, {"$set": {"status": "INGESTING"}})
    started = time.perf_counter()
    try:
        shutil.move(src, dst)   # Filebeat détecte le nouveau fichier et l'envoie à Logstash
    except OSError as e:
        files.update_one({"_id": doc["_id"]}, {"$set": {"status": "ERROR", "error": str(e)}})
        return jsonify(error=f"Copie impossible : {e}"), 500
    files.update_one({"_id": doc["_id"]}, {"$set": {
        "status": "DONE", "ingested_at": datetime.now(timezone.utc), "ingested_by": g.user["username"],
        "ingest_duration_ms": round((time.perf_counter() - started) * 1000, 1)}})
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
