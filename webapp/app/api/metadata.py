"""
Métadonnées MongoDB : statistiques par agrégation, explorateur de requêtes, schémas et sauvegarde.
Chaque graphique de la page « Métadonnées » vient d'un pipeline d'agrégation renvoyé avec ses données,
pour pouvoir montrer la requête MongoDB exacte qui l'a produit.
"""
import io
import json
import re
import zipfile
from datetime import datetime, timedelta, timezone

from bson import json_util
from flask import Response, jsonify, request

from . import api
from .common import audit, to_json
from .decorators import login_required
from ..services import mongo_service

BACKUP_COLLECTIONS = ["files", "searches", "alerts", "alert_rules", "blocked_ips", "allowed_countries",
                      "audit", "reports", "settings"]


def day(field):
    return {"$dateToString": {"format": "%Y-%m-%d", "date": f"${field}"}}


def pipelines(since):
    """Les requêtes d'agrégation MongoDB de la page (une par graphique ou tableau)."""
    return {
        "files_per_day": ("files", [
            {"$match": {"uploaded_at": {"$gte": since}}},
            {"$group": {"_id": day("uploaded_at"), "files": {"$sum": 1}, "logs": {"$sum": "$log_count"},
                        "size": {"$sum": "$size"}}},
            {"$sort": {"_id": 1}}]),
        "files_by_status": ("files", [
            {"$group": {"_id": "$status", "count": {"$sum": 1}}}, {"$sort": {"count": -1}}]),
        "files_by_format": ("files", [
            {"$group": {"_id": "$format", "count": {"$sum": 1}, "size": {"$sum": "$size"},
                        "logs": {"$sum": "$log_count"}}}, {"$sort": {"count": -1}}]),
        "top_uploaders": ("files", [
            {"$group": {"_id": "$uploaded_by", "files": {"$sum": 1}, "logs": {"$sum": "$log_count"},
                        "size": {"$sum": "$size"}, "last": {"$max": "$uploaded_at"}}},
            {"$sort": {"files": -1}}, {"$limit": 10}]),
        "levels_in_files": ("files", [
            {"$unwind": "$level_counts"},
            {"$group": {"_id": "$level_counts.value", "count": {"$sum": "$level_counts.count"}}},
            {"$sort": {"count": -1}}]),
        "searches_per_day": ("searches", [
            {"$match": {"created_at": {"$gte": since}}},
            {"$group": {"_id": day("created_at"), "searches": {"$sum": 1}, "avg_results": {"$avg": "$result_count"},
                        "avg_ms": {"$avg": "$duration_ms"}}},
            {"$sort": {"_id": 1}}]),
        "top_queries": ("searches", [
            {"$match": {"query": {"$ne": ""}}},
            {"$group": {"_id": {"$toLower": "$query"}, "count": {"$sum": 1}, "avg_results": {"$avg": "$result_count"},
                        "last": {"$max": "$created_at"}}},
            {"$sort": {"count": -1}}, {"$limit": 10}]),
        "zero_result_queries": ("searches", [
            {"$match": {"result_count": 0, "query": {"$ne": ""}}},
            {"$group": {"_id": "$query", "count": {"$sum": 1}, "last": {"$max": "$created_at"}}},
            {"$sort": {"count": -1}}, {"$limit": 10}]),
        "searches_by_user": ("searches", [
            {"$group": {"_id": "$username", "searches": {"$sum": 1}, "last": {"$max": "$created_at"}}},
            {"$sort": {"searches": -1}}]),
    }


def run(collection, pipeline):
    return [to_json(d) for d in mongo_service.db[collection].aggregate(pipeline)]


def collection_stats():
    db, out = mongo_service.db, []
    for name in sorted(db.list_collection_names()):
        item = {"name": name, "count": db[name].estimated_document_count(), "size": None, "indexes": None}
        try:
            st = db.command("collStats", name)
            item.update(size=st.get("size"), storage=st.get("storageSize"), indexes=st.get("nindexes"),
                        avg_doc=st.get("avgObjSize"))
        except Exception:
            item["indexes"] = len(db[name].index_information())
        out.append(item)
    return out


@api.get("/metadata/overview")
@login_required("admin", "auditeur")
def metadata_overview():
    days = min(max(int(request.args.get("days", 30)), 1), 365)
    since = datetime.now(timezone.utc) - timedelta(days=days)
    db = mongo_service.db
    defs = pipelines(since)
    data = {name: run(col, pipe) for name, (col, pipe) in defs.items()}
    totals = list(db.files.aggregate([{"$group": {"_id": None, "files": {"$sum": 1}, "size": {"$sum": "$size"},
                                                  "logs": {"$sum": "$log_count"}}}]))
    t = totals[0] if totals else {"files": 0, "size": 0, "logs": 0}
    kpis = {
        "files": t["files"], "size": t["size"], "logs": t["logs"],
        "logs_ingested": sum(d["logs"] for d in db.files.aggregate([
            {"$match": {"status": "DONE"}}, {"$group": {"_id": None, "logs": {"$sum": "$log_count"}}}])),
        "files_error": db.files.count_documents({"status": "ERROR"}),
        "duplicates": db.files.count_documents({"duplicate_of": {"$nin": [None]}}),
        "searches": db.searches.count_documents({}),
        "zero_results": db.searches.count_documents({"result_count": 0}),
        "users_searching": len(db.searches.distinct("username")),
    }
    readable = {name: {"collection": col, "pipeline": json.loads(json_util.dumps(pipe))}
                for name, (col, pipe) in defs.items()}
    return jsonify(days=days, kpis=kpis, data=data, pipelines=readable, collections=collection_stats())


@api.get("/metadata/files")
@login_required("admin", "auditeur")
def metadata_files():
    """Explorateur de métadonnées : construit et renvoie le filtre MongoDB correspondant aux critères."""
    a, query = request.args, {}
    if a.get("status"):
        query["status"] = a["status"].upper()
    if a.get("format"):
        query["format"] = a["format"].lower()
    if a.get("uploaded_by"):
        query["uploaded_by"] = a["uploaded_by"]
    if a.get("name"):
        query["filename"] = {"$regex": re.escape(a["name"]), "$options": "i"}
    if a.get("level"):
        query["level_counts.value"] = a["level"].upper()
    if a.get("duplicates") == "1":
        query["duplicate_of"] = {"$nin": [None]}
    rng = {}
    if a.get("from"):
        rng["$gte"] = datetime.fromisoformat(a["from"].replace("Z", "+00:00"))
    if a.get("to"):
        rng["$lte"] = datetime.fromisoformat(a["to"].replace("Z", "+00:00"))
    if rng:
        query["uploaded_at"] = rng
    size = {}
    if a.get("min_kb"):
        size["$gte"] = int(float(a["min_kb"]) * 1024)
    if a.get("max_kb"):
        size["$lte"] = int(float(a["max_kb"]) * 1024)
    if size:
        query["size"] = size
    sort = a.get("sort", "uploaded_at")
    if sort not in ("uploaded_at", "filename", "size", "log_count", "error_count"):
        sort = "uploaded_at"
    order = 1 if a.get("order") == "asc" else -1
    limit = min(int(a.get("limit", 100)), 500)
    docs = mongo_service.db.files.find(query).sort(sort, order).limit(limit)
    return jsonify(query=json.loads(json_util.dumps(query)), sort={sort: order}, limit=limit,
                   total=mongo_service.db.files.count_documents(query), results=[to_json(d) for d in docs])


@api.get("/metadata/schema")
@login_required("admin", "auditeur")
def metadata_schema():
    out = {}
    for name, schema in mongo_service.SCHEMAS.items():
        active = None
        try:
            info = mongo_service.db.command("listCollections", filter={"name": name})["cursor"]["firstBatch"]
            active = bool(info and info[0].get("options", {}).get("validator"))
        except Exception:
            pass
        indexes = list(mongo_service.db[name].index_information().keys())
        out[name] = {"schema": schema, "validator_active": active, "indexes": indexes}
    return jsonify(out)


@api.get("/metadata/backup")
@login_required("admin")
def metadata_backup():
    """Sauvegarde des collections applicatives en JSON étendu MongoDB (dates et ObjectId conservés), dans un zip."""
    now = datetime.now(timezone.utc)
    buf, manifest = io.BytesIO(), {"database": mongo_service.db.name, "created_at": now.isoformat(), "collections": {}}
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name in BACKUP_COLLECTIONS:
            docs = list(mongo_service.db[name].find())
            z.writestr(f"{name}.json", json_util.dumps(docs, indent=2, ensure_ascii=False))
            manifest["collections"][name] = len(docs)
        z.writestr("manifest.json", json.dumps(manifest, indent=2, ensure_ascii=False))
    audit("BACKUP_MONGODB", mongo_service.db.name, manifest["collections"])
    name = f"sauvegarde_mongodb_{now:%Y%m%d_%H%M}.zip"
    return Response(buf.getvalue(), mimetype="application/zip",
                    headers={"Content-Disposition": f"attachment; filename={name}"})
