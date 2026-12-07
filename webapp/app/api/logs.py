import csv
import io
from datetime import datetime, timezone

from flask import Response, g, jsonify, request

from . import api
from .decorators import login_required
from ..services import es_service, mongo_service

FILTERS = ("q", "level", "service", "event_type", "status", "username", "ip", "country", "from", "to")
CSV_FIELDS = ["@timestamp", "level", "service", "event_type", "action", "status",
              "username", "source_ip", "resource", "message"]


def _filters():
    return {k: request.args[k] for k in FILTERS if request.args.get(k)}


@api.get("/logs/search")
@login_required("analyste", "admin")
def search_logs():
    args = _filters()
    page = max(int(request.args.get("page", 1)), 1)
    size = min(max(int(request.args.get("size", 20)), 1), 100)
    total, hits = es_service.search(args, page, size)
    # Historique de recherche (collection searches)
    mongo_service.db.searches.insert_one({
        "user_id": g.user["user_id"], "username": g.user["username"],
        "query": args.pop("q", ""), "filters": args,
        "result_count": total, "created_at": datetime.now(timezone.utc),
    })
    return jsonify(total=total, page=page, size=size, results=hits)


@api.get("/logs/export")
@login_required("analyste", "admin")
def export_logs():
    rows = es_service.scan_all(_filters())
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=CSV_FIELDS, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(rows)
    name = f"export_logs_{datetime.now():%Y%m%d_%H%M}.csv"
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename={name}"})


@api.get("/logs/<log_id>")
@login_required("analyste", "admin")
def get_log(log_id):
    log = es_service.get_log(log_id)
    return (jsonify(log), 200) if log else (jsonify(error="Log introuvable"), 404)


@api.get("/searches")
@login_required()
def my_searches():
    docs = mongo_service.db.searches.find({"user_id": g.user["user_id"]}).sort("created_at", -1).limit(50)
    return jsonify([{**{k: v for k, v in d.items() if k != "_id"}, "id": str(d["_id"])} for d in docs])
