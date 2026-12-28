import os
import re
from datetime import datetime, timezone

from flask import current_app, jsonify, request, send_file

from . import api
from .common import to_json
from .decorators import login_required
from ..services import mongo_service, report_service


def _last_months(n=6):
    now = datetime.now(timezone.utc)
    y, m = now.year, now.month
    out = []
    for _ in range(n):
        out.append(f"{y}-{m:02d}")
        y, m = (y - 1, 12) if m == 1 else (y, m - 1)
    return out


@api.get("/reports")
@login_required("auditeur", "admin")
def list_reports():
    generated = {r["month"]: r for r in mongo_service.db.reports.find()}
    return jsonify([{"month": m, "generated_at": generated[m]["generated_at"].isoformat() if m in generated else None,
                     "stats": generated.get(m, {}).get("stats")} for m in _last_months()])


@api.get("/reports/<month>")
@login_required("auditeur", "admin")
def download_report(month):
    if not re.fullmatch(r"\d{4}-(0[1-9]|1[0-2])", month):
        return jsonify(error="Mois invalide, format attendu AAAA-MM"), 400
    folder = current_app.config["REPORTS_DIR"]
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, f"rapport_conformite_{month}.pdf")
    current = month == _last_months(1)[0]
    if current or not os.path.exists(path):          # le mois en cours est toujours recalculé
        stats = report_service.collect(month)
        with open(path, "wb") as f:
            f.write(report_service.build_pdf(month, stats))
        mongo_service.db.reports.update_one({"month": month}, {"$set": {
            "month": month, "generated_at": datetime.now(timezone.utc), "file_path": path, "stats": stats}}, upsert=True)
    return send_file(path, mimetype="application/pdf", as_attachment=request.args.get("download") == "1",
                     download_name=os.path.basename(path))


@api.get("/audit")
@login_required("auditeur", "admin")
def audit_log():
    docs = mongo_service.db.audit.find().sort([("at", -1), ("_id", -1)]).limit(200)
    return jsonify([to_json(d) for d in docs])
