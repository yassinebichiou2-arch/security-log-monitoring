"""Rapport mensuel de conformité en PDF (ReportLab)."""
import io
from datetime import datetime, timezone

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from . import es_service, mongo_service

MOIS = ["janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août",
        "septembre", "octobre", "novembre", "décembre"]


def month_bounds(month):
    """'2026-12' -> (1er décembre 2026, 1er janvier 2027) en UTC."""
    year, m = (int(x) for x in month.split("-"))
    start = datetime(year, m, 1, tzinfo=timezone.utc)
    end = datetime(year + (m == 12), m % 12 + 1, 1, tzinfo=timezone.utc)
    return start, end


def collect(month):
    start, end = month_bounds(month)
    es_stats = es_service.month_report(start, end)
    db = mongo_service.db
    period = {"created_at": {"$gte": start, "$lt": end}}
    alerts = list(db.alerts.find(period))
    resolved = [a for a in alerts if a.get("resolved_at")]
    mttr = (sum((a["resolved_at"] - a["created_at"]).total_seconds() for a in resolved) / len(resolved) / 60
            if resolved else None)
    by_sev = {}
    for a in alerts:
        by_sev[a["severity"]] = by_sev.get(a["severity"], 0) + 1
    auth = es_stats["auth"]
    auth_total = sum(auth.values())
    return {**es_stats,
            "auth_success_rate": round(auth.get("success", 0) / auth_total * 100, 2) if auth_total else None,
            "alerts_total": len(alerts), "alerts_resolved": len(resolved), "alerts_by_severity": by_sev,
            "mttr_minutes": round(mttr, 1) if mttr is not None else None,
            "blocked_ips": db.blocked_ips.count_documents({"blocked_at": {"$gte": start, "$lt": end}}),
            "admin_actions": db.audit.count_documents({"at": {"$gte": start, "$lt": end}})}


def _table(rows, widths):
    t = Table(rows, colWidths=widths)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f3a5f")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 10),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#c8d0da")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f3f6f9")]),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    return t


def _pairs(title, data, label="Valeur"):
    rows = [[title, label]] + [[str(k), str(v)] for k, v in data.items()]
    return rows if len(rows) > 1 else [[title, label], ["Aucune donnée", "-"]]


def build_pdf(month, stats):
    start, _ = month_bounds(month)
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=2 * cm, rightMargin=2 * cm,
                            topMargin=1.8 * cm, bottomMargin=1.8 * cm,
                            title=f"Rapport de conformité {month}")
    st = getSampleStyleSheet()
    h2 = st["Heading2"]
    body = st["BodyText"]
    fmt = lambda v, suffix="": "-" if v is None else f"{v}{suffix}"  # noqa: E731
    story = [
        Paragraph("Rapport mensuel de conformité sécurité", st["Title"]),
        Paragraph(f"Période : {MOIS[start.month - 1]} {start.year} &nbsp;·&nbsp; "
                  f"Généré le {datetime.now(timezone.utc):%d/%m/%Y à %H:%M} UTC", body),
        Spacer(1, 0.5 * cm),
        Paragraph("1. Indicateurs clés", h2),
        _table([["Indicateur", "Valeur"],
                ["Logs de sécurité analysés", f"{stats['total_logs']:,}".replace(",", " ")],
                ["Taux de réussite des authentifications", fmt(stats["auth_success_rate"], " %")],
                ["Accès refusés à des ressources sensibles", str(stats["denied_access"])],
                ["Alertes déclenchées", str(stats["alerts_total"])],
                ["Alertes résolues", str(stats["alerts_resolved"])],
                ["Temps moyen de résolution (MTTR)", fmt(stats["mttr_minutes"], " min")],
                ["Adresses IP bloquées", str(stats["blocked_ips"])],
                ["Actions d'administration tracées", str(stats["admin_actions"])]], [11 * cm, 6 * cm]),
        Spacer(1, 0.4 * cm),
        Paragraph("2. Répartition des logs", h2),
        _table(_pairs("Niveau de gravité", stats["by_level"], "Nombre"), [11 * cm, 6 * cm]),
        Spacer(1, 0.3 * cm),
        _table(_pairs("Type d'événement", stats["by_event_type"], "Nombre"), [11 * cm, 6 * cm]),
        Spacer(1, 0.4 * cm),
        Paragraph("3. Menaces détectées", h2),
        _table(_pairs("Type d'intrusion (IDS)", stats["intrusions"], "Nombre"), [11 * cm, 6 * cm]),
        Spacer(1, 0.3 * cm),
        _table(_pairs("Gravité des alertes", stats["alerts_by_severity"], "Nombre"), [11 * cm, 6 * cm]),
        Spacer(1, 0.3 * cm),
        _table(_pairs("IP avec le plus d'échecs de connexion", stats["top_failed_ips"], "Échecs"), [11 * cm, 6 * cm]),
        Spacer(1, 0.3 * cm),
        _table(_pairs("Pays d'origine des connexions", stats["countries"], "Logs"), [11 * cm, 6 * cm]),
        Spacer(1, 0.5 * cm),
        Paragraph("Rapport généré automatiquement par la plateforme Security Log Monitoring "
                  "(Elasticsearch, MongoDB, Redis). Il sert de pièce justificative pour l'audit "
                  "de conformité.", st["Italic"]),
    ]
    doc.build(story)
    return buf.getvalue()
