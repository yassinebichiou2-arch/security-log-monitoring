"""Pages de l'interface Web (Jinja2 + Bootstrap 5). Les données sont chargées en JavaScript depuis /api."""
from functools import wraps

from flask import Blueprint, g, redirect, render_template, request, url_for

from .api.decorators import COOKIE
from .services import redis_service

web = Blueprint("web", __name__)

ALL = ("admin", "analyste", "auditeur")
NAV = [
    ("web.dashboard", "Tableau de bord", "bi-speedometer2", ALL),
    ("web.upload", "Upload", "bi-cloud-arrow-up", ("admin",)),
    ("web.search", "Recherche", "bi-search", ("analyste", "admin")),
    ("web.alerts", "Alertes", "bi-bell", ("analyste", "admin")),
    ("web.live", "Live logs", "bi-activity", ("analyste", "admin")),
    ("web.history", "Historique", "bi-clock-history", ("analyste", "admin")),
    ("web.administration", "Administration", "bi-gear", ("admin",)),
    ("web.metadata", "Métadonnées", "bi-database", ("auditeur", "admin")),
    ("web.machine_learning", "Machine Learning", "bi-cpu", ALL),
    ("web.compliance", "Conformité", "bi-file-earmark-check", ("auditeur", "admin")),
]


def page(*roles):
    """Protège une page : redirige vers /login sans session, page 403 si le rôle n'est pas autorisé."""
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            session = redis_service.get_session(request.cookies.get(COOKIE))
            if not session:
                return redirect(url_for("web.login"))
            g.user = session
            g.nav = [n for n in NAV if session["role"] in n[3]]
            if roles and session["role"] not in roles:
                return render_template("forbidden.html"), 403
            return view(*args, **kwargs)
        return wrapper
    return decorator


@web.get("/")
def index():
    return redirect(url_for("web.dashboard"))


@web.get("/login")
def login():
    if redis_service.get_session(request.cookies.get(COOKIE)):
        return redirect(url_for("web.dashboard"))
    return render_template("login.html")


@web.get("/dashboard")
@page()
def dashboard():
    return render_template("dashboard.html")


@web.get("/upload")
@page("admin")
def upload():
    return render_template("upload.html")


@web.get("/search")
@page("analyste", "admin")
def search():
    return render_template("search.html")


@web.get("/alerts")
@page("analyste", "admin")
def alerts():
    return render_template("alerts.html")


@web.get("/live")
@page("analyste", "admin")
def live():
    return render_template("live.html")


@web.get("/history")
@page("analyste", "admin")
def history():
    return render_template("history.html")


@web.get("/administration")
@page("admin")
def administration():
    return render_template("admin.html")


@web.get("/metadata")
@page("auditeur", "admin")
def metadata():
    return render_template("metadata.html")


@web.get("/compliance")
@page("auditeur", "admin")
def compliance():
    return render_template("compliance.html")


@web.get("/ml")
@page()
def machine_learning():
    return render_template("ml.html")
