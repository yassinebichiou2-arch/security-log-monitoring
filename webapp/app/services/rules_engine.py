"""
Moteur d'évaluation des règles d'alerte (partagé par le worker et l'API).
Le même fichier existe dans worker/ et dans webapp/app/services/ : la règle testée
depuis l'interface est évaluée exactement comme le fera le worker.

Types de règles :
  BRUTE_FORCE  échecs de connexion par IP >= seuil sur la fenêtre        (blocage de l'IP)
  COUNTRY      connexion réussie depuis un pays hors liste blanche
  THRESHOLD    seuil numérique : nombre de logs (requête ES) > seuil sur la fenêtre,
               éventuellement par valeur d'un champ (group_by, ex : source_ip)
  PATTERN      motif de texte (regex) trouvé dans le message des logs de la fenêtre
  SILENCE      absence de logs : aucun log de la requête pendant la fenêtre
  ANOMALY      anomalie : volume de la dernière fenêtre > seuil x moyenne des 24 fenêtres précédentes
"""
import json
import re
from datetime import datetime, timedelta, timezone

RULE_TYPES = ["BRUTE_FORCE", "COUNTRY", "THRESHOLD", "PATTERN", "SILENCE", "ANOMALY"]
WINDOWS = [5, 15, 60, 1440]
SEVERITIES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
GROUP_FIELDS = ["", "source_ip", "username", "service", "event_type", "level", "geo.country_iso", "action"]
DEFAULT_QUERIES = {
    "BRUTE_FORCE": {"bool": {"filter": [{"term": {"event_type": "auth"}}, {"term": {"status": "failure"}}]}},
    "COUNTRY": {"bool": {"filter": [{"term": {"event_type": "auth"}}, {"term": {"status": "success"}}]}},
}


def now_utc():
    return datetime.now(timezone.utc)


def parse_query(rule):
    """La requête Elasticsearch de la règle (JSON du Query DSL). Vide = tous les logs."""
    q = rule.get("query") or DEFAULT_QUERIES.get(rule.get("type")) or {"match_all": {}}
    if isinstance(q, str):
        q = json.loads(q) if q.strip() else {"match_all": {}}
    if not isinstance(q, dict) or len(q) != 1:
        raise ValueError("la requête doit être un objet JSON du Query DSL, ex : {\"term\": {\"level\": \"ERROR\"}}")
    return q


def validate_rule(rule):
    """Renvoie un message d'erreur, ou None si la règle est valide."""
    if rule.get("type") not in RULE_TYPES:
        return f"type inconnu (attendu : {', '.join(RULE_TYPES)})"
    if not str(rule.get("name", "")).strip():
        return "le nom de la règle est obligatoire"
    if rule.get("window_min") not in WINDOWS:
        return "fenêtre temporelle : 5, 15, 60 ou 1440 minutes"
    if rule.get("severity") not in SEVERITIES:
        return f"gravité : {', '.join(SEVERITIES)}"
    for field in ("threshold", "cooldown_min"):
        if not isinstance(rule.get(field), (int, float)) or rule[field] < 0:
            return f"{field} doit être un nombre positif"
    if rule.get("group_by", "") not in GROUP_FIELDS:
        return f"regroupement possible par : {', '.join(f for f in GROUP_FIELDS if f)}"
    if rule["type"] == "PATTERN":
        try:
            re.compile(rule.get("pattern") or "")
        except re.error as e:
            return f"expression régulière invalide : {e}"
        if not rule.get("pattern"):
            return "un motif (regex) est obligatoire pour une règle PATTERN"
    try:
        parse_query(rule)
    except (ValueError, json.JSONDecodeError) as e:
        return f"requête Elasticsearch invalide : {e}"
    return None


def window_filter(rule, end, minutes=None):
    start = end - timedelta(minutes=minutes or rule["window_min"])
    return {"bool": {"filter": [parse_query(rule),
                                {"range": {"@timestamp": {"gte": start.isoformat(), "lte": end.isoformat()}}}]}}


def _get(doc, path):
    for part in path.split("."):
        doc = (doc or {}).get(part)
    return doc


def search_link(rule, finding, end):
    """Paramètres de la page Recherche pour voir les logs concernés."""
    params = {"from": (end - timedelta(minutes=rule["window_min"])).isoformat(), "to": end.isoformat()}
    field_to_param = {"source_ip": "ip", "username": "username", "service": "service", "event_type": "event_type",
                      "level": "level", "geo.country_iso": "country"}
    for field, value in (finding.get("fields") or {}).items():
        if field in field_to_param and value:
            params[field_to_param[field]] = value
    return params


def evaluate(es, index, rule, allowed_countries=None, end=None):
    """
    Évalue une règle maintenant. Renvoie
    {"triggered": bool, "value": nombre mesuré, "summary": texte, "findings": [...]}
    chaque finding = {"key": identifiant de l'incident, "value": n, "message": texte, "fields": {...}}
    """
    end = end or now_utc()
    t, thr, win = rule["type"], rule.get("threshold", 0), rule["window_min"]
    q = window_filter(rule, end)
    findings, value = [], 0

    if t in ("THRESHOLD", "BRUTE_FORCE") and (rule.get("group_by") or t == "BRUTE_FORCE"):
        field = rule.get("group_by") or "source_ip"
        res = es.search(index=index, size=0, query=q, aggs={"g": {"terms": {"field": field, "size": 50}}})
        buckets = res["aggregations"]["g"]["buckets"]
        value = max((b["doc_count"] for b in buckets), default=0)
        for b in buckets:
            hit = b["doc_count"] >= thr if t == "BRUTE_FORCE" else b["doc_count"] > thr
            if hit:
                findings.append({"key": f"{field}={b['key']}", "value": b["doc_count"], "fields": {field: b["key"]},
                                 "message": f"{rule['name']} : {b['doc_count']} logs pour {field} = {b['key']} "
                                            f"en {win} min (seuil {thr})"})
    elif t == "THRESHOLD":
        value = es.count(index=index, query=q)["count"]
        if value > thr:
            findings.append({"key": "global", "value": value, "fields": {},
                             "message": f"{rule['name']} : {value} logs en {win} min (seuil {thr})"})
    elif t == "SILENCE":
        value = es.count(index=index, query=q)["count"]
        if value == 0:
            findings.append({"key": "silence", "value": 0, "fields": {},
                             "message": f"{rule['name']} : aucun log reçu depuis {win} min"})
    elif t in ("PATTERN", "COUNTRY"):
        res = es.search(index=index, size=1000, query=q, sort=[{"@timestamp": "desc"}])
        docs = [h["_source"] for h in res["hits"]["hits"]]
        if t == "PATTERN":
            rx = re.compile(rule["pattern"], re.IGNORECASE)
            matched = [d for d in docs if rx.search(str(d.get("message", "")))]
            value = len(matched)
            groups = {}
            field = rule.get("group_by")
            for d in matched:
                groups.setdefault(_get(d, field) if field else "global", []).append(d)
            for key, items in groups.items():
                if len(items) >= max(thr, 1):
                    findings.append({"key": f"{field}={key}" if field else "global", "value": len(items),
                                     "fields": {field: key} if field else {},
                                     "message": f"{rule['name']} : motif /{rule['pattern']}/ trouvé {len(items)} fois "
                                                f"en {win} min" + (f" ({field} = {key})" if field else "")})
        else:
            allowed = set(allowed_countries or [])
            foreign = [d for d in docs if _get(d, "geo.country_iso") and _get(d, "geo.country_iso") not in allowed]
            value = len(foreign)
            seen = set()
            for d in foreign:
                key = f"{d.get('username')}@{_get(d, 'geo.country_iso')}"
                if key not in seen:
                    seen.add(key)
                    findings.append({"key": key, "value": 1,
                                     "fields": {"username": d.get("username"), "geo.country_iso": _get(d, "geo.country_iso"),
                                                "source_ip": d.get("source_ip")},
                                     "message": f"Connexion réussie de {d.get('username')} depuis un pays non autorisé "
                                                f"({_get(d, 'geo.country_iso')}, IP {d.get('source_ip')})"})
    elif t == "ANOMALY":
        start = end - timedelta(minutes=win * 25)
        res = es.search(index=index, size=0, query={"bool": {"filter": [parse_query(rule), {"range": {
            "@timestamp": {"gte": start.isoformat(), "lte": end.isoformat()}}}]}}, aggs={"h": {"date_histogram": {
                "field": "@timestamp", "fixed_interval": f"{win}m", "min_doc_count": 0,
                "extended_bounds": {"min": start.isoformat(), "max": end.isoformat()}}}})
        counts = [b["doc_count"] for b in res["aggregations"]["h"]["buckets"]]
        if len(counts) >= 2:
            value, history = counts[-1], counts[:-1][-24:]
            mean = sum(history) / len(history)
            factor = thr or 3
            if value >= 5 and value > factor * max(mean, 1):
                findings.append({"key": "anomaly", "value": value, "fields": {},
                                 "message": f"{rule['name']} : anomalie de volume, {value} logs sur les {win} dernières "
                                            f"min contre {mean:.1f} en moyenne (x{value / max(mean, 1):.1f})"})

    summary = (f"{len(findings)} incident(s) détecté(s), valeur mesurée : {value}" if findings
               else f"Aucun déclenchement (valeur mesurée : {value})")
    return {"triggered": bool(findings), "value": value, "summary": summary, "findings": findings}


def series(es, index, rule, end=None, points=30):
    """Nombre de logs correspondant à la règle, par intervalle : sert au graphique joint à l'email."""
    end = end or now_utc()
    minutes = max(rule["window_min"] * 2, 30)
    step = max(1, minutes // points)
    start = end - timedelta(minutes=minutes)
    res = es.search(index=index, size=0, query={"bool": {"filter": [parse_query(rule), {"range": {
        "@timestamp": {"gte": start.isoformat(), "lte": end.isoformat()}}}]}}, aggs={"h": {"date_histogram": {
            "field": "@timestamp", "fixed_interval": f"{step}m", "min_doc_count": 0,
            "extended_bounds": {"min": start.isoformat(), "max": end.isoformat()}}}})
    return [(b["key_as_string"], b["doc_count"]) for b in res["aggregations"]["h"]["buckets"]]
