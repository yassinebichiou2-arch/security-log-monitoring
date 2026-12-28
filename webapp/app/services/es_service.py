from elasticsearch import Elasticsearch

es = None
INDEX = "logs-security-*"


def init_es(host, index):
    global es, INDEX
    es = Elasticsearch(host, request_timeout=10)
    INDEX = index
    return es


def ping():
    return es.cluster.health()["status"]


TEXT_FIELDS = ["message^3", "username^2", "action^2", "resource", "service", "event_type"]
SORTABLE = {"date": "@timestamp", "level": "level", "service": "service", "type": "event_type", "ip": "source_ip"}


def build_query(args):
    """Transforme les paramètres de l'URL (q, level, service, ...) en requête Elasticsearch."""
    must, filters = [], []
    if args.get("q"):
        # Recherche plein texte : mots (ET par défaut), "phrase exacte", -exclusion, a | b, joker*, faute~
        must.append({"simple_query_string": {
            "query": args["q"], "fields": TEXT_FIELDS, "default_operator": "and",
            "analyze_wildcard": True, "lenient": True,
            "flags": "AND|OR|NOT|PHRASE|PREFIX|FUZZY|PRECEDENCE|WHITESPACE|ESCAPE"}})
    for field in ("level", "service", "event_type", "status", "username"):
        if args.get(field):
            filters.append({"term": {field: args[field]}})
    if args.get("ip"):
        filters.append({"term": {"source_ip": args["ip"]}})          # accepte aussi un réseau : 95.31.18.0/24
    if args.get("country"):
        filters.append({"term": {"geo.country_iso": args["country"].upper()}})
    date_range = {}
    if args.get("from"):
        date_range["gte"] = args["from"]
    if args.get("to"):
        date_range["lte"] = args["to"]
    if date_range:
        filters.append({"range": {"@timestamp": date_range}})
    return {"bool": {"must": must or [{"match_all": {}}], "filter": filters}}


def build_sort(args):
    field = SORTABLE.get(args.get("sort", ""))
    order = "asc" if args.get("order") == "asc" else "desc"
    if field:
        return [{field: order}, {"@timestamp": "desc"}]
    if args.get("q"):
        return ["_score", {"@timestamp": "desc"}]                    # pertinence d'abord
    return [{"@timestamp": "desc"}]


def search(args, page=1, size=20):
    res = es.search(index=INDEX, query=build_query(args), sort=build_sort(args),
                    from_=(page - 1) * size, size=size, track_total_hits=True,
                    highlight={"pre_tags": ["<mark>"], "post_tags": ["</mark>"], "number_of_fragments": 0,
                               "fields": {"message": {}, "username": {}, "action": {}, "resource": {}}})
    hits = [{"id": h["_id"], "score": h.get("_score"), "highlight": h.get("highlight", {}), **h["_source"]}
            for h in res["hits"]["hits"]]
    return res["hits"]["total"]["value"], hits


def scan_all(args, limit=10000):
    res = es.search(index=INDEX, query=build_query(args), sort=build_sort(args), size=limit)
    return [h["_source"] for h in res["hits"]["hits"]]


def get_log(log_id):
    res = es.search(index=INDEX, query={"ids": {"values": [log_id]}}, size=1)
    hits = res["hits"]["hits"]
    return {"id": hits[0]["_id"], **hits[0]["_source"]} if hits else None


def overview(args):
    """Totaux du tableau de bord, en une seule requête d'agrégations."""
    res = es.search(index=INDEX, query=build_query(args), size=0, aggs={
        "by_level": {"terms": {"field": "level", "size": 10}},
        "by_event_type": {"terms": {"field": "event_type", "size": 10}},
        "by_service": {"terms": {"field": "service", "size": 10}},
        "by_country": {"terms": {"field": "geo.country_iso", "size": 10}},
        "top_failed_ips": {"filter": {"bool": {"filter": [{"term": {"event_type": "auth"}}, {"term": {"status": "failure"}}]}},
                           "aggs": {"ips": {"terms": {"field": "source_ip", "size": 10}}}},
        "auth": {"filter": {"term": {"event_type": "auth"}},
                 "aggs": {"success": {"filter": {"term": {"status": "success"}}}}},
        "per_hour": {"date_histogram": {"field": "@timestamp", "fixed_interval": "1h"}},
        "today": {"filter": {"range": {"@timestamp": {"gte": "now/d"}}}},
        "failures_per_hour": {"filter": {"bool": {"filter": [{"term": {"event_type": "auth"}}, {"term": {"status": "failure"}}]}},
                              "aggs": {"h": {"date_histogram": {"field": "@timestamp", "fixed_interval": "1h"}}}},
    })
    a = res["aggregations"]

    def buckets(agg):
        return {b["key"]: b["doc_count"] for b in agg["buckets"]}

    auth_total = a["auth"]["doc_count"]
    by_level = buckets(a["by_level"])
    return {
        "total_logs": res["hits"]["total"]["value"],
        "errors_critical": by_level.get("ERROR", 0) + by_level.get("CRITICAL", 0),
        "auth_success_rate": round(a["auth"]["success"]["doc_count"] / auth_total * 100, 2) if auth_total else None,
        "by_level": by_level,
        "by_event_type": buckets(a["by_event_type"]),
        "by_service": buckets(a["by_service"]),
        "by_country": buckets(a["by_country"]),
        "top_failed_ips": buckets(a["top_failed_ips"]["ips"]),
        "per_hour": [{"time": b["key_as_string"], "count": b["doc_count"]} for b in a["per_hour"]["buckets"]],
        "logs_today": a["today"]["doc_count"],
        "auth_success": a["auth"]["success"]["doc_count"],
        "auth_failure": auth_total - a["auth"]["success"]["doc_count"],
        "failures_per_hour": [{"time": b["key_as_string"], "count": b["doc_count"]}
                              for b in a["failures_per_hour"]["h"]["buckets"]],
    }


def recent_logs(since, size=200):
    """Logs indexés depuis `since` (utilisé par le flux en direct /ws/live)."""
    res = es.search(index=INDEX, size=size, sort=[{"@timestamp": "asc"}],
                    query={"range": {"@timestamp": {"gte": since.isoformat()}}})
    return [{"id": h["_id"], **h["_source"]} for h in res["hits"]["hits"]]


def month_report(start, end):
    """Agrégations du rapport mensuel de conformité."""
    rng = {"range": {"@timestamp": {"gte": start.isoformat(), "lt": end.isoformat()}}}
    res = es.search(index=INDEX, size=0, query=rng, track_total_hits=True, aggs={
        "by_level": {"terms": {"field": "level", "size": 10}},
        "by_event_type": {"terms": {"field": "event_type", "size": 10}},
        "intrusions": {"filter": {"term": {"event_type": "intrusion"}},
                       "aggs": {"types": {"terms": {"field": "action", "size": 10}}}},
        "auth": {"filter": {"term": {"event_type": "auth"}},
                 "aggs": {"status": {"terms": {"field": "status", "size": 5}}}},
        "top_failed_ips": {"filter": {"bool": {"filter": [{"term": {"event_type": "auth"}}, {"term": {"status": "failure"}}]}},
                           "aggs": {"ips": {"terms": {"field": "source_ip", "size": 10}}}},
        "countries": {"terms": {"field": "geo.country_iso", "size": 10}},
        "denied_access": {"filter": {"bool": {"filter": [{"term": {"event_type": "access"}}, {"term": {"status": "failure"}}]}}},
    })
    a = res["aggregations"]

    def b(agg):
        return {x["key"]: x["doc_count"] for x in agg["buckets"]}

    return {"total_logs": res["hits"]["total"]["value"], "by_level": b(a["by_level"]),
            "by_event_type": b(a["by_event_type"]), "intrusions": b(a["intrusions"]["types"]),
            "auth": b(a["auth"]["status"]), "top_failed_ips": b(a["top_failed_ips"]["ips"]),
            "countries": b(a["countries"]), "denied_access": a["denied_access"]["doc_count"]}


def suggest(text):
    """Correction orthographique facon Google : le term suggester propose le mot indexe le plus proche."""
    res = es.search(index=INDEX, size=0, suggest={"fix": {"text": text, "term": {
        "field": "message", "suggest_mode": "missing", "min_word_length": 3, "max_edits": 2, "sort": "score"}}})
    body = getattr(res, "body", res)
    corrected, changed = text, False
    for entry in sorted(body.get("suggest", {}).get("fix", []), key=lambda e: e["offset"], reverse=True):
        if entry["options"]:
            start, end = entry["offset"], entry["offset"] + entry["length"]
            corrected = corrected[:start] + entry["options"][0]["text"] + corrected[end:]
            changed = True
    return corrected if changed else None