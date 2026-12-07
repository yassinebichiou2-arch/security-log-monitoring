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


def build_query(args):
    """Transforme les paramètres de l'URL (q, level, service, ...) en requête Elasticsearch."""
    must, filters = [], []
    if args.get("q"):
        must.append({"simple_query_string": {"query": args["q"], "fields": ["message", "username", "resource", "action"]}})
    for field in ("level", "service", "event_type", "status", "username"):
        if args.get(field):
            filters.append({"term": {field: args[field]}})
    if args.get("ip"):
        filters.append({"term": {"source_ip": args["ip"]}})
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


def search(args, page=1, size=20):
    res = es.search(index=INDEX, query=build_query(args), sort=[{"@timestamp": "desc"}],
                    from_=(page - 1) * size, size=size, track_total_hits=True)
    hits = [{"id": h["_id"], **h["_source"]} for h in res["hits"]["hits"]]
    return res["hits"]["total"]["value"], hits


def scan_all(args, limit=10000):
    res = es.search(index=INDEX, query=build_query(args), sort=[{"@timestamp": "desc"}], size=limit)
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
    }
