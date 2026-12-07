import json
import secrets
import time

import redis as redis_lib

r = None


def init_redis(host, password):
    global r
    r = redis_lib.Redis(host=host, password=password, decode_responses=True, socket_timeout=3)
    return r


def ping():
    r.ping()
    return "ok"


# ---------- Sessions : session:<id> (hash, TTL 8 h) ----------
def create_session(user, ttl):
    sid = secrets.token_urlsafe(32)
    key = f"session:{sid}"
    r.hset(key, mapping={"user_id": str(user["_id"]), "username": user["username"], "role": user["role"]})
    r.expire(key, ttl)
    return sid


def get_session(sid):
    if not sid:
        return None
    data = r.hgetall(f"session:{sid}")
    return data or None


def delete_session(sid):
    r.delete(f"session:{sid}")


# ---------- Limitation de débit : ratelimit:<user>:<minute> (TTL 60 s) ----------
def hit_rate_limit(username, limit):
    """Renvoie True si l'utilisateur a dépassé la limite de requêtes de la minute."""
    key = f"ratelimit:{username}:{int(time.time() // 60)}"
    count = r.incr(key)
    if count == 1:
        r.expire(key, 60)
    return count > limit


# ---------- Cache : cache:stats:<hash> (TTL 60 s) ----------
def cache_get(key):
    value = r.get(key)
    return json.loads(value) if value else None


def cache_set(key, value, ttl=60):
    r.setex(key, ttl, json.dumps(value, default=str))
