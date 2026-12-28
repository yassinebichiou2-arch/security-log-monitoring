import os


class Config:
    SECRET_KEY = os.getenv("SECRET_KEY", "change-me")
    ES_HOST = os.getenv("ES_HOST", "http://elasticsearch:9200")
    ES_INDEX = os.getenv("ES_INDEX", "logs-security-*")
    MONGO_URI = os.getenv("MONGO_URI", "mongodb://mongodb:27017")
    MONGO_DB = os.getenv("MONGO_DB", "logs_monitoring")
    REDIS_HOST = os.getenv("REDIS_HOST", "redis")
    REDIS_PASSWORD = os.getenv("REDIS_PASSWORD")
    SESSION_TTL = 8 * 3600          # session:<id> -> 8 h
    RATE_LIMIT = 100                # requêtes par minute et par utilisateur
    DEFAULT_PASSWORD = os.getenv("DEFAULT_PASSWORD", "Passw0rd!")
    LOGS_INPUT_DIR = os.getenv("LOGS_INPUT_DIR", "/app/logs_input")           # surveillé par Filebeat
    STAGING_DIR = os.getenv("STAGING_DIR", "/app/logs_input/staging")         # fichiers en attente (non lus par Filebeat)
    MAX_UPLOAD_MB = int(os.getenv("MAX_UPLOAD_MB", "100"))   # limite configurable
    REPORTS_DIR = os.getenv("REPORTS_DIR", "/app/reports")
