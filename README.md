# Security Log Monitoring Platform — Scénario C

[![CI](https://github.com/yassinebichiou2-arch/security-log-monitoring/actions/workflows/ci.yml/badge.svg)](https://github.com/yassinebichiou2-arch/security-log-monitoring/actions/workflows/ci.yml)

Plateforme de supervision des logs de **sécurité et d'authentification** : collecte, indexation,
recherche, tableaux de bord, **détection automatique des attaques** (brute force, connexion depuis
un pays non autorisé), notifications et rapport mensuel de conformité.

Mini-projet du module ELK — ITBS, 3GLB, 2026 · **Yassine Bichiou**

![Tableau de bord](docs/captures/dashboard.png)

---

## Sommaire
1. [Fonctionnalités](#fonctionnalités)
2. [Architecture](#architecture)
3. [Installation](#installation)
4. [Comptes de démonstration](#comptes-de-démonstration)
5. [Scénario de démonstration](#scénario-de-démonstration)
6. [API REST](#api-rest)
7. [Tests](#tests)
8. [Organisation du dépôt](#organisation-du-dépôt)

## Fonctionnalités

| Domaine | Ce qui est réalisé |
|---|---|
| **Collecte** | Générateur Python de logs réalistes (CSV + JSON), Filebeat sur `logs_input/`, upload Web avec validation |
| **Traitement** | 2 pipelines Logstash (`auth-csv`, `auth-json`) : parsing, date, **geoip**, empreinte anti-doublons, index d'erreurs |
| **Stockage** | Elasticsearch (`logs-security-*`, index template), MongoDB (utilisateurs, fichiers, alertes, audit, prévisions ML…), Redis (sessions, cache, compteurs) |
| **Visualisation** | Dashboard Kibana (5 visualisations) + interface Web Bootstrap 5 (8 pages), Chart.js, DataTables |
| **Recherche plein texte** | Syntaxe avancée (`"phrase exacte"`, `-exclusion`, `a \| b`, `joker*`, `faute~`), tri par pertinence, mots **surlignés**, tri par colonne, filtres (niveau, service, type, IP ou réseau CIDR, pays, utilisateur, dates), historique MongoDB |
| **Détection** | Worker toutes les 30 s : **blocage d'une IP après 5 échecs** (HIGH), **pays hors liste blanche** (CRITICAL), et **règles personnalisées** créées dans l'interface : seuil numérique (avec regroupement), motif regex, absence de logs, anomalie de volume ; requête Elasticsearch éditable et **test avant activation** |
| **Réaction** | **Silencing** (un incident ouvert n'est pas réalerté), **cooldown** configurable, email HTML personnalisable avec **graphique PNG** et lien vers la recherche, webhook **Slack / Discord / Teams / JSON** avec 3 essais, **escalade** automatique (niveau 2 à 15 min, niveau 3 à 1 h), acknowledge / resolve / **snooze** / commentaires, **MTTR**, alertes par jour, top 10 |
| **Alertes visuelles** | Notification bureau HTML5, badge sur l'onglet, son désactivable, clignotement de la barre de navigation |
| **Conformité** | Rapport mensuel PDF, journal d'audit des actions d'administration |
| **Sécurité** | Sessions Redis (8 h), 3 rôles (admin, analyste, auditeur), 401/403, limitation à 100 requêtes/min, mots de passe hachés |
| **Qualité** | 53 tests pytest, tests d'intégration PowerShell, CI GitHub Actions, Dockerfiles multi-stage, Swagger |

## Architecture

```mermaid
flowchart LR
    G[Générateur Python<br/>live.py / attack.py] --> LI[(logs_input/)]
    U[Upload Web] --> LI
    LI --> FB[Filebeat]
    FB --> LS[Logstash<br/>auth-csv / auth-json<br/>geoip]
    LS --> ES[(Elasticsearch<br/>logs-security-*)]
    ES --> KB[Kibana :5601]
    ES --> API[Flask :8000<br/>API REST + pages Web]
    ES --> W[Worker d'alerting]
    W --> M[(MongoDB)]
    W --> R[(Redis)]
    W --> MP[Mailpit :8025]
    R -- Pub/Sub --> API
    API --> M
    API --> R
    API -- WebSocket --> NAV[Navigateur]
```

| Service | Port | Rôle |
|---|---|---|
| Elasticsearch 8.15 | 9200 | Indexation et recherche des logs |
| Logstash | 5044, 9600 | Parsing CSV/JSON, geoip |
| Filebeat | — | Surveillance de `logs_input/` |
| Kibana | 5601 | Dashboard SOC |
| MongoDB 7 | 27017 | Données applicatives (base `logs_monitoring`) |
| Redis 7 | 6379 | Sessions, cache, compteurs, blocages, Pub/Sub |
| Flask (webapp) | 8000 | Interface Web, API REST, Swagger, WebSocket |
| Worker | — | Moteur d'alerting |
| Mailpit | 8025 | Boîte mail de test des alertes |

## Installation

Prérequis : **Docker Desktop** (8 Go de RAM conseillés, 15 Go de disque libre).

```bash
git clone https://github.com/yassinebichiou2-arch/security-log-monitoring.git
cd security-log-monitoring
cp .env.example .env            # puis adapter les mots de passe
docker compose up -d --build
docker compose ps               # attendre que les services soient "healthy" (2 à 3 min)
```

Générer un premier jeu de 2 000 logs :

```bash
docker run --rm -v "${PWD}:/app" -w /app python:3.12-slim python generator/generate_logs.py 2000
```

Importer le dashboard Kibana : *Stack Management → Saved Objects → Import* → `kibana/dashboard-securite.ndjson`.

| Interface | Adresse |
|---|---|
| Application Web | http://localhost:8000 |
| Documentation API (Swagger) | http://localhost:8000/api/docs |
| Kibana | http://localhost:5601 |
| Emails d'alerte (Mailpit) | http://localhost:8025 |

## Comptes de démonstration

Les 3 comptes sont créés au premier démarrage, avec le mot de passe défini par `DEFAULT_PASSWORD`
dans `.env` (valeur par défaut : `Passw0rd!`).

| Identifiant | Rôle | Pages accessibles |
|---|---|---|
| `admin` | Administrateur | Toutes |
| `analyste` | Analyste SOC | Tableau de bord, Recherche, Alertes, Live logs |
| `auditeur` | Auditeur | Tableau de bord, Conformité |

## Scénario de démonstration

1. Se connecter en **analyste** et ouvrir **Live logs**.
2. Lancer du trafic en direct :
   ```bash
   docker run --rm -it -v "${PWD}:/app" -w /app python:3.12-slim python generator/live.py
   ```
3. Les logs défilent en temps réel ; au bout d'environ 1 min 30, une rafale de brute force déclenche
   une **alerte HIGH** et le **blocage de l'IP** (notification dans la page + email dans Mailpit).
4. Dans **Alertes** : prendre en charge puis résoudre l'alerte → le **MTTR** est mis à jour.
5. Simuler une connexion depuis la Russie : `python generator/attack.py` → **alerte CRITICAL**.
6. Se connecter en **auditeur** → **Conformité** → ouvrir le **rapport PDF** du mois.

## API REST

Préfixe `/api`, documentation interactive sur **`/api/docs`**. Authentification par session
(cookie `session_id`) : **401** sans session, **403** si le rôle est insuffisant, **429** au-delà
de 100 requêtes par minute.

| Méthode | Endpoint | Rôles |
|---|---|---|
| POST | `/api/auth/login`, `/api/auth/logout` | Tous |
| GET | `/api/health` | Public |
| POST / GET | `/api/files`, `/api/files/{id}/preview`, `/api/files/{id}/ingest` | Admin |
| GET | `/api/logs/search`, `/api/logs/export`, `/api/logs/{id}` | Analyste, Admin |
| GET | `/api/stats/overview`, `/api/searches` | Tous |
| GET / PATCH | `/api/alerts`, `/api/alerts/{id}` | Analyste, Admin |
| GET / DELETE | `/api/blocked-ips`, `/api/blocked-ips/{ip}` | Analyste, Admin (déblocage : Admin) |
| GET / PUT / POST | `/api/allowed-countries`, `/api/alert-rules`, `/api/users` | Admin |
| GET | `/api/reports`, `/api/reports/{AAAA-MM}`, `/api/audit` | Auditeur, Admin |
| WS | `/ws/live` | Analyste, Admin |

## Tests

| Type | Commande | Contenu |
|---|---|---|
| Unitaires API | `cd webapp && pytest -v` | 35 tests : rôles, sessions, upload, recherche plein texte, cache, règles, snooze, notifications, pages, PDF |
| Unitaires worker | `cd worker && pytest -v` | 18 tests : blocage, pays, seuil, regex, silence, anomalie, silencing, cooldown, snooze, escalade, webhooks, email |
| Intégration | `powershell -File scripts\integration_test.ps1` | Chaîne complète sur la stack Docker, attaque comprise |
| CI | GitHub Actions (`.github/workflows/ci.yml`) | Tests, générateur, build des images à chaque push |

Sans Python installé, lancer les tests dans Docker :

```bash
docker run --rm -v "${PWD}:/app" -w /app/webapp python:3.12-slim \
  sh -c "pip install -q -r requirements.txt -r requirements-dev.txt && pytest -v"
```

<!-- section-mongodb-kafka -->
## MongoDB : métadonnées et sauvegarde

Chaque fichier importé crée un document dans la collection **`files`** :

| Champ | Contenu |
|---|---|
| `filename`, `original_filename`, `format`, `stage_format` | nom sécurisé, nom d'origine, `csv` / `json` / `txt` (un TXT est converti en JSON pour Logstash) |
| `size`, `encoding`, `line_count`, `checksum_sha256` | taille, encodage, nombre de lignes, empreinte (détection des **doublons** via `duplicate_of`) |
| `status`, `log_count`, `error_count`, `error` | cycle de vie `VALIDATED → INGESTING → DONE` ou `ERROR` |
| `first_event_at`, `last_event_at` | période couverte par les logs du fichier |
| `level_counts`, `event_type_counts`, `service_counts` | répartitions `[{value, count}]`, agrégeables avec `$unwind` |
| `distinct_ips`, `distinct_users` | nombre d'IP et d'utilisateurs différents |
| `uploaded_by`, `uploaded_at`, `ingested_by`, `ingested_at`, `ingest_duration_ms` | traçabilité |

Chaque recherche est enregistrée dans **`searches`** (texte, filtres, nombre de résultats, page, tri,
correction orthographique, `duration_ms`). Les collections `files` et `searches` sont protégées par un
validateur **`$jsonSchema`** (appliqué au démarrage par `mongo_service.apply_schemas`).

La page **Métadonnées** (admin, auditeur) affiche 8 KPI et 6 graphiques Chart.js calculés par des
**pipelines d'agrégation** (`$match`, `$group`, `$unwind`, `$sort`, `$dateToString`) ; le lien
« Requête MongoDB » de chaque graphique montre la pipeline exécutée. Un explorateur construit la
requête `db.files.find(...)` à partir des filtres. Le bouton **Sauvegarder MongoDB** (admin) télécharge
un zip JSON de toutes les collections, **sans** la collection `users` (mots de passe).

| Endpoint | Rôle |
|---|---|
| `GET /api/metadata/overview?days=30` | KPI, données des graphiques et pipelines utilisées |
| `GET /api/metadata/files` | explorateur (statut, format, utilisateur, nom, niveau, doublons, dates, taille) |
| `GET /api/metadata/schema` | schémas `$jsonSchema` et index |
| `GET /api/metadata/backup` | sauvegarde zip (admin) |

## Streaming Kafka

```
logs_input/ → Filebeat → Kafka (topic logs-security, 3 partitions) → Logstash (beats-router) → auth-csv / auth-json → Elasticsearch
```

- **Kafka 3.8 en mode KRaft** (sans Zookeeper), défini dans `docker-compose.kafka.yml`, avec
  `kafka-init` (création du topic) et **Kafka UI** sur http://localhost:8080.
- Filebeat publie dans le topic (`output.kafka`, round-robin) ; Logstash consomme avec le groupe
  `logstash-security` et 3 threads (un par partition). L'entrée `beats` (5044) reste disponible en secours.
- **Tampon** : si Logstash ou Elasticsearch est arrêté, les logs restent dans Kafka (rétention 7 jours)
  et sont consommés à la reprise, sans perte.

Le fichier est chargé grâce à `COMPOSE_FILE` dans `.env` (déjà présent dans `.env.example`) :

```
COMPOSE_PATH_SEPARATOR=;
COMPOSE_FILE=docker-compose.yml;docker-compose.override.yml;docker-compose.kafka.yml
```

Vérifier la consommation (colonne `LAG` à 0) :

```bash
docker compose exec kafka /opt/kafka/bin/kafka-consumer-groups.sh --bootstrap-server localhost:9092 --describe --group logstash-security
```

## Formats d'upload

| Format | Structure attendue |
|---|---|
| CSV | en-tête `timestamp,level,service,event_type,action,status,username,source_ip,resource,message` |
| JSON | un objet par ligne (NDJSON) avec au moins `timestamp`, `level`, `event_type`, `source_ip` |
| TXT | une ligne par log : `DATE NIVEAU [service] clé=valeur ... message` (clés : `type`, `action`, `status`, `user`, `ip`, `resource`, `msg`) ; l'IP et le type sont déduits du message si absents. Exemple : `samples/exemple_logs.txt` |

Taille maximale configurable par la variable `MAX_UPLOAD_MB` (100 Mo par défaut), vérifiée côté navigateur et côté serveur.
<!-- fin-section-mongodb-kafka -->

<!-- section-machine-learning -->
## Machine Learning : prédiction des erreurs (module I)

Page **Machine Learning** (`/ml`, tous les rôles) : historique des erreurs par heure et prévision des
prochaines heures, avec **deux moteurs comparés** sur le même graphique.

| Moteur | Fonctionnement |
|---|---|
| **scikit-learn** (worker) | Série ERROR + CRITICAL par heure (`date_histogram`, 14 jours par défaut). Variables : heure de la journée (24), jour de la semaine (7), tendance. Régression **Ridge**, validée sur les 24 dernières heures contre deux références (moyenne, « même heure la veille ») : MAE, RMSE, gain en %. Intervalle de confiance 95 % = prévision ± 1,96 σ. |
| **Elasticsearch ML** | Licence d'essai activée automatiquement (30 jours). Job d'anomalies `errors-hourly` (fonction `count`, bucket 1 h) + datafeed continu, API `_forecast` (24 h). Anomalies (score ≥ 50) affichées sur le graphique, avec un lien vers les logs. Visible aussi dans Kibana › Machine Learning › Single Metric Viewer. |

- Entraînement toutes les **10 min** par le worker (`worker/ml_forecast.py`), ou immédiatement avec le bouton
  **Réentraîner** (clé Redis `ml:retrain`). Résultats dans la collection MongoDB `ml_forecasts` (100 derniers).
- **Alerte préventive** `ML_FORECAST` si le pic prévu dépasse le seuil (20 erreurs/h par défaut) : même circuit
  que les autres alertes (silencing, cooldown, email, webhook, temps réel, escalade).
- Paramètres (admin) dans `settings` `_id: "ml"` : historique, horizon, alpha, seuil, gravité, cooldown, ES ML on/off.
- API : `GET /api/ml/forecast`, `GET /api/ml/runs`, `POST /api/ml/train`, `GET|PUT /api/ml/settings`.

Historique de démonstration (14 jours d'intrusions avec un pic vers 10 h et 15 h UTC) :

```bash
python generator/ml_history.py 14
```
<!-- fin-section-machine-learning -->

## Organisation du dépôt

```
security-log-monitoring/
├── docker-compose.yml           # Elasticsearch, Logstash, Kibana, MongoDB, Redis, Flask
├── docker-compose.override.yml  # Filebeat, worker, Mailpit
├── .env.example
├── .github/workflows/ci.yml
├── docs/                        # analyse, conception, rapport, captures
├── generator/                   # generate_logs.py, live.py, attack.py
├── filebeat/filebeat.yml
├── logstash/
│   ├── config/                  # logstash.yml, pipelines.yml
│   └── pipeline/                # router.conf, auth-csv.conf, auth-json.conf
├── elasticsearch/               # index template logs-security-*
├── kibana/                      # dashboard exporté (.ndjson)
├── webapp/                      # Flask : app/api, app/services, templates, static, tests
├── worker/                      # moteur d'alerting (worker.py, rules_engine.py) + tests
├── scripts/integration_test.ps1
└── logs_input/                  # répertoire surveillé par Filebeat
```

## Équipe

| Membre | GitHub |
|---|---|
| Yassine Bichiou | [@yassinebichiou2-arch](https://github.com/yassinebichiou2-arch) |

Projet encadré dans le cadre du module ELK / Big Data — ITBS, 2026.
