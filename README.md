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
| **Stockage** | Elasticsearch (`logs-security-*`, index template), MongoDB (utilisateurs, fichiers, alertes, audit…), Redis (sessions, cache, compteurs) |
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
