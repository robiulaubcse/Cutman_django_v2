# CUTMAN — Django backend

Django 6.1 + DRF + SimpleJWT backend for CUTMAN. It serves a
**Firestore-compatible document API** so the existing React frontend keeps its
data layer unchanged while the storage moves off Firebase and onto a relational
database.

## Stack

| | |
|---|---|
| Framework | Django 6.1.4 |
| API | Django REST Framework 3.18.3 |
| Auth | `djangorestframework-simplejwt` 5.5.1 (JWT) |
| CORS | `django-cors-headers` 4.9.0 |
| Database | PostgreSQL (`psycopg` 3), SQLite for tests |
| Python | 3.14 |

## Apps

| App | Responsibility |
|---|---|
| `config` | Settings, root URLconf, WSGI/ASGI |
| `accounts` | Auth, JWT sessions, throttling, admin user management, `firestore.rules` port |
| `dataapi` | The document API: path parsing, stores, authorization, queries, batch/transaction commits |
| `integrations` | Planner suggestions, tech-pack attachments, rate limiting, Firestore import |
| `orders` · `inventory` · `production` · `masters` · `notifications` | Domain models |

## API surface

| Prefix | Provided by |
|---|---|
| `/django-admin/` | Django admin |
| `/api/auth/` | `accounts.urls` — login, refresh, logout, me, password flows |
| `/api/admin/` | `accounts.admin_urls` — user management + legacy admin endpoints |
| `/api/fs/` | `dataapi.urls` — getDoc/query/count/set/update/delete, batch, transaction, stream |
| `/api/` | `integrations.urls` — `/api/health`, `/api/planner/suggest`, `/api/drive/*` |

## Setup

```powershell
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt      # POSIX: .venv/bin/pip install -r requirements.txt

Copy-Item .env.example .env                        # then edit it
.venv\Scripts\python manage.py migrate
.venv\Scripts\python manage.py runserver           # http://localhost:8000/api/health
```

`.env` is gitignored; `.env.example` documents every variable. The important
ones:

- `DB_*` — PostgreSQL connection (leave unset to use SQLite locally)
- `OWNER_EMAIL` — owner e-mail granted migration-transition admin access.
  Defaults to the placeholder `owner@example.com`, so set your own or rely on
  the `ADMIN` role / `ADMIN_UIDS`.
- `ADMIN_UIDS` — comma-separated UIDs granted super-admin
- `EMAIL_HOST_PASSWORD` — required only to send real password-reset mail

## Tests

```powershell
$env:DJANGO_TEST_DB='sqlite'
.venv\Scripts\python manage.py test dataapi accounts integrations orders inventory production masters notifications
```

App labels must be listed — a bare `manage.py test` from the project root
discovers nothing, because Django starts discovery at the current directory.

Supporting checks:

```powershell
.venv\Scripts\python manage.py check                       # system checks
.venv\Scripts\python manage.py makemigrations --check --dry-run   # model/migration drift
```

### Coverage

`coverage` is pinned in `requirements.txt` (test tooling, not a runtime dep):

```powershell
.venv\Scripts\python -m coverage run --source=accounts --omit="*/tests*.py,*/migrations/*,*/admin.py,*/apps.py" manage.py test accounts
.venv\Scripts\python -m coverage report -m                 # -m lists missing lines
```

## Importing existing Firestore data

```powershell
.venv\Scripts\python manage.py firestore_import --file firestore-export.jsonl --dry-run
.venv\Scripts\python manage.py firestore_import --file firestore-export.jsonl
```

## Authorization

`dataapi.authorization` is the single choke point every document read and
write passes through — it is a direct port of the legacy `firestore.rules`,
so rule semantics are enforced server-side rather than by Firestore.
`accounts.rules` mirrors the rule helpers individually.
