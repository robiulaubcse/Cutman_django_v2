"""
Django settings for the CUTMAN backend.

All secrets are read from environment variables (optionally loaded from
backend/.env). The previous Firebase/Firestore backend is replaced by this
Django + DRF + PostgreSQL implementation.
"""
import os
from datetime import timedelta
from pathlib import Path

from django.core.exceptions import ImproperlyConfigured
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent

# Load backend/.env if present (does not override already-exported env vars).
load_dotenv(BASE_DIR / ".env")

# ------------------------------------------------------------------------------
# Core
# ------------------------------------------------------------------------------
# DJANGO_ENV=production flips the safe defaults below: it refuses to boot
# without an explicit DJANGO_SECRET_KEY and turns DEBUG off unless it is
# re-enabled on purpose.
ENVIRONMENT = os.environ.get("DJANGO_ENV", "development").strip().lower()

_SECRET_KEY_DEFAULT = "" if ENVIRONMENT == "production" else "dev-only-insecure-secret-key-change-me"
SECRET_KEY = os.environ.get("DJANGO_SECRET_KEY", _SECRET_KEY_DEFAULT)
if not SECRET_KEY:
    raise ImproperlyConfigured(
        "DJANGO_SECRET_KEY must be set when DJANGO_ENV=production "
        "(generate one with: python -c \"import secrets; print(secrets.token_urlsafe(50))\")"
    )

_debug_default = "false" if ENVIRONMENT == "production" else "true"
DEBUG = os.environ.get("DJANGO_DEBUG", _debug_default).lower() in ("1", "true", "yes")
ALLOWED_HOSTS = [
    h.strip()
    for h in os.environ.get("DJANGO_ALLOWED_HOSTS", "localhost,127.0.0.1,0.0.0.0").split(",")
    if h.strip()
]

# Production-only transport hardening (DJANGO_ENV=production). Opt back out
# with DJANGO_SECURE_COOKIES=false when terminating TLS elsewhere.
if ENVIRONMENT == "production" and os.environ.get("DJANGO_SECURE_COOKIES", "true").lower() not in (
    "0",
    "false",
    "no",
):
    SESSION_COOKIE_SECURE = True
    CSRF_COOKIE_SECURE = True
    SECURE_SSL_REDIRECT = os.environ.get("DJANGO_SECURE_SSL_REDIRECT", "false").lower() in (
        "1",
        "true",
        "yes",
    )
    SECURE_HSTS_SECONDS = int(os.environ.get("DJANGO_SECURE_HSTS_SECONDS", "0"))
    # Behind a TLS-terminating proxy Django must trust X-Forwarded-Proto.
    if os.environ.get("DJANGO_TRUST_X_FORWARDED_PROTO", "").lower() in ("1", "true", "yes"):
        SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "rest_framework",
    "rest_framework_simplejwt.token_blacklist",
    "corsheaders",
    "accounts",
    "orders",
    "inventory",
    "production",
    "notifications",
    "masters",
    "dataapi",
    "integrations",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "corsheaders.middleware.CorsMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "config.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

WSGI_APPLICATION = "config.wsgi.application"
ASGI_APPLICATION = "config.asgi.application"

# ------------------------------------------------------------------------------
# Database: PostgreSQL (primary)
# ------------------------------------------------------------------------------
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": os.environ.get("DB_NAME", "cutman"),
        "USER": os.environ.get("DB_USER", "postgres"),
        "PASSWORD": os.environ.get("DB_PASSWORD", ""),
        "HOST": os.environ.get("DB_HOST", "localhost"),
        "PORT": os.environ.get("DB_PORT", "5432"),
        "CONN_MAX_AGE": int(os.environ.get("DB_CONN_MAX_AGE", "60")),
        "OPTIONS": {
            "connect_timeout": int(os.environ.get("DB_CONNECT_TIMEOUT", "10")),
        },
    }
}

# Tests can run against SQLite when PostgreSQL is unavailable:
#   DJANGO_TEST_DB=sqlite manage.py test
# DJANGO_SQLITE_PATH overrides the file used by that fallback (the live-backend
# e2e runner points it at backend/var/e2e.sqlite3 so it never touches a dev DB).
if os.environ.get("DJANGO_TEST_DB", "").lower() == "sqlite":
    DATABASES["default"] = {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": os.environ.get("DJANGO_SQLITE_PATH", str(BASE_DIR / "test_db.sqlite3")),
    }

AUTH_USER_MODEL = "accounts.User"

# Legacy Firebase accounts carry Identity-Toolkit SCRYPT password hashes
# (``scrypt$N$r$p$salt$hash``). Django 6.1 resolves an algorithm name to the
# LAST matching entry of PASSWORD_HASHERS (``get_hashers_by_algorithm()`` is
# a dict comprehension), so ``accounts.hashers.FirebaseScryptPasswordHasher``
# is listed after Django's own ``ScryptPasswordHasher`` and claims every
# ``scrypt$`` hash. PBKDF2 stays first so every *new* password is encoded
# with the default algorithm; migrated users are transparently upgraded to
# PBKDF2 on their first successful login.
PASSWORD_HASHERS = [
    "django.contrib.auth.hashers.PBKDF2PasswordHasher",
    "django.contrib.auth.hashers.PBKDF2SHA1PasswordHasher",
    "django.contrib.auth.hashers.Argon2PasswordHasher",
    "django.contrib.auth.hashers.BCryptSHA256PasswordHasher",
    "django.contrib.auth.hashers.BCryptPasswordHasher",
    "django.contrib.auth.hashers.ScryptPasswordHasher",
    "accounts.hashers.FirebaseScryptPasswordHasher",
]

# ------------------------------------------------------------------------------
# Password validation / hashing
# ------------------------------------------------------------------------------
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator"},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

# The legacy frontend enforces a minimum length of 6 characters itself.
PASSWORD_MIN_LENGTH = 6

# ------------------------------------------------------------------------------
# Internationalization / static
# ------------------------------------------------------------------------------
LANGUAGE_CODE = "en-us"
TIME_ZONE = os.environ.get("DJANGO_TIME_ZONE", "UTC")
USE_I18N = True
USE_TZ = True

STATIC_URL = "static/"
STATIC_ROOT = BASE_DIR / "staticfiles"

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# ------------------------------------------------------------------------------
# Django REST Framework
# ------------------------------------------------------------------------------
REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": (
        "rest_framework_simplejwt.authentication.JWTAuthentication",
    ),
    "DEFAULT_PERMISSION_CLASSES": (
        "rest_framework.permissions.IsAuthenticated",
    ),
    "DEFAULT_RENDERER_CLASSES": (
        "rest_framework.renderers.JSONRenderer",
    ),
    "DEFAULT_PARSER_CLASSES": (
        "rest_framework.parsers.JSONParser",
        "rest_framework.parsers.MultiPartParser",
        "rest_framework.parsers.FormParser",
    ),
    "EXCEPTION_HANDLER": "dataapi.exceptions.api_exception_handler",
    "UNAUTHENTICATED_USER": None,
}

# ------------------------------------------------------------------------------
# Simple JWT
# ------------------------------------------------------------------------------
SIMPLE_JWT = {
    "ACCESS_TOKEN_LIFETIME": timedelta(
        minutes=int(os.environ.get("JWT_ACCESS_LIFETIME_MINUTES", "60"))
    ),
    "REFRESH_TOKEN_LIFETIME": timedelta(
        days=int(os.environ.get("JWT_REFRESH_LIFETIME_DAYS", "30"))
    ),
    "ROTATE_REFRESH_TOKENS": True,
    "BLACKLIST_AFTER_ROTATION": True,
    "UPDATE_LAST_LOGIN": False,
    "ALGORITHM": "HS256",
    "SIGNING_KEY": os.environ.get("DJANGO_JWT_SIGNING_KEY", SECRET_KEY),
    # The legacy User model's primary key is the Firebase-style ``uid``.
    "USER_ID_FIELD": "uid",
    "AUTH_HEADER_TYPES": ("Bearer",),
    "TOKEN_OBTAIN_SERIALIZER": "accounts.serializers.CutmanTokenObtainPairSerializer",
}

# ------------------------------------------------------------------------------
# CORS (frontend dev server runs on a different port during development)
# ------------------------------------------------------------------------------
CORS_ALLOWED_ORIGINS = [
    o.strip()
    for o in os.environ.get(
        "CORS_ALLOWED_ORIGINS",
        "http://localhost:3000,http://127.0.0.1:3000,http://localhost:5173,http://127.0.0.1:5173",
    ).split(",")
    if o.strip()
]
CORS_ALLOW_CREDENTIALS = True
# Custom headers sent by the tech-pack upload proxy (api/drive/file.ts uses
# x-order-id / x-attachment-id / ... and browsers preflight them cross-origin).
CORS_ALLOW_HEADERS = [
    "accept",
    "accept-encoding",
    "authorization",
    "content-type",
    "origin",
    "user-agent",
    "x-csrftoken",
    "x-requested-with",
    "x-order-id",
    "x-attachment-id",
    "x-file-name",
    "x-file-type",
    "x-folder-id",
]

# ------------------------------------------------------------------------------
# Google OAuth popup sign-in (backend mode: /api/auth/google/*)
# ------------------------------------------------------------------------------
# OAuth2 "Web application" credentials of the Google Cloud project used by the
# "Continue with Google" button on the login screen. Leave both empty to hide
# the button — GET /api/auth/google/status reports `configured: false` then.
# NEVER prefix these with VITE_ or expose them to the frontend bundle.
GOOGLE_OAUTH_CLIENT_ID = os.environ.get("GOOGLE_OAUTH_CLIENT_ID", "")
GOOGLE_OAUTH_CLIENT_SECRET = os.environ.get("GOOGLE_OAUTH_CLIENT_SECRET", "")
# Explicit callback override (e.g. behind a reverse proxy); when empty the
# callback URL is derived from the incoming request as /api/auth/google/callback.
GOOGLE_OAUTH_REDIRECT_URI = os.environ.get("GOOGLE_OAUTH_REDIRECT_URI", "")

# Frontend origins allowed to start the Google popup flow and to receive the
# postMessage result (the popup bridge validates `origin` against this list).
# Defaults to the CORS allowlist plus any explicit FRONTEND_ORIGINS entries
# (comma-separated), de-duplicated.
FRONTEND_ORIGINS = list(
    dict.fromkeys(
        CORS_ALLOWED_ORIGINS
        + [
            o.strip()
            for o in os.environ.get("FRONTEND_ORIGINS", "").split(",")
            if o.strip()
        ]
    )
)

# ------------------------------------------------------------------------------
# CUTMAN application configuration (mirrors legacy server-side env vars)
# ------------------------------------------------------------------------------
# Legacy identifiers kept for the /api/health contract parity with the old
# serverless backend (asserted by the existing test suite).
FIREBASE_PROJECT_ID = os.environ.get(
    "FIREBASE_PROJECT_ID", "gen-lang-client-0341117622"
)
FIRESTORE_DATABASE_ID = os.environ.get(
    "FIRESTORE_DATABASE_ID", "ai-studio-5e3e61f7-3e60-4682-b3ae-b89b237e93e6"
)

# Comma-separated list of user UIDs (legacy Firebase UIDs) granted super-admin.
ADMIN_UIDS = [
    u.strip()
    for u in os.environ.get("ADMIN_UIDS", "").split(",")
    if u.strip()
]

# Owner e-mail retained for migration-transition admin access (matches the
# legacy firestore.rules / verifyAdminAuthorization behavior).
OWNER_EMAIL = os.environ.get("OWNER_EMAIL", "owner@example.com")

# Google Gemini (cut planning suggestions)
GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY", "")

# Google Drive tech-pack storage (legacy Express/Vercel deployment only)
GOOGLE_DRIVE_CLIENT_ID = os.environ.get("GOOGLE_DRIVE_CLIENT_ID", "")
GOOGLE_DRIVE_CLIENT_SECRET = os.environ.get("GOOGLE_DRIVE_CLIENT_SECRET", "")
GOOGLE_DRIVE_REFRESH_TOKEN = os.environ.get("GOOGLE_DRIVE_REFRESH_TOKEN", "")
GOOGLE_DRIVE_ROOT_FOLDER_ID = os.environ.get("GOOGLE_DRIVE_ROOT_FOLDER_ID", "")

# Tech-pack attachment storage for the Django backend: a local directory that
# replaces Google Drive (/api/drive/* stores and serves bytes from here).
ATTACHMENT_STORAGE_DIR = os.environ.get(
    "ATTACHMENT_STORAGE_DIR", str(BASE_DIR / "var" / "attachments")
)

# ------------------------------------------------------------------------------
# E-mail (password-reset links, admin notifications)
# ------------------------------------------------------------------------------
# The dev/test default prints messages to the console, so `send_mail` works
# without a relay and no message is ever lost silently. To deliver real mail set
#   EMAIL_BACKEND=django.core.mail.backends.smtp.EmailBackend
#   EMAIL_HOST=smtp.example.com  EMAIL_PORT=587  EMAIL_USE_TLS=true
#   EMAIL_HOST_USER=...  EMAIL_HOST_PASSWORD=...  DEFAULT_FROM_EMAIL=...
EMAIL_BACKEND = os.environ.get(
    "EMAIL_BACKEND", "django.core.mail.backends.console.EmailBackend"
)
EMAIL_HOST = os.environ.get("EMAIL_HOST", "localhost")
EMAIL_PORT = int(os.environ.get("EMAIL_PORT", "25"))
EMAIL_HOST_USER = os.environ.get("EMAIL_HOST_USER", "")
EMAIL_HOST_PASSWORD = os.environ.get("EMAIL_HOST_PASSWORD", "")
EMAIL_USE_TLS = os.environ.get("EMAIL_USE_TLS", "false").lower() in ("1", "true", "yes")
EMAIL_USE_SSL = os.environ.get("EMAIL_USE_SSL", "false").lower() in ("1", "true", "yes")
EMAIL_TIMEOUT = int(os.environ.get("EMAIL_TIMEOUT", "10"))
DEFAULT_FROM_EMAIL = os.environ.get("DEFAULT_FROM_EMAIL", "CUTMAN <no-reply@cutman.local>")

# ------------------------------------------------------------------------------
# Password reset (POST /api/auth/send-reset-email -> e-mailed link)
# ------------------------------------------------------------------------------
# Base URL of the frontend the reset link opens (the login screen reads the
# `?token=` query parameter and shows the "set a new password" form).
FRONTEND_URL = os.environ.get("FRONTEND_URL", "http://localhost:5173").rstrip("/")
# Explicit override when the e-mail should link somewhere else entirely.
PASSWORD_RESET_URL = os.environ.get("PASSWORD_RESET_URL", FRONTEND_URL).rstrip("/")
# Signed links expire after this many seconds (default 1 hour) and are
# single-use: the nonce stored on the account is cleared on success.
PASSWORD_RESET_TIMEOUT = int(os.environ.get("PASSWORD_RESET_TIMEOUT_MINUTES", "60")) * 60

# Logging
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "simple": {"format": "{levelname} {asctime} {module} {message}", "style": "{"},
    },
    "handlers": {
        "console": {"class": "logging.StreamHandler", "formatter": "simple"},
    },
    "root": {"handlers": ["console"], "level": os.environ.get("DJANGO_LOG_LEVEL", "INFO")},
}
