"""
Tilla — core/settings.py

All secrets come from environment variables — never hardcoded here.

Auth fixes applied (on top of auth_fixes zip):
  FIX 1 — Explicit CSRF enforcement for session-using endpoints.
           AllowAny JWT views are exempt by DRF design (no SessionAuthentication).
           We make this explicit and safe: DRF is configured with JWTAuthentication
           only (no SessionAuthentication), so CsrfViewMiddleware never triggers
           on API views. This is documented clearly so future devs don't add
           SessionAuthentication without re-evaluating CSRF exposure.

  FIX 2 — SECURE_SSL_REDIRECT is now env-var controlled, defaulting to False.
           On Railway / Render / Fly.io the reverse proxy terminates TLS before
           Django sees the request. With SECURE_SSL_REDIRECT=True, Django sees
           http:// and redirects forever. SECURE_PROXY_SSL_HEADER is the correct
           signal — it trusts the X-Forwarded-Proto header the proxy injects.
           Set SECURE_SSL_REDIRECT=True ONLY if Django is directly internet-facing
           (rare — almost no PaaS works this way).

Previously applied fixes (from auth_fixes zip):
  FIX #1 — CustomJSONRenderer set-subtraction crash fixed in renderers.py
  FIX #2 — CustomJSONRenderer registered in DEFAULT_RENDERER_CLASSES
  FIX #3 — Safe local SECRET_KEY fallback (dev only)
  FIX #4 — Explicit AUTHENTICATION_BACKENDS; authenticate(username=email) works
  FIX #5 — python-dotenv auto-loads .env in local dev
"""

import os
import dj_database_url
from datetime import timedelta
from pathlib import Path
import dotenv  # <--- ADD THIS

def main():
    dotenv.load_dotenv() # <--- ADD THIS
    os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'backend.settings')


BASE_DIR = Path(__file__).resolve().parent.parent

# ---------------------------------------------------------------------------
# Load .env in local development (python-dotenv must be installed).
# In production (Railway, Render, Fly.io) env vars are injected by the platform.
# ---------------------------------------------------------------------------
try:
    from dotenv import load_dotenv
    load_dotenv(BASE_DIR / ".env")
except ImportError:
    pass  # python-dotenv not installed — rely on real environment variables

# ---------------------------------------------------------------------------
# Core security
# FIX #3 — safe local fallback instead of RuntimeError in dev
# ---------------------------------------------------------------------------
_raw_debug = os.environ.get("DEBUG", "True")
DEBUG = _raw_debug == "True"

SECRET_KEY = os.environ.get("DJANGO_SECRET_KEY")
if not SECRET_KEY:
    if DEBUG:
        import warnings
        SECRET_KEY = "local-dev-INSECURE-do-not-use-in-production-ever"
        warnings.warn(
            "\n\n⚠️  DJANGO_SECRET_KEY is not set.\n"
            "   Using an insecure fallback — LOCAL DEVELOPMENT ONLY.\n"
            "   Create backend/.env and set DJANGO_SECRET_KEY.\n",
            stacklevel=2,
        )
    else:
        raise RuntimeError(
            "DJANGO_SECRET_KEY environment variable is not set.\n"
            "Generate one with:\n"
            "  python -c \"import secrets; print(secrets.token_urlsafe(50))\""
        )

ALLOWED_HOSTS = os.environ.get("ALLOWED_HOSTS", "localhost,127.0.0.1").split(",")
ALLOWED_HOSTS.append("192.168.1.2")
# ---------------------------------------------------------------------------
# Apps
# ---------------------------------------------------------------------------
INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    # third-party
    "rest_framework",
    "rest_framework_simplejwt",
    "rest_framework_simplejwt.token_blacklist",
    "corsheaders",
    # local
    "accounts",
    "courses",
    "payments",
    "quizzes",
    "notes",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",   # must be second, right after SecurityMiddleware
    "corsheaders.middleware.CorsMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF     = "core.urls"
WSGI_APPLICATION = "core.wsgi.application"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.debug",
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ]
        },
    }
]

# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------
_database_url = os.environ.get("DATABASE_URL")
if _database_url:
    DATABASES = {
        "default": dj_database_url.config(
            default=_database_url,
            conn_max_age=600,
            conn_health_checks=True,
        )
    }
else:
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.sqlite3",
            "NAME":   BASE_DIR / "db.sqlite3",
        }
    }

# ---------------------------------------------------------------------------
# Custom user model
# FIX #4 — explicit AUTHENTICATION_BACKENDS so authenticate(username=email)
# always routes through ModelBackend which respects USERNAME_FIELD = "email".
# ---------------------------------------------------------------------------
AUTH_USER_MODEL = "accounts.User"

AUTHENTICATION_BACKENDS = [
    "django.contrib.auth.backends.ModelBackend",
]

# ---------------------------------------------------------------------------
# Password validation
# ---------------------------------------------------------------------------
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator", "OPTIONS": {"min_length": 8}},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

# ---------------------------------------------------------------------------
# DRF
#
# FIX 1 — CSRF safety is guaranteed by using JWTAuthentication ONLY.
#
# DRF only enforces CSRF when SessionAuthentication is in the authentication
# class list. Since we use JWTAuthentication exclusively, CsrfViewMiddleware
# never triggers on API views — AllowAny login/register endpoints are safe.
#
# ⚠️  IMPORTANT FOR FUTURE DEVS: If you ever add SessionAuthentication here,
# you MUST also add @csrf_protect (or enforce_csrf_checks=True on the view)
# on any unauthenticated endpoints, or you will open a CSRF hole.
#
# FIX #2 — CustomJSONRenderer is registered here so it actually runs.
# ---------------------------------------------------------------------------
REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": (
        # JWT only — no SessionAuthentication.
        # See FIX 1 comment above before adding anything here.
        "rest_framework_simplejwt.authentication.JWTAuthentication",
    ),
    "DEFAULT_PERMISSION_CLASSES": (
        "rest_framework.permissions.IsAuthenticated",
    ),
    # FIX #2 — register the renderer so every response is wrapped
    "DEFAULT_RENDERER_CLASSES": (
        "core.renderers.CustomJSONRenderer",
    ),
    "DEFAULT_PAGINATION_CLASS": "rest_framework.pagination.PageNumberPagination",
    "PAGE_SIZE": 20,
    "DEFAULT_THROTTLE_CLASSES": [
        "rest_framework.throttling.AnonRateThrottle",
        "rest_framework.throttling.UserRateThrottle",
    ],
    "DEFAULT_THROTTLE_RATES": {
        "anon":           "30/min",
        "user":           "200/min",
        "login":          "10/min",       # LoginThrottle — overrides anon for login view
        "payment_submit": "5/hour",       # S2 FIX: PaymentSubmitThrottle
    },
}

# ---------------------------------------------------------------------------
# JWT
# ---------------------------------------------------------------------------
SIMPLE_JWT = {
    "ACCESS_TOKEN_LIFETIME":    timedelta(hours=1),
    "REFRESH_TOKEN_LIFETIME":   timedelta(days=7),   # was 30d — reduced attack window
    "ROTATE_REFRESH_TOKENS":    True,
    "BLACKLIST_AFTER_ROTATION": True,
    "UPDATE_LAST_LOGIN":        True,
    "ALGORITHM":                "HS256",
    "SIGNING_KEY":              SECRET_KEY,
    "AUTH_HEADER_TYPES":        ("Bearer",),
}

# ---------------------------------------------------------------------------
# CORS
# ---------------------------------------------------------------------------
CORS_ALLOWED_ORIGINS = os.environ.get(
    "CORS_ALLOWED_ORIGINS",
    "http://localhost:5173,http://127.0.0.1:5173",
).split(",")

# ---------------------------------------------------------------------------
# Static files
# ---------------------------------------------------------------------------
STATIC_URL  = "/static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
STORAGES = {
    "staticfiles": {
        "BACKEND": "whitenoise.storage.CompressedManifestStaticFilesStorage",
    },
    "default": {
        "BACKEND": "django.core.files.storage.FileSystemStorage",
    },
}

MEDIA_URL  = "/media/"
MEDIA_ROOT = BASE_DIR / "media"

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
LANGUAGE_CODE      = "en-us"
TIME_ZONE          = "UTC"
USE_I18N           = True
USE_TZ             = True

# ---------------------------------------------------------------------------
# HTTPS / Security headers
#
# FIX 2 — SECURE_SSL_REDIRECT is controlled by env var, defaulting to False.
#
# WHY: On Railway, Render, Fly.io and most PaaS platforms, the reverse proxy
# (nginx / Caddy / Envoy) terminates TLS. Django receives the request over
# plain HTTP on an internal network. With SECURE_SSL_REDIRECT=True, Django
# sees http:// and issues a 301 → the proxy sends it back → infinite loop.
#
# The correct mechanism for proxy-terminated TLS is SECURE_PROXY_SSL_HEADER,
# which reads the X-Forwarded-Proto: https header the proxy injects.
# Django then knows the *original* connection was HTTPS without redirecting.
#
# Set SECURE_SSL_REDIRECT=True ONLY if Django is directly internet-facing
# (i.e. no reverse proxy in front of it — uncommon on any PaaS).
#
# Checklist before setting SECURE_SSL_REDIRECT=True in your .env:
#   [ ] Django is not behind nginx / Caddy / Envoy / Cloudflare
#   [ ] Port 443 is bound directly to Gunicorn
#   [ ] You have tested that no redirect loop occurs
# ---------------------------------------------------------------------------
if not DEBUG:
    # Read from env; default False (safe for Railway/Render/Fly.io)
    SECURE_SSL_REDIRECT = os.environ.get("SECURE_SSL_REDIRECT", "False") == "True"

    # Trust X-Forwarded-Proto from the upstream proxy (Railway, Render, etc.)
    SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")

    SESSION_COOKIE_SECURE          = True
    CSRF_COOKIE_SECURE             = True
    SECURE_HSTS_SECONDS            = 31536000
    SECURE_HSTS_INCLUDE_SUBDOMAINS = True
    SECURE_HSTS_PRELOAD            = True

# Always-on hardening (safe in dev too)
SECURE_BROWSER_XSS_FILTER   = True
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY       = "strict-origin-when-cross-origin"
X_FRAME_OPTIONS              = "DENY"

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "simple": {"format": "{levelname} {name} {message}", "style": "{"},
    },
    "handlers": {
        "console": {
            "class": "logging.StreamHandler",
            "formatter": "simple",
        },
    },
    "root": {
        "handlers": ["console"],
        "level": "WARNING" if not DEBUG else "INFO",
    },
    "loggers": {
        "payments":       {"handlers": ["console"], "level": "INFO",  "propagate": False},
        "accounts":       {"handlers": ["console"], "level": "INFO",  "propagate": False},
        "django.request": {"handlers": ["console"], "level": "ERROR", "propagate": False},
    },
}
