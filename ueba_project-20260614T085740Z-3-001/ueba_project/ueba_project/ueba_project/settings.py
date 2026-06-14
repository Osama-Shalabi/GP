
"""
UEBA System Settings
AI-Powered User and Entity Behavior Analytics for Insider Threat Detection
Birzeit University - CSEC4200 Graduation Project
"""

from pathlib import Path
import os

BASE_DIR = Path(__file__).resolve().parent.parent

SECRET_KEY = "django-insecure-ueba-change-in-production-csec4200-birzeit"

DEBUG = True

ALLOWED_HOSTS = ["*"]


# Application definition
INSTALLED_APPS = [
    # Django apps
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",

    # Third-party apps
    "corsheaders",
    "rest_framework",
    "rest_framework.authtoken",

    # Local apps
    "accounts",
    "logs",
    "detection",
    "alerts",
    "core",
]


MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",

    # CORS middleware should be placed as high as possible,
    # especially before CommonMiddleware.
    "corsheaders.middleware.CorsMiddleware",

    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",

    "django.middleware.csrf.CsrfViewMiddleware",

    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]


ROOT_URLCONF = "ueba_project.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.debug",
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

WSGI_APPLICATION = "ueba_project.wsgi.application"


# Database
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": BASE_DIR / "ueba_database.sqlite3",
    }
}


# Custom user model
AUTH_USER_MODEL = "accounts.UEBAUser"


# Password validation
AUTH_PASSWORD_VALIDATORS = [
    {
        "NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator",
    },
    {
        "NAME": "django.contrib.auth.password_validation.MinimumLengthValidator",
    },
    {
        "NAME": "django.contrib.auth.password_validation.CommonPasswordValidator",
    },
    {
        "NAME": "django.contrib.auth.password_validation.NumericPasswordValidator",
    },
]


# Internationalization
LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True


# Static and media files
STATIC_URL = "static/"
STATIC_ROOT = BASE_DIR / "staticfiles"

MEDIA_URL = "/media/"
MEDIA_ROOT = BASE_DIR / "media"


# Default primary key field type
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"


# Django REST Framework
REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": [
        "rest_framework.authentication.TokenAuthentication",
        "rest_framework.authentication.SessionAuthentication",
    ],
    "DEFAULT_PERMISSION_CLASSES": [
        "rest_framework.permissions.IsAuthenticated",
    ],
    "DEFAULT_PAGINATION_CLASS": "rest_framework.pagination.PageNumberPagination",
    "PAGE_SIZE": 20,
}


# CORS settings
# For local frontend testing with:
# python -m http.server 5500
CORS_ALLOWED_ORIGINS = [
    "http://127.0.0.1:5500",
    "http://localhost:5500",
]

# For development only.
# If you want stricter CORS, set this to False and keep CORS_ALLOWED_ORIGINS above.
CORS_ALLOW_ALL_ORIGINS = True


# UEBA storage directories
RAW_LOGS_DIR = BASE_DIR / "storage" / "raw_logs"
PROCESSED_LOGS_DIR = BASE_DIR / "storage" / "processed"
ALERT_EXPORTS_DIR = BASE_DIR / "storage" / "alert_exports"
MODEL_STORE_DIR = BASE_DIR / "storage" / "models"

for directory in [RAW_LOGS_DIR, PROCESSED_LOGS_DIR, ALERT_EXPORTS_DIR, MODEL_STORE_DIR]:
    os.makedirs(directory, exist_ok=True)


# UEBA system configuration
UEBA_SETTINGS = {
    "CRITICAL_RISK_THRESHOLD": 85,
    "HIGH_RISK_THRESHOLD": 70,
    "MEDIUM_RISK_THRESHOLD": 40,
    "ANOMALY_SCORE_CONTAMINATION": 0.05,
    "RISK_WINDOW_DAYS": 7,
    "MAX_UPLOAD_SIZE_MB": 100,
}


# SIEM integration configuration
SIEM_SETTINGS = {
    "ENDPOINT": "",
    "API_KEY": "",
    "FORMAT": "CEF",
    "ENABLED": False,
}