import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]
DEBUG = os.environ.get("DJANGO_DEBUG") == "1"

INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "corsheaders",
    "tienda",
]

MIDDLEWARE = [
    "corsheaders.middleware.CorsMiddleware",
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
]

# ruleid: basalto.python.cors-django
CORS_ALLOW_ALL_ORIGINS = True
# ruleid: basalto.python.cors-django
CORS_ALLOWED_ORIGIN_REGEXES = [r"^.*$"]
# ok: basalto.python.cors-django
CORS_ALLOWED_ORIGINS = ["https://app.ejemplo.com"]
CORS_ALLOW_CREDENTIALS = True
# Nombre anterior del mismo ajuste (django-cors-headers < 3.5).
# ruleid: basalto.python.cors-django
CORS_ORIGIN_ALLOW_ALL = True
# ok: basalto.python.cors-django
CORS_ORIGIN_REGEX_WHITELIST = [r"^https://\w+\.ejemplo\.com$"]

ROOT_URLCONF = "tienda.urls"
