import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]

# Lo deja así startproject: en producción expone trazas y configuración.
# ruleid: basalto.python.depuracion-django
DEBUG = True

ALLOWED_HOSTS = ["tienda.example.com"]

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "tienda",
]

# ok: basalto.python.csrf-desactivado
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
]

ROOT_URLCONF = "tienda.urls"

if os.environ.get("DJANGO_ENTORNO") == "desarrollo":
    # ok: basalto.python.depuracion-django
    DEBUG = True
    ALLOWED_HOSTS = ["localhost"]
