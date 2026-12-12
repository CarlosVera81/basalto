import os

SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]
# ruleid: basalto.python.depuracion-django
DEBUG = True

INSTALLED_APPS = ["corsheaders", "catalogo"]
MIDDLEWARE = [
    "corsheaders.middleware.CorsMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
]

# Una API pública de solo lectura: todos los orígenes, sin credenciales.
# ok: basalto.python.cors-django
CORS_ALLOW_ALL_ORIGINS = True
CORS_ALLOW_METHODS = ["GET", "OPTIONS"]
