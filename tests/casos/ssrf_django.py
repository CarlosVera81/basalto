import json

import httpx
import requests
from django.conf import settings
from django.http import HttpResponseBadRequest, JsonResponse

URLS_PERMITIDAS = {"https://api.ejemplo.com/estado", "https://cdn.ejemplo.com/estado"}


def vista_previa(request):
    # ruleid: basalto.python.ssrf
    r = requests.get(request.GET["url"], timeout=5)
    return JsonResponse({"estado": r.status_code})


def avisar(request):
    datos = json.loads(request.body)
    # ruleid: basalto.python.ssrf
    httpx.post(datos["callback"], json={"ok": True}, timeout=5)
    return JsonResponse({"ok": True})


def estado_de(request, dominio):
    # ruleid: basalto.python.ssrf
    r = requests.get(f"https://{dominio}/estado", timeout=5)
    return JsonResponse({"estado": r.status_code})


def usuario(request, usuario_id):
    # ok: basalto.python.ssrf
    r = requests.get(f"https://api.ejemplo.com/usuarios/{usuario_id}", timeout=5)
    return JsonResponse({"estado": r.status_code})


def estado_permitido(request):
    url = request.GET["url"]
    if url not in URLS_PERMITIDAS:
        return HttpResponseBadRequest()
    # ok: basalto.python.ssrf
    r = requests.get(url, timeout=5)
    return JsonResponse({"estado": r.status_code})


def servicio(request):
    # ok: basalto.python.ssrf
    r = requests.get(settings.SERVICIO_URL, timeout=5)
    return JsonResponse({"estado": r.status_code})
