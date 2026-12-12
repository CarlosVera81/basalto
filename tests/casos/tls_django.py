import http.client
import json
import ssl
import urllib.request
from ssl import CERT_NONE

import urllib3
from django.http import JsonResponse

API = "https://api.ejemplo.com/v1/tarifas"
CA_INTERNO = "/etc/ssl/ca-interno.pem"


def tarifas(request):
    # ruleid: basalto.python.contexto-tls-sin-verificar
    contexto = ssl._create_unverified_context()
    with urllib.request.urlopen(API, context=contexto, timeout=5) as r:
        return JsonResponse(json.loads(r.read()))


def tarifas_contexto_manual(request):
    contexto = ssl.create_default_context()
    # ruleid: basalto.python.contexto-tls-sin-verificar
    contexto.check_hostname = False
    # ruleid: basalto.python.contexto-tls-sin-verificar
    contexto.verify_mode = ssl.CERT_NONE
    conexion = http.client.HTTPSConnection("api.ejemplo.com", context=contexto, timeout=5)
    conexion.request("GET", "/v1/tarifas")
    return JsonResponse({"estado": conexion.getresponse().status})


def tarifas_constante_importada(request):
    contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # ruleid: basalto.python.contexto-tls-sin-verificar
    contexto.check_hostname = False
    # ruleid: basalto.python.contexto-tls-sin-verificar
    contexto.verify_mode = CERT_NONE
    with urllib.request.urlopen(API, context=contexto, timeout=5) as r:
        return JsonResponse({"estado": r.status})


# ruleid: basalto.python.contexto-tls-sin-verificar
ssl._create_default_https_context = ssl._create_unverified_context


def tarifas_urllib3(request):
    # ruleid: basalto.python.cliente-tls-sin-verificar
    pool = urllib3.PoolManager(cert_reqs="CERT_NONE")
    r = pool.request("GET", API)
    return JsonResponse({"estado": r.status})


def tarifas_urllib3_constante(request):
    # ruleid: basalto.python.contexto-tls-sin-verificar
    pool = urllib3.HTTPSConnectionPool("api.ejemplo.com", cert_reqs=ssl.CERT_NONE)
    r = pool.request("GET", "/v1/tarifas")
    return JsonResponse({"estado": r.status})


def tarifas_seguras(request):
    # ok: basalto.python.contexto-tls-sin-verificar
    contexto = ssl.create_default_context(cafile=CA_INTERNO)
    with urllib.request.urlopen(API, context=contexto, timeout=5) as r:
        return JsonResponse(json.loads(r.read()))


def tarifas_contexto_estricto(request):
    contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    contexto.load_verify_locations(CA_INTERNO)
    # ok: basalto.python.contexto-tls-sin-verificar
    contexto.check_hostname = True
    # ok: basalto.python.contexto-tls-sin-verificar
    contexto.verify_mode = ssl.CERT_REQUIRED
    with urllib.request.urlopen(API, context=contexto, timeout=5) as r:
        return JsonResponse({"estado": r.status})


def tarifas_urllib3_seguras(request):
    # ok: basalto.python.cliente-tls-sin-verificar
    pool = urllib3.PoolManager(cert_reqs="CERT_REQUIRED", ca_certs=CA_INTERNO)
    r = pool.request("GET", API)
    return JsonResponse({"estado": r.status})
