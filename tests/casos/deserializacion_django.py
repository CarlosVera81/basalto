import base64
import json
import pickle

import jsonpickle
from django.http import JsonResponse


def restaurar(request):
    # ruleid: basalto.python.deserializacion-insegura
    carrito = pickle.loads(base64.b64decode(request.COOKIES["carrito"]))
    # ok: basalto.python.deserializacion-insegura
    carrito2 = json.loads(base64.b64decode(request.COOKIES["carrito"]))
    return JsonResponse({"n": len(carrito) + len(carrito2)})


def importar(request):
    # ruleid: basalto.python.deserializacion-insegura
    objeto = jsonpickle.decode(request.body)
    # ok: basalto.python.deserializacion-insegura
    objeto2 = json.loads(request.body)
    return JsonResponse({"tipo": type(objeto).__name__, "n": len(objeto2)})
