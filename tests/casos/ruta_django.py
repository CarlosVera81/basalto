import json
import os
import uuid

from django.conf import settings
from django.http import FileResponse, Http404, JsonResponse
from django.views import View

BASE = "/srv/documentos"
SUBIDAS = "/srv/subidas"


def descargar(request, nombre):
    # ruleid: basalto.python.ruta-de-la-peticion
    return FileResponse(open(os.path.join(BASE, nombre), "rb"))


def leer(request):
    nombre = request.GET["archivo"]
    # ruleid: basalto.python.ruta-de-la-peticion
    with open(os.path.join(BASE, nombre), encoding="utf-8") as fh:
        return JsonResponse({"texto": fh.read()})


def guardar(request):
    destino = os.path.join(SUBIDAS, request.POST["nombre"])
    # ruleid: basalto.python.ruta-de-la-peticion
    with open(destino, "wb") as fh:
        fh.write(request.FILES["archivo"].read())
    return JsonResponse({"ok": True})


def borrar(request):
    datos = json.loads(request.body)
    # ruleid: basalto.python.ruta-de-la-peticion
    os.unlink(os.path.join(BASE, datos["ruta"]))
    return JsonResponse({"ok": True})


class Documento(View):
    def get(self, request, nombre):
        # ruleid: basalto.python.ruta-de-la-peticion
        return FileResponse(open(f"{BASE}/{nombre}", "rb"))


def subir(request):
    archivo = request.FILES["archivo"]
    # ok: basalto.python.ruta-de-la-peticion
    with open(os.path.join(SUBIDAS, archivo.name), "wb") as fh:
        for trozo in archivo.chunks():
            fh.write(trozo)
    return JsonResponse({"ok": True})


def descargar_basename(request, nombre):
    # ok: basalto.python.ruta-de-la-peticion
    return FileResponse(open(os.path.join(BASE, os.path.basename(nombre)), "rb"))


def descargar_reasignado(request, nombre):
    nombre = os.path.basename(nombre)
    # ok: basalto.python.ruta-de-la-peticion
    return FileResponse(open(os.path.join(BASE, nombre), "rb"))


def descargar_con_prefijo(request):
    ruta = os.path.realpath(os.path.join(BASE, request.GET["archivo"]))
    if not ruta.startswith(BASE + os.sep):
        raise Http404()
    # ok: basalto.python.ruta-de-la-peticion
    return FileResponse(open(ruta, "rb"))


def terminos(request):
    # ok: basalto.python.ruta-de-la-peticion
    return FileResponse(open(os.path.join(settings.BASE_DIR, "terminos.pdf"), "rb"))


def guardar_con_nombre_generado(request):
    destino = os.path.join(SUBIDAS, f"{uuid.uuid4().hex}.bin")
    # ok: basalto.python.ruta-de-la-peticion
    with open(destino, "wb") as fh:
        fh.write(request.FILES["archivo"].read())
    return JsonResponse({"ok": True})
