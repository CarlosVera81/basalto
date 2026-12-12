import logging
import traceback

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import DatabaseError
from django.http import HttpResponse, JsonResponse
from rest_framework.decorators import api_view
from rest_framework.response import Response

from .servicios import cobrar, crear_usuario, generar_csv, leer_perfil

logger = logging.getLogger(__name__)


def exportar(request):
    try:
        contenido = generar_csv(request.user)
    except Exception:
        # ruleid: basalto.python.traza-en-respuesta
        return HttpResponse(traceback.format_exc(), status=500, content_type="text/plain")
    return HttpResponse(contenido, content_type="text/csv")


@api_view(["POST"])
def pagar(request):
    try:
        cobrar(request.user, request.data)
    except DatabaseError as e:
        # ruleid: basalto.python.excepcion-en-respuesta
        return Response({"detalle": str(e)}, status=500)
    return Response({"ok": True})


def perfil(request):
    try:
        datos = leer_perfil(request.user)
    except Exception as e:
        mensaje = "No se pudo leer el perfil: %s" % e
        # ruleid: basalto.python.excepcion-en-respuesta
        return JsonResponse({"error": mensaje}, status=500)
    return JsonResponse(datos)


def exportar_seguro(request):
    try:
        contenido = generar_csv(request.user)
    except Exception:
        logger.exception("no se pudo exportar")
        # ok: basalto.python.traza-en-respuesta
        return HttpResponse("Error interno", status=500)
    return HttpResponse(contenido, content_type="text/csv")


def exportar_en_desarrollo(request):
    try:
        contenido = generar_csv(request.user)
    except Exception:
        if settings.DEBUG:
            # ok: basalto.python.traza-en-respuesta
            return HttpResponse(traceback.format_exc(), status=500, content_type="text/plain")
        return HttpResponse("Error interno", status=500)
    return HttpResponse(contenido, content_type="text/csv")


@api_view(["POST"])
def registrar(request):
    try:
        crear_usuario(request.data)
    except ValidationError as e:
        # ok: basalto.python.excepcion-en-respuesta
        return Response({"errores": e.messages}, status=400)
    return Response({"ok": True}, status=201)
