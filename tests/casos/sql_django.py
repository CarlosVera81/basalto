from django.db import connection
from django.db.models.expressions import RawSQL
from django.http import JsonResponse

from .models import Usuario


def buscar(request):
    nombre = request.GET.get("nombre", "")
    # ruleid: basalto.python.sql-armado
    usuarios = Usuario.objects.raw(f"SELECT * FROM app_usuario WHERE nombre = '{nombre}'")
    # ok: basalto.python.sql-armado
    usuarios = Usuario.objects.raw("SELECT * FROM app_usuario WHERE nombre = %s", [nombre])
    return JsonResponse({"ids": [u.id for u in usuarios]})


def filtrar(request):
    estado = request.GET["estado"]
    # ruleid: basalto.python.sql-armado
    qs = Usuario.objects.extra(where=["estado = '%s'" % estado])
    # ok: basalto.python.sql-armado
    qs = Usuario.objects.extra(where=["estado = %s"], params=[estado])
    # ruleid: basalto.python.sql-armado
    qs = qs.annotate(puntos=RawSQL("SELECT puntos FROM extra WHERE id = " + estado, []))
    # ok: basalto.python.sql-armado
    qs = qs.annotate(puntos=RawSQL("SELECT puntos FROM extra WHERE id = %s", [estado]))
    return JsonResponse({"ids": list(qs.values_list("id", flat=True))})


def reporte(request):
    tabla = request.GET["tabla"]
    with connection.cursor() as cursor:
        # ruleid: basalto.python.sql-armado
        cursor.execute("SELECT count(*) FROM " + tabla)
        # ok: basalto.python.sql-armado
        cursor.execute("SELECT count(*) FROM app_usuario WHERE estado = %s", [tabla])
        total = cursor.fetchone()[0]
    return JsonResponse({"total": total})
