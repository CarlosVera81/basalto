from django.http import HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import path
from django.views import View
from django.views.decorators.csrf import csrf_exempt, csrf_protect
from django.views.decorators.http import require_GET, require_POST

from .models import Articulo, Suscripcion


# ruleid: basalto.python.csrf-desactivado
@csrf_exempt
def cambiar_correo(request):
    request.user.email = request.POST["correo"]
    request.user.save()
    return redirect("perfil")


@require_GET
def desuscribir(request, pk):
    suscripcion = get_object_or_404(Suscripcion, pk=pk, usuario=request.user)
    # ruleid: basalto.python.get-cambia-estado
    suscripcion.delete()
    return redirect("inicio")


class ArticuloVista(View):
    def get(self, request, pk):
        articulo = get_object_or_404(Articulo, pk=pk)
        articulo.visitas += 1
        # ruleid: basalto.python.get-cambia-estado
        articulo.save()
        return render(request, "articulo.html", {"articulo": articulo})

    def post(self, request, pk):
        articulo = get_object_or_404(Articulo, pk=pk, autor=request.user)
        articulo.titulo = request.POST["titulo"]
        # ok: basalto.python.get-cambia-estado
        articulo.save()
        return redirect("articulo", pk=pk)


@require_GET
def archivar_todo(request):
    # ruleid: basalto.python.get-cambia-estado
    Articulo.objects.filter(autor=request.user).update(archivado=True)
    return redirect("inicio")


def preferencias(request):
    respuesta = HttpResponse("ok")
    # ruleid: basalto.python.csrf-desactivado
    respuesta.set_cookie("tema", request.GET.get("tema", "claro"), samesite="None", secure=True)
    return respuesta


@require_POST
def borrar(request, pk):
    articulo = get_object_or_404(Articulo, pk=pk, autor=request.user)
    # ok: basalto.python.get-cambia-estado
    articulo.delete()
    return redirect("inicio")


@require_GET
def listar(request):
    # ok: basalto.python.get-cambia-estado
    articulos = Articulo.objects.filter(autor=request.user)
    return JsonResponse({"articulos": [a.titulo for a in articulos]})


@csrf_protect
def comentar(request):
    # ok: basalto.python.csrf-desactivado
    return render(request, "comentar.html")


def idioma(request):
    respuesta = HttpResponse("ok")
    # ok: basalto.python.csrf-desactivado
    respuesta.set_cookie("idioma", "es", samesite="Lax", secure=True)
    return respuesta


urlpatterns = [
    path("correo/", cambiar_correo),
    # ruleid: basalto.python.csrf-desactivado
    path("comentar-api/", csrf_exempt(comentar)),
    path("comentar/", comentar),
]
