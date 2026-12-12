import json

from django.http import HttpResponse, JsonResponse
from django.shortcuts import render
from django.utils.html import escape, format_html
from django.utils.safestring import mark_safe
from django.views import View

from .models import Articulo


def buscar(request):
    q = request.GET.get("q", "")
    # ruleid: basalto.python.xss-respuesta
    return HttpResponse(f"<p>Resultados para {q}</p>")


def articulo(request, slug):
    # ruleid: basalto.python.xss-respuesta
    return HttpResponse("<h1>" + slug + "</h1>")


def comentario(request):
    texto = request.POST["texto"]
    # ruleid: basalto.python.xss-respuesta
    return HttpResponse(texto)


def preferencias(request):
    tema = request.COOKIES.get("tema", "claro")
    # ruleid: basalto.python.xss-respuesta
    contenido = mark_safe(tema)
    return render(request, "preferencias.html", {"tema": contenido})


def resumen(request):
    datos = json.loads(request.body)
    # ruleid: basalto.python.xss-respuesta
    return HttpResponse(content="<pre>%s</pre>" % datos["resumen"])


class Perfil(View):
    def get(self, request, usuario):
        # ruleid: basalto.python.xss-respuesta
        return HttpResponse(f"<h2>{usuario}</h2>")


def etiqueta(request):
    nombre = request.GET.get("nombre", "")
    # ruleid: basalto.python.html-seguro-armado
    marcada = mark_safe(f'<span class="etiqueta">{nombre}</span>')
    return render(request, "etiqueta.html", {"etiqueta": marcada})


def enlace(request):
    url = request.GET.get("url", "/")
    # ruleid: basalto.python.html-seguro-armado
    return HttpResponse(format_html('<a href="{}">volver</a>'.format(url)))


def buscar_seguro(request):
    q = request.GET.get("q", "")
    # ok: basalto.python.xss-respuesta
    return HttpResponse(f"<p>Resultados para {escape(q)}</p>")


def buscar_plantilla(request):
    q = request.GET.get("q", "")
    # ok: basalto.python.xss-respuesta
    return render(request, "buscar.html", {"q": q})


def detalle(request, pk):
    articulo = Articulo.objects.get(pk=pk)
    # ok: basalto.python.xss-respuesta
    return HttpResponse(f"<p>Artículo {pk}</p>")


def api_buscar(request):
    q = request.GET.get("q", "")
    # ok: basalto.python.xss-respuesta
    return JsonResponse({"q": q})


def texto_plano(request):
    q = request.GET.get("q", "")
    # ok: basalto.python.xss-respuesta
    return HttpResponse(q, content_type="text/plain; charset=utf-8")


def etiqueta_segura(request):
    nombre = request.GET.get("nombre", "")
    # ok: basalto.python.html-seguro-armado
    marcada = format_html('<span class="etiqueta">{}</span>', nombre)
    # ok: basalto.python.xss-respuesta
    return HttpResponse(marcada)


def pie(request):
    # ok: basalto.python.html-seguro-armado
    salto = mark_safe("<br>")
    return render(request, "pie.html", {"salto": salto})
