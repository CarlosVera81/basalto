from django.http import JsonResponse
from django.template import Context, Engine, Template


def vista(request):
    nombre = request.GET.get("nombre", "")
    # ruleid: basalto.python.plantilla-de-texto
    plantilla = Template("<p>Hola " + nombre + "</p>")
    # ok: basalto.python.plantilla-de-texto
    plantilla2 = Template("<p>Hola {{ nombre }}</p>")
    contexto = Context({"nombre": nombre})
    return JsonResponse({"a": plantilla.render(contexto), "b": plantilla2.render(contexto)})


def personalizada(request):
    # ruleid: basalto.python.plantilla-de-texto
    plantilla = Engine.get_default().from_string(request.POST["plantilla"])
    # ok: basalto.python.plantilla-de-texto
    plantilla2 = Engine().from_string("Total: {{ total }}")
    contexto = Context({"total": 3})
    return JsonResponse({"a": plantilla.render(contexto), "b": plantilla2.render(contexto)})
