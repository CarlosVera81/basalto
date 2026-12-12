import json

from django.http import JsonResponse


def evaluar(request):
    formula = request.POST["formula"]
    # ruleid: basalto.python.eval-de-entrada
    resultado = eval(formula, {"__builtins__": {}})
    # ok: basalto.python.eval-de-entrada
    datos = json.loads(formula)
    # ok: basalto.python.eval-de-entrada
    fijo = eval("2 ** 10")
    return JsonResponse({"resultado": resultado, "datos": datos, "fijo": fijo})
