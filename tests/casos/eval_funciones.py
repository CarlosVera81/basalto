import ast
import json
import re
from re import compile as compilar_regex

from mako.template import Template

FORMULA = "precio * 1.19"


def calcular(expresion: str, datos: str):
    # ruleid: basalto.python.eval-de-entrada
    resultado = eval(expresion)
    # ruleid: basalto.python.eval-de-entrada
    exec(datos)
    # ruleid: basalto.python.eval-de-entrada
    codigo = compile(datos, "<entrada>", "exec")
    # ok: basalto.python.eval-de-entrada
    valor = ast.literal_eval(datos)
    # ok: basalto.python.eval-de-entrada
    objeto = json.loads(datos)
    # ok: basalto.python.eval-de-entrada
    constante = eval("1 + 1")
    # ok: basalto.python.eval-de-entrada
    total = eval(FORMULA, {"precio": 10})
    # ok: basalto.python.eval-de-entrada
    patron = re.compile(expresion)
    # ok: basalto.python.eval-de-entrada
    patron2 = compilar_regex(expresion)
    # ruleid: basalto.python.plantilla-de-texto
    aviso = Template(text="Hola " + datos).render()
    # ok: basalto.python.plantilla-de-texto
    aviso2 = Template(text="Hola ${nombre}").render(nombre=datos)
    return resultado, codigo, valor, objeto, constante, total, patron, patron2, aviso, aviso2
