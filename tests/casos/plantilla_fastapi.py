from pathlib import Path

from fastapi import FastAPI
from jinja2 import Template
from mako.template import Template as PlantillaMako

app = FastAPI()


@app.get("/saludo")
def saludo(nombre: str):
    # ruleid: basalto.python.plantilla-de-texto
    texto = Template(f"Hola {nombre}").render()
    # ok: basalto.python.plantilla-de-texto
    texto2 = Template("Hola {{ nombre }}").render(nombre=nombre)
    # ok: basalto.python.plantilla-de-texto
    texto3 = Template(Path("plantillas/saludo.txt").read_text()).render(nombre=nombre)
    return {"texto": texto, "texto2": texto2, "texto3": texto3}


@app.post("/informe")
def informe(plantilla: str):
    # ruleid: basalto.python.plantilla-de-texto
    salida = PlantillaMako(plantilla).render()
    # ok: basalto.python.plantilla-de-texto
    salida2 = PlantillaMako("Total: ${total}").render(total=3)
    return {"salida": salida, "salida2": salida2}
