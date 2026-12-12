from flask import Flask, render_template, render_template_string, request
from jinja2 import Environment
from jinja2.sandbox import SandboxedEnvironment

app = Flask(__name__)
PAGINA = "<h1>Hola {{ nombre }}</h1>"


@app.get("/hola")
def hola():
    nombre = request.args.get("nombre", "")
    # ruleid: basalto.python.plantilla-de-texto
    html = render_template_string("<h1>Hola " + nombre + "</h1>")
    # ok: basalto.python.plantilla-de-texto
    html = render_template_string(PAGINA, nombre=nombre)
    # ok: basalto.python.plantilla-de-texto
    html = render_template("hola.html", nombre=nombre)
    return html


@app.post("/correo")
def correo():
    plantilla = request.form["plantilla"]
    # ruleid: basalto.python.plantilla-de-texto
    cuerpo = Environment().from_string(plantilla).render(usuario="Ana")
    # ok: basalto.python.plantilla-de-texto
    cuerpo2 = SandboxedEnvironment().from_string(plantilla).render(usuario="Ana")
    # ruleid: basalto.python.plantilla-de-texto
    cuerpo3 = app.jinja_env.from_string(plantilla).render(usuario="Ana")
    with open("plantillas/correo.txt") as archivo:
        fija = archivo.read()
    # ok: basalto.python.plantilla-de-texto
    cuerpo4 = app.jinja_env.from_string(fija).render(usuario="Ana")
    return {"largo": len(cuerpo) + len(cuerpo2) + len(cuerpo3) + len(cuerpo4)}
