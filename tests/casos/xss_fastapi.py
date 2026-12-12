import html

from fastapi import Depends, FastAPI, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from markupsafe import Markup, escape
from sqlalchemy.orm import Session

from .db import obtener_sesion

app = FastAPI()
plantillas = Jinja2Templates(directory="plantillas")


@app.get("/saludo", response_class=HTMLResponse)
async def saludo(nombre: str = "mundo"):
    # ruleid: basalto.python.xss-respuesta
    return f"<h1>Hola {nombre}</h1>"


@app.get("/buscar")
async def buscar(request: Request):
    q = request.query_params.get("q", "")
    # ruleid: basalto.python.xss-respuesta
    return HTMLResponse(content="<p>Buscaste: " + q + "</p>")


@app.post("/notas")
async def notas(request: Request):
    cuerpo = await request.json()
    # ruleid: basalto.python.xss-respuesta
    return HTMLResponse(cuerpo["nota"])


@app.get("/aviso")
async def aviso(mensaje: str):
    # ruleid: basalto.python.html-seguro-armado
    destacado = Markup(f"<strong>{mensaje}</strong>")
    # ruleid: basalto.python.xss-respuesta
    return HTMLResponse(destacado)


@app.get("/saludo-seguro", response_class=HTMLResponse)
async def saludo_seguro(nombre: str = "mundo"):
    # ok: basalto.python.xss-respuesta
    return f"<h1>Hola {escape(nombre)}</h1>"


@app.get("/buscar-seguro")
async def buscar_seguro(request: Request):
    q = request.query_params.get("q", "")
    # ok: basalto.python.xss-respuesta
    return HTMLResponse(content="<p>Buscaste: " + html.escape(q) + "</p>")


@app.get("/plantilla", response_class=HTMLResponse)
async def plantilla(request: Request, nombre: str = "mundo"):
    # ok: basalto.python.xss-respuesta
    return plantillas.TemplateResponse(request, "saludo.html", {"nombre": nombre})


@app.get("/json")
async def json_saludo(nombre: str = "mundo"):
    # ok: basalto.python.xss-respuesta
    return f"<h1>Hola {nombre}</h1>"


@app.get("/pagina/{numero}", response_class=HTMLResponse)
async def pagina(numero: int, sesion: Session = Depends(obtener_sesion)):
    # ok: basalto.python.xss-respuesta
    return f"<p>Página {numero} de {sesion.info}</p>"


@app.get("/lista", response_class=HTMLResponse)
async def lista(limite: int | None = None):
    # ok: basalto.python.xss-respuesta
    return f"<p>Mostrando {limite or 10} elementos</p>"


@app.get("/aviso-seguro")
async def aviso_seguro(mensaje: str):
    # ok: basalto.python.html-seguro-armado
    destacado = Markup("<strong>{}</strong>").format(mensaje)
    # ok: basalto.python.xss-respuesta
    return HTMLResponse(destacado)
