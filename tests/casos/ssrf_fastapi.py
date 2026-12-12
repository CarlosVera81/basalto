from urllib.parse import urlsplit

import aiohttp
import httpx
import requests
from fastapi import Depends, FastAPI, HTTPException, Request
from pydantic import BaseModel, HttpUrl

app = FastAPI()
API = "https://api.ejemplo.com"
PERMITIDOS = {"api.ejemplo.com"}


class Webhook(BaseModel):
    url: HttpUrl


class Ajustes(BaseModel):
    servicio: str = "https://interno.ejemplo.com/salud"


def obtener_ajustes() -> Ajustes:
    return Ajustes()


@app.get("/vista-previa")
async def vista_previa(url: str):
    async with httpx.AsyncClient() as cliente:
        # ruleid: basalto.python.ssrf
        r = await cliente.get(url, timeout=5)
    return {"estado": r.status_code}


@app.post("/webhooks")
async def registrar(webhook: Webhook):
    # ruleid: basalto.python.ssrf
    r = httpx.post(str(webhook.url), json={"evento": "registro"})
    return {"estado": r.status_code}


@app.get("/aiohttp")
async def con_aiohttp(destino: str):
    async with aiohttp.ClientSession() as sesion:
        # ruleid: basalto.python.ssrf
        async with sesion.get(destino) as r:
            return {"estado": r.status}


@app.get("/consulta")
async def consulta(request: Request):
    url = request.query_params["url"]
    # ruleid: basalto.python.ssrf
    r = requests.get(url, timeout=5)
    return {"estado": r.status_code}


@app.get("/directo")
async def directo(destino: str):
    # ruleid: basalto.python.ssrf
    r = await httpx.AsyncClient().get(destino)
    return {"estado": r.status_code}


@app.get("/seguro/usuarios/{usuario}")
async def perfil(usuario: str):
    # ok: basalto.python.ssrf
    r = httpx.get(f"https://api.ejemplo.com/usuarios/{usuario}", timeout=5)
    return {"estado": r.status_code}


@app.get("/seguro/items/{nombre}")
async def item(nombre: str):
    async with httpx.AsyncClient(base_url=API) as cliente:
        # ok: basalto.python.ssrf
        r = await cliente.get(f"/items/{nombre}")
    return {"estado": r.status_code}


@app.get("/seguro/lista-permitida")
async def lista_permitida(url: str):
    host = urlsplit(url).hostname
    if host not in PERMITIDOS:
        raise HTTPException(status_code=400)
    # ok: basalto.python.ssrf
    r = httpx.get(url, timeout=5, follow_redirects=False)
    return {"estado": r.status_code}


@app.get("/seguro/salud")
async def salud(ajustes: Ajustes = Depends(obtener_ajustes)):
    # ok: basalto.python.ssrf
    r = httpx.get(ajustes.servicio, timeout=5)
    return {"estado": r.status_code}
