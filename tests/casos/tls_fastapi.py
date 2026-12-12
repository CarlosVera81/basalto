import ssl

import aiohttp
import httpx
from aiohttp import TCPConnector
from fastapi import FastAPI
from httpx import AsyncClient

app = FastAPI()
API = "https://api.ejemplo.com/v1/clima"
CA_INTERNO = "/etc/ssl/ca-interno.pem"


@app.get("/clima")
async def clima():
    # ruleid: basalto.python.tls-sin-verificar
    async with httpx.AsyncClient(verify=False, timeout=5) as cliente:
        r = await cliente.get(API)
    return {"estado": r.status_code}


@app.get("/clima-importado")
async def clima_importado():
    # ruleid: basalto.python.tls-sin-verificar
    async with AsyncClient(timeout=5, verify=False) as cliente:
        r = await cliente.get(API)
    return {"estado": r.status_code}


@app.get("/clima-sincrono")
def clima_sincrono():
    # ruleid: basalto.python.tls-sin-verificar
    r = httpx.get(API, verify=False, timeout=5)
    return {"estado": r.status_code}


@app.get("/clima-cliente")
def clima_cliente():
    # ruleid: basalto.python.tls-sin-verificar
    with httpx.Client(verify=False) as cliente:
        r = cliente.get(API)
    return {"estado": r.status_code}


@app.get("/aiohttp")
async def con_aiohttp():
    async with aiohttp.ClientSession() as sesion:
        # ruleid: basalto.python.cliente-tls-sin-verificar
        async with sesion.get(API, ssl=False) as r:
            return {"estado": r.status}


@app.get("/aiohttp-conector")
async def con_conector():
    # ruleid: basalto.python.cliente-tls-sin-verificar
    conector = aiohttp.TCPConnector(ssl=False)
    async with aiohttp.ClientSession(connector=conector) as sesion:
        async with sesion.get(API) as r:
            return {"estado": r.status}


@app.get("/aiohttp-importado")
async def con_conector_importado():
    # ruleid: basalto.python.cliente-tls-sin-verificar
    conector = TCPConnector(limit=10, verify_ssl=False)
    async with aiohttp.ClientSession(connector=conector) as sesion:
        # ruleid: basalto.python.cliente-tls-sin-verificar
        async with sesion.post(API, json={}, ssl=False) as r:
            return {"estado": r.status}


@app.get("/clima-seguro")
async def clima_seguro():
    # ok: basalto.python.tls-sin-verificar
    async with httpx.AsyncClient(timeout=5) as cliente:
        r = await cliente.get(API)
    return {"estado": r.status_code}


@app.get("/clima-ca-propio")
async def clima_ca_propio():
    contexto = ssl.create_default_context(cafile=CA_INTERNO)
    # ok: basalto.python.tls-sin-verificar
    async with httpx.AsyncClient(verify=contexto, timeout=5) as cliente:
        r = await cliente.get(API)
    return {"estado": r.status_code}


@app.get("/aiohttp-ca-propio")
async def aiohttp_ca_propio():
    contexto = ssl.create_default_context(cafile=CA_INTERNO)
    # ok: basalto.python.cliente-tls-sin-verificar
    conector = aiohttp.TCPConnector(ssl=contexto)
    async with aiohttp.ClientSession(connector=conector) as sesion:
        # ok: basalto.python.cliente-tls-sin-verificar
        async with sesion.get(API, ssl=True) as r:
            return {"estado": r.status}
