import os
import uuid
from pathlib import Path
from typing import Annotated

import aiofiles
from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse
from pydantic import BaseModel

app = FastAPI()
router = APIRouter()
BASE = "/srv/documentos"
SUBIDAS = Path("/srv/subidas")


class Borrado(BaseModel):
    nombre: str


class Config(BaseModel):
    plantilla: str


def obtener_config() -> Config:
    return Config(plantilla="/srv/plantillas/base.txt")


@app.get("/archivos/{nombre}")
async def descargar(nombre: str):
    # ruleid: basalto.python.ruta-de-la-peticion
    return FileResponse(os.path.join(BASE, nombre))


@app.get("/leer")
def leer(ruta: str = Query(...)):
    # ruleid: basalto.python.ruta-de-la-peticion
    with open(ruta, encoding="utf-8") as fh:
        return {"texto": fh.read()}


@router.get("/anotado")
def anotado(nombre: Annotated[str, Query()]):
    # ruleid: basalto.python.ruta-de-la-peticion
    return {"texto": Path(BASE, nombre).read_text(encoding="utf-8")}


@app.post("/subir")
async def subir(archivo: UploadFile):
    destino = SUBIDAS / archivo.filename
    # ruleid: basalto.python.ruta-de-la-peticion
    with destino.open("wb") as fh:
        fh.write(await archivo.read())
    return {"ok": True}


@app.post("/subir-async")
async def subir_async(archivo: UploadFile):
    # ruleid: basalto.python.ruta-de-la-peticion
    async with aiofiles.open(f"/srv/subidas/{archivo.filename}", "wb") as fh:
        await fh.write(await archivo.read())
    return {"ok": True}


@app.get("/consulta")
async def consulta(request: Request):
    nombre = request.query_params["archivo"]
    # ruleid: basalto.python.ruta-de-la-peticion
    return FileResponse(path=os.path.join(BASE, nombre))


@app.post("/borrar")
async def borrar(datos: Borrado):
    # ruleid: basalto.python.ruta-de-la-peticion
    os.remove(os.path.join(BASE, datos.nombre))
    return {"ok": True}


@app.get("/seguro/facturas/{numero}")
async def factura(numero: int):
    # ok: basalto.python.ruta-de-la-peticion
    return FileResponse(os.path.join(BASE, f"factura-{numero}.pdf"))


@app.get("/seguro/basename/{nombre}")
async def descargar_basename(nombre: str):
    # ok: basalto.python.ruta-de-la-peticion
    return FileResponse(os.path.join(BASE, os.path.basename(nombre)))


@app.get("/seguro/reasignado/{nombre}")
async def descargar_reasignado(nombre: str):
    nombre = os.path.basename(nombre)
    # ok: basalto.python.ruta-de-la-peticion
    return FileResponse(os.path.join(BASE, nombre))


@app.get("/seguro/resuelta")
async def resuelta(nombre: str):
    ruta = (SUBIDAS / nombre).resolve()
    if not ruta.is_relative_to(SUBIDAS):
        raise HTTPException(status_code=404)
    # ok: basalto.python.ruta-de-la-peticion
    return FileResponse(ruta)


@app.get("/seguro/plantilla")
def plantilla(config: Config = Depends(obtener_config)):
    # ok: basalto.python.ruta-de-la-peticion
    with open(config.plantilla, encoding="utf-8") as fh:
        return {"texto": fh.read()}


@app.post("/seguro/subir")
async def subir_con_nombre_generado(archivo: UploadFile):
    destino = SUBIDAS / f"{uuid.uuid4().hex}.bin"
    # ok: basalto.python.ruta-de-la-peticion
    destino.write_bytes(await archivo.read())
    return {"ok": True}


def leer_plantilla(nombre: str) -> str:
    # ok: basalto.python.ruta-de-la-peticion
    return Path("/srv/plantillas", nombre).read_text(encoding="utf-8")
