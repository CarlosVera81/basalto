import logging
import traceback

from fastapi import FastAPI, HTTPException, Request, UploadFile
from fastapi.responses import JSONResponse

from .servicios import generar_reporte, guardar_archivo, leer_tarea

app = FastAPI()
logger = logging.getLogger(__name__)


@app.exception_handler(Exception)
async def error_inesperado(request: Request, exc: Exception):
    # ruleid: basalto.python.excepcion-en-respuesta
    return JSONResponse(status_code=500, content={"detalle": str(exc)})


@app.get("/reportes/{nombre}")
async def reporte(nombre: str):
    try:
        return await generar_reporte(nombre)
    except Exception:
        # ruleid: basalto.python.traza-en-respuesta
        raise HTTPException(status_code=500, detail=traceback.format_exc())


@app.post("/archivos")
async def subir(archivo: UploadFile):
    try:
        ruta = await guardar_archivo(archivo)
    except OSError as e:
        # ruleid: basalto.python.excepcion-en-respuesta
        return {"error": f"No se pudo guardar: {e}"}
    return {"ruta": ruta}


@app.get("/reportes-v2/{nombre}")
async def reporte_v2(nombre: str):
    try:
        return await generar_reporte(nombre)
    except Exception:
        logger.exception("fallo el reporte %s", nombre)
        # ok: basalto.python.traza-en-respuesta
        raise HTTPException(status_code=500, detail="Error interno")


@app.get("/tareas/{tarea_id}")
async def tarea(tarea_id: int):
    try:
        return await leer_tarea(tarea_id)
    except KeyError as e:
        # ok: basalto.python.excepcion-en-respuesta
        raise HTTPException(status_code=404, detail=f"No existe la tarea {e}")
