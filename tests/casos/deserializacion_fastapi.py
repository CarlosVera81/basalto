import pickle

import yaml
from fastapi import FastAPI, Request, UploadFile

app = FastAPI()


@app.post("/importar")
async def importar(archivo: UploadFile):
    contenido = await archivo.read()
    # ruleid: basalto.python.deserializacion-insegura
    datos = pickle.loads(contenido)
    # ok: basalto.python.deserializacion-insegura
    datos2 = yaml.safe_load(contenido)
    return {"n": len(datos) + len(datos2)}


@app.post("/yaml")
async def subir_yaml(request: Request):
    cuerpo = await request.body()
    # ruleid: basalto.python.deserializacion-insegura
    datos = yaml.unsafe_load(cuerpo)
    # ok: basalto.python.deserializacion-insegura
    datos2 = yaml.load(cuerpo, Loader=yaml.CSafeLoader)
    return {"n": len(datos) + len(datos2)}
