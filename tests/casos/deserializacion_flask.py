import base64
import json
import pickle

import yaml
from flask import Flask, request

app = Flask(__name__)


@app.post("/sesion")
def sesion():
    datos = base64.b64decode(request.cookies.get("sesion", ""))
    # ruleid: basalto.python.deserializacion-insegura
    estado = pickle.loads(datos)
    # ok: basalto.python.deserializacion-insegura
    estado2 = json.loads(datos)
    return {"n": len(estado) + len(estado2)}


@app.post("/config")
def config():
    # ruleid: basalto.python.deserializacion-insegura
    cfg = yaml.load(request.data, Loader=yaml.FullLoader)
    # ok: basalto.python.deserializacion-insegura
    cfg2 = yaml.safe_load(request.data)
    return {"n": len(cfg) + len(cfg2)}
