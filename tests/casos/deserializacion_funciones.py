import json
import marshal
import pickle
import shelve

import dill
import jsonpickle
import numpy as np
import pandas as pd
import torch
import yaml
from yaml import SafeLoader


def cargar_cache(ruta: str):
    with open(ruta, "rb") as f:
        # ruleid: basalto.python.deserializacion-insegura
        return pickle.load(f)


def cargar_modelo(ruta: str):
    # ruleid: basalto.python.deserializacion-insegura
    modelo = torch.load(ruta, weights_only=False)
    # ok: basalto.python.deserializacion-insegura
    pesos = torch.load(ruta, weights_only=True)
    # ruleid: basalto.python.deserializacion-insegura
    tabla = pd.read_pickle(ruta)
    # ruleid: basalto.python.deserializacion-insegura
    matriz = np.load(ruta, allow_pickle=True)
    # ok: basalto.python.deserializacion-insegura
    matriz2 = np.load(ruta)
    return modelo, pesos, tabla, matriz, matriz2


def leer_config(texto: str):
    # ruleid: basalto.python.deserializacion-insegura
    a = yaml.load(texto, Loader=yaml.Loader)
    # ruleid: basalto.python.deserializacion-insegura
    b = yaml.unsafe_load(texto)
    # ruleid: basalto.python.deserializacion-insegura
    c = yaml.full_load(texto)
    # ruleid: basalto.python.deserializacion-insegura
    d = yaml.load(texto)
    # ruleid: basalto.python.deserializacion-insegura
    e = list(yaml.load_all(texto, yaml.UnsafeLoader))
    # ok: basalto.python.deserializacion-insegura
    f = yaml.safe_load(texto)
    # ok: basalto.python.deserializacion-insegura
    g = yaml.load(texto, Loader=yaml.SafeLoader)
    # ok: basalto.python.deserializacion-insegura
    h = yaml.load(texto, Loader=SafeLoader)
    # ok: basalto.python.deserializacion-insegura
    i = yaml.load(texto, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
    # ok: basalto.python.deserializacion-insegura
    j = list(yaml.load_all(texto, Loader=yaml.BaseLoader))
    return a, b, c, d, e, f, g, h, i, j


class CargadorEstricto(yaml.SafeLoader):
    pass


def leer_estricto(texto: str):
    # ok: basalto.python.deserializacion-insegura
    return yaml.load(texto, Loader=CargadorEstricto)


def otros(datos: bytes, ruta: str):
    # ruleid: basalto.python.deserializacion-insegura
    a = marshal.loads(datos)
    # ruleid: basalto.python.deserializacion-insegura
    b = dill.loads(datos)
    # ruleid: basalto.python.deserializacion-insegura
    c = jsonpickle.decode(datos.decode())
    # ruleid: basalto.python.deserializacion-insegura
    with shelve.open(ruta) as s:
        d = dict(s)
    # ok: basalto.python.deserializacion-insegura
    with shelve.open("cache.db") as s:
        e = dict(s)
    # ok: basalto.python.deserializacion-insegura
    f = pickle.loads(b"\x80\x04K\x01.")
    # ok: basalto.python.deserializacion-insegura
    g = json.loads(datos)
    # ok: basalto.python.deserializacion-insegura
    h = pickle.dumps(datos)
    return a, b, c, d, e, f, g, h
