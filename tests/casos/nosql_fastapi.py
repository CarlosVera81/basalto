from typing import Any

from fastapi import Body, FastAPI, Request
from motor.motor_asyncio import AsyncIOMotorClient
from pydantic import BaseModel

app = FastAPI()
db = AsyncIOMotorClient("mongodb://localhost:27017").tienda


class Credenciales(BaseModel):
    email: str
    clave: str


@app.post("/buscar")
async def buscar(filtro: dict = Body(...)):
    # ruleid: basalto.python.nosql-filtro-de-peticion
    return await db.productos.find(filtro).to_list(100)


@app.post("/contar")
async def contar(filtro: dict[str, Any]):
    # ruleid: basalto.python.nosql-filtro-de-peticion
    return {"n": await db.productos.count_documents(filtro)}


@app.post("/login")
async def login(request: Request):
    datos = await request.json()
    # ruleid: basalto.python.nosql-filtro-de-peticion
    usuario = await db.usuarios.find_one({"email": datos["email"], "clave": datos["clave"]})
    # ok: basalto.python.nosql-filtro-de-peticion
    otro = await db.usuarios.find_one({"email": str(datos["email"]), "clave": str(datos["clave"])})
    return {"ok": usuario is not None or otro is not None}


@app.post("/login-modelo")
async def login_modelo(cred: Credenciales):
    # ok: basalto.python.nosql-filtro-de-peticion
    usuario = await db.usuarios.find_one({"email": cred.email, "clave": cred.clave})
    return {"ok": usuario is not None}


@app.get("/filtro-js")
async def filtro_js(expresion: str, minimo: int = 0):
    # ruleid: basalto.python.nosql-where
    caros = await db.productos.find({"activo": True, "$where": expresion}).to_list(10)
    # ok: basalto.python.nosql-where
    baratos = await db.productos.find({"precio": {"$lt": minimo}}).to_list(10)
    return {"n": len(caros) + len(baratos)}
