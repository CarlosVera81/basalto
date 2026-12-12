from bson import ObjectId
from flask import Flask, request
from pymongo import MongoClient

app = Flask(__name__)
db = MongoClient("mongodb://localhost:27017").tienda


@app.post("/login")
def login():
    # ruleid: basalto.python.nosql-filtro-de-peticion
    usuario = db.usuarios.find_one({"email": request.json["email"], "clave": request.json["clave"]})
    # ok: basalto.python.nosql-filtro-de-peticion
    otro = db.usuarios.find_one({"email": str(request.json["email"]), "clave": str(request.json["clave"])})
    return {"ok": usuario is not None or otro is not None}


@app.post("/pedidos/<id_pedido>")
def pedido(id_pedido):
    datos = request.get_json()
    # ok: basalto.python.nosql-filtro-de-peticion
    actual = db.pedidos.find_one({"_id": ObjectId(datos["id"])})
    # ruleid: basalto.python.nosql-filtro-de-peticion
    db.pedidos.update_one({"cliente": datos["cliente"]}, {"$set": {"estado": "visto"}})
    # ok: basalto.python.nosql-filtro-de-peticion
    db.pedidos.update_one({"_id": ObjectId(id_pedido)}, {"$set": {"estado": str(datos["estado"])}})
    return {"ok": actual is not None}


@app.get("/buscar")
def buscar():
    # ruleid: basalto.python.nosql-filtro-de-peticion
    resultados = list(db.productos.find(request.args.to_dict()))
    # ok: basalto.python.nosql-filtro-de-peticion
    resultados = list(db.productos.find({"nombre": request.args.get("nombre", "")}))
    texto = request.args.get("q", "")
    # ruleid: basalto.python.nosql-where
    resultados = list(db.productos.find({"$where": f"this.nombre.includes('{texto}')"}))
    # ok: basalto.python.nosql-where
    resultados = list(db.productos.find({"$where": "this.stock > 0"}))
    return {"n": len(resultados)}
