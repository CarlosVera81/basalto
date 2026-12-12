import json

from bson.code import Code
from django.http import JsonResponse
from pymongo import MongoClient

db = MongoClient("mongodb://localhost:27017").tienda


def login(request):
    datos = json.loads(request.body)
    # ruleid: basalto.python.nosql-filtro-de-peticion
    usuario = db.usuarios.find_one({"email": datos["email"], "clave": datos["clave"]})
    # ok: basalto.python.nosql-filtro-de-peticion
    otro = db.usuarios.find_one({"email": str(datos["email"]), "clave": str(datos["clave"])})
    # ruleid: basalto.python.nosql-filtro-de-peticion
    db.sesiones.delete_many(datos["filtro"])
    return JsonResponse({"ok": usuario is not None or otro is not None})


def buscar(request):
    campo = request.GET.get("campo", "nombre")
    # ruleid: basalto.python.nosql-where
    productos = list(db.productos.find({"$where": "this." + campo + " != null"}))
    # ok: basalto.python.nosql-where
    productos = list(db.productos.find({"$where": Code("this.stock > 0")}))
    # ok: basalto.python.nosql-filtro-de-peticion
    productos = list(db.productos.find({"nombre": request.GET.get("nombre", "")}))
    return JsonResponse({"n": len(productos)})
