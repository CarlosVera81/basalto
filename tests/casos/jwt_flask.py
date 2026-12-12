import os

import jwt
from flask import Flask, abort, jsonify, request

app = Flask(__name__)
CLAVE = os.environ["JWT_CLAVE"]


def token_de_la_cabecera():
    cabecera = request.headers.get("Authorization", "")
    if not cabecera.startswith("Bearer "):
        abort(401)
    return cabecera.removeprefix("Bearer ")


@app.route("/perfil")
def perfil():
    token = token_de_la_cabecera()
    # ruleid: basalto.python.jwt-sin-verificar
    datos = jwt.decode(token, options={"verify_signature": False})
    return jsonify(usuario=datos["sub"])


@app.route("/perfil-opciones")
def perfil_opciones():
    token = token_de_la_cabecera()
    # ruleid: basalto.python.jwt-sin-verificar
    opciones = {"verify_signature": False, "verify_exp": True}
    datos = jwt.decode(token, CLAVE, algorithms=["HS256"], options=opciones)
    return jsonify(usuario=datos["sub"])


@app.route("/perfil-none")
def perfil_none():
    token = token_de_la_cabecera()
    # ruleid: basalto.python.jwt-sin-verificar
    datos = jwt.decode(token, CLAVE, algorithms=["HS256", "none"])
    return jsonify(usuario=datos["sub"])


@app.route("/perfil-seguro")
def perfil_seguro():
    token = token_de_la_cabecera()
    try:
        # ok: basalto.python.jwt-sin-verificar
        datos = jwt.decode(token, CLAVE, algorithms=["HS256"])
    except jwt.InvalidTokenError:
        abort(401)
    return jsonify(usuario=datos["sub"])


@app.route("/perfil-requisitos")
def perfil_requisitos():
    token = token_de_la_cabecera()
    try:
        # ok: basalto.python.jwt-sin-verificar
        datos = jwt.decode(token, CLAVE, algorithms=["HS256"], options={"require": ["exp", "sub"]})
    except jwt.InvalidTokenError:
        abort(401)
    return jsonify(usuario=datos["sub"])
