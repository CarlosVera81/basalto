import logging
import traceback

from flask import Flask, abort, jsonify, request
from sqlalchemy.exc import SQLAlchemyError

from .servicios import buscar_cliente, generar_informe, importar_archivo, registrar

app = Flask(__name__)
log = logging.getLogger(__name__)


@app.post("/pedidos")
def crear_pedido():
    try:
        pedido = registrar(request.get_json())
    except Exception:
        # ruleid: basalto.python.traza-en-respuesta
        return jsonify(error="Error interno", traza=traceback.format_exc()), 500
    return jsonify(id=pedido)


@app.get("/informe")
def informe():
    try:
        return generar_informe()
    except Exception:
        detalle = traceback.format_exc()
        # ruleid: basalto.python.traza-en-respuesta
        return {"error": "Error interno", "detalle": detalle}, 500


@app.errorhandler(500)
def error_interno(e):
    # ruleid: basalto.python.excepcion-en-respuesta
    return jsonify(error=str(e.original_exception)), 500


@app.get("/clientes/<int:id>")
def cliente(id):
    try:
        return jsonify(buscar_cliente(id))
    except SQLAlchemyError as e:
        # ruleid: basalto.python.excepcion-en-respuesta
        return {"error": f"No se pudo leer el cliente: {e}"}, 500


@app.post("/importar")
def importar():
    try:
        importar_archivo(request.files["archivo"])
    except Exception as e:
        # ruleid: basalto.python.excepcion-en-respuesta
        abort(500, description=repr(e))
    return "", 204


@app.post("/pedidos-v2")
def crear_pedido_v2():
    try:
        pedido = registrar(request.get_json())
    except Exception as e:
        log.exception("no se pudo registrar el pedido: %s", e)
        # ok: basalto.python.traza-en-respuesta
        return jsonify(error="Error interno", tipo=type(e).__name__), 500
    return jsonify(id=pedido)


@app.post("/edad")
def edad():
    try:
        valor = int(request.form["edad"])
    except ValueError as e:
        # ok: basalto.python.excepcion-en-respuesta
        return jsonify(error=str(e)), 400
    return jsonify(edad=valor)


@app.get("/diagnostico")
def diagnostico():
    try:
        return generar_informe()
    except Exception:
        if app.debug:
            # ok: basalto.python.traza-en-respuesta
            return {"traza": traceback.format_exc()}, 500
        log.error("fallo del informe:\n%s", traceback.format_exc())
        # ok: basalto.python.traza-en-respuesta
        return {"error": "Error interno"}, 500


@app.errorhandler(404)
def no_encontrado(e):
    # ok: basalto.python.excepcion-en-respuesta
    return jsonify(error=str(e)), 404
