import codecs
import os
import shutil
import uuid
from pathlib import Path

from flask import Flask, abort, jsonify, request, send_file, send_from_directory
from werkzeug.security import safe_join
from werkzeug.utils import secure_filename

app = Flask(__name__)
BASE = "/srv/documentos"
SUBIDAS = Path("/srv/subidas")


@app.route("/descargar")
def descargar():
    nombre = request.args.get("archivo", "")
    # ruleid: basalto.python.ruta-de-la-peticion
    return send_file(os.path.join(BASE, nombre))


@app.route("/leer", methods=["POST"])
def leer():
    datos = request.get_json()
    # ruleid: basalto.python.ruta-de-la-peticion
    with open(f"{BASE}/{datos['ruta']}", encoding="utf-8") as fh:
        contenido = fh.read()
    return jsonify(largo=len(contenido))


@app.route("/archivos/<path:nombre>")
def archivo_de_la_ruta(nombre):
    # ruleid: basalto.python.ruta-de-la-peticion
    return send_file(os.path.join(BASE, nombre))


@app.post("/subir")
def subir():
    archivo = request.files["archivo"]
    # ruleid: basalto.python.ruta-de-la-peticion
    archivo.save(os.path.join(SUBIDAS, archivo.filename))
    return jsonify(ok=True)


@app.post("/borrar")
def borrar():
    # ruleid: basalto.python.ruta-de-la-peticion
    os.remove(os.path.join(BASE, request.form["nombre"]))
    return jsonify(ok=True)


@app.post("/notas")
def guardar_nota():
    ruta = SUBIDAS / request.form["titulo"]
    # ruleid: basalto.python.ruta-de-la-peticion
    ruta.write_text(request.form["texto"], encoding="utf-8")
    return jsonify(ok=True)


@app.route("/carpeta")
def carpeta():
    # ruleid: basalto.python.ruta-de-la-peticion
    return send_from_directory(request.args["carpeta"], "indice.html")


@app.route("/copiar", methods=["POST"])
def copiar():
    destino = os.path.join(BASE, request.values["destino"])
    # ruleid: basalto.python.ruta-de-la-peticion
    shutil.copy("/srv/plantillas/base.txt", destino)
    return jsonify(ok=True)


@app.route("/leer-latin1")
def leer_latin1():
    nombre = request.args.get("archivo", "")
    # ruleid: basalto.python.ruta-de-la-peticion
    with codecs.open(os.path.join(BASE, nombre), encoding="latin-1") as fh:
        return jsonify(texto=fh.read())


@app.route("/por-consulta")
def por_consulta():
    pedido = request.query_string.decode()
    # ruleid: basalto.python.ruta-de-la-peticion
    return send_file(os.path.join(BASE, pedido))


@app.post("/juntar")
def juntar():
    partes = []
    for parte in request.form.getlist("parte"):
        partes.append(parte)
    # ruleid: basalto.python.ruta-de-la-peticion
    return send_file(os.path.join(BASE, *partes))


@app.route("/recortado")
def recortado():
    nombre = request.args.get("archivo", "")
    # ruleid: basalto.python.ruta-de-la-peticion
    return send_file(os.path.join(BASE, nombre[:64]))


@app.route("/seguro/recortado")
def recortado_seguro():
    nombre = request.args.get("archivo", "")
    # ok: basalto.python.ruta-de-la-peticion
    return send_file(os.path.join(BASE, secure_filename(nombre[:64])))


@app.route("/seguro/descargar")
def descargar_seguro():
    nombre = secure_filename(request.args.get("archivo", ""))
    # ok: basalto.python.ruta-de-la-peticion
    return send_file(os.path.join(BASE, nombre))


@app.route("/seguro/basename")
def descargar_basename():
    nombre = os.path.basename(request.args["archivo"])
    # ok: basalto.python.ruta-de-la-peticion
    return send_file(os.path.join(BASE, nombre))


@app.route("/seguro/directorio/<path:nombre>")
def desde_directorio(nombre):
    # ok: basalto.python.ruta-de-la-peticion
    return send_from_directory(BASE, nombre)


@app.route("/seguro/prefijo")
def con_prefijo():
    ruta = os.path.realpath(os.path.join(BASE, request.args["archivo"]))
    if not ruta.startswith(BASE + os.sep):
        abort(404)
    # ok: basalto.python.ruta-de-la-peticion
    return send_file(ruta)


@app.route("/seguro/safe-join")
def con_safe_join():
    ruta = safe_join(BASE, request.args["archivo"])
    if ruta is None:
        abort(404)
    # ok: basalto.python.ruta-de-la-peticion
    return send_file(ruta)


@app.route("/seguro/reasignado/<path:nombre>")
def descargar_reasignado(nombre):
    nombre = secure_filename(nombre)
    # ok: basalto.python.ruta-de-la-peticion
    return send_file(os.path.join(BASE, nombre))


@app.route("/seguro/factura/<int:numero>")
def factura(numero):
    # ok: basalto.python.ruta-de-la-peticion
    return send_file(os.path.join(BASE, f"factura-{numero}.pdf"))


@app.post("/seguro/subir")
def subir_con_nombre_generado():
    archivo = request.files["archivo"]
    # ok: basalto.python.ruta-de-la-peticion
    archivo.save(SUBIDAS / f"{uuid.uuid4().hex}.bin")
    return jsonify(ok=True)


@app.route("/seguro/constante")
def constante():
    # ok: basalto.python.ruta-de-la-peticion
    with open(os.path.join(BASE, "terminos.txt"), encoding="utf-8") as fh:
        return jsonify(texto=fh.read())


@app.route("/seguro/resuelta")
def resuelta():
    ruta = (SUBIDAS / request.args["archivo"]).resolve()
    if not ruta.is_relative_to(SUBIDAS):
        abort(404)
    # ok: basalto.python.ruta-de-la-peticion
    return jsonify(texto=ruta.read_text(encoding="utf-8"))


@app.route("/inseguro/prefijo-sin-resolver")
def prefijo_sin_resolver():
    ruta = os.path.join(BASE, request.args["archivo"])
    if not ruta.startswith(BASE):
        abort(404)
    # ruleid: basalto.python.ruta-de-la-peticion
    return send_file(ruta)
