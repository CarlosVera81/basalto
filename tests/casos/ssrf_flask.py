import urllib.request
from urllib.parse import urlparse

import httpx
import requests
import urllib3
from flask import Flask, abort, current_app, jsonify, request

app = Flask(__name__)
API_BASE = "https://api.ejemplo.com"
HOSTS_PERMITIDOS = {"api.ejemplo.com", "cdn.ejemplo.com"}


@app.route("/vista-previa")
def vista_previa():
    # ruleid: basalto.python.ssrf
    r = requests.get(request.args["url"], timeout=5)
    return jsonify(estado=r.status_code)


@app.post("/webhook/probar")
def probar_webhook():
    datos = request.get_json()
    # ruleid: basalto.python.ssrf
    httpx.post(datos["webhook"], json={"evento": "prueba"}, timeout=5)
    return jsonify(ok=True)


@app.post("/importar")
def importar():
    url = request.form["url"]
    # ruleid: basalto.python.ssrf
    with urllib.request.urlopen(url, timeout=5) as r:
        return jsonify(largo=len(r.read()))


@app.route("/sesion")
def con_sesion():
    destino = request.args.get("destino", "")
    with requests.Session() as sesion:
        # ruleid: basalto.python.ssrf
        r = sesion.get(destino, timeout=5)
    return jsonify(estado=r.status_code)


@app.route("/estado/<dominio>")
def estado(dominio):
    # ruleid: basalto.python.ssrf
    r = requests.request("GET", url=f"https://{dominio}/salud", timeout=5)
    return jsonify(estado=r.status_code)


@app.route("/pool")
def con_pool():
    pool = urllib3.PoolManager()
    # ruleid: basalto.python.ssrf
    r = pool.request("GET", request.args["url"])
    return jsonify(estado=r.status)


@app.route("/seguro/usuario")
def usuario():
    # ok: basalto.python.ssrf
    r = requests.get(f"https://api.ejemplo.com/usuarios/{request.args['id']}", timeout=5)
    return jsonify(estado=r.status_code)


@app.route("/seguro/item")
def item():
    # ok: basalto.python.ssrf
    r = requests.get(f"{API_BASE}/items/{request.args['id']}", timeout=5)
    return jsonify(estado=r.status_code)


@app.route("/seguro/lista-permitida")
def lista_permitida():
    url = request.args["url"]
    if urlparse(url).hostname not in HOSTS_PERMITIDOS:
        abort(400)
    # ok: basalto.python.ssrf
    r = requests.get(url, timeout=5, allow_redirects=False)
    return jsonify(estado=r.status_code)


@app.route("/seguro/lista-permitida-partes")
def lista_permitida_partes():
    url = request.args["url"]
    partes = urlparse(url)
    if partes.scheme != "https" or partes.hostname not in HOSTS_PERMITIDOS:
        abort(400)
    # ok: basalto.python.ssrf
    r = httpx.get(url, timeout=5)
    return jsonify(estado=r.status_code)


@app.route("/seguro/configuracion")
def configuracion():
    # ok: basalto.python.ssrf
    r = requests.get(current_app.config["SERVICIO_URL"], timeout=5)
    return jsonify(estado=r.status_code)
