import requests
from flask import Flask, jsonify
from requests import Session

app = Flask(__name__)
API = "https://api.ejemplo.com/v1/estado"
CA_INTERNO = "/etc/ssl/ca-interno.pem"


@app.route("/estado")
def estado():
    # ruleid: basalto.python.tls-sin-verificar
    r = requests.get(API, timeout=5, verify=False)
    return jsonify(estado=r.status_code)


@app.route("/estado-post")
def estado_post():
    # ruleid: basalto.python.tls-sin-verificar
    r = requests.request("POST", API, json={"ping": 1}, verify=False, timeout=5)
    return jsonify(estado=r.status_code)


@app.route("/con-sesion")
def con_sesion():
    with requests.Session() as sesion:
        # ruleid: basalto.python.tls-sin-verificar
        sesion.verify = False
        r = sesion.get(API, timeout=5)
    return jsonify(estado=r.status_code)


@app.route("/sesion-importada")
def sesion_importada():
    sesion = Session()
    # ruleid: basalto.python.tls-sin-verificar
    r = sesion.post(API, data={"a": 1}, verify=False, timeout=5)
    return jsonify(estado=r.status_code)


class ClienteInterno:
    def __init__(self):
        self.sesion = requests.Session()
        # ruleid: basalto.python.tls-sin-verificar
        self.sesion.verify = False

    def consultar(self):
        # ruleid: basalto.python.tls-sin-verificar
        return self.sesion.put(API, json={}, verify=False, timeout=5)


@app.route("/estado-seguro")
def estado_seguro():
    # ok: basalto.python.tls-sin-verificar
    r = requests.get(API, timeout=5)
    return jsonify(estado=r.status_code)


@app.route("/estado-ca-propio")
def estado_ca_propio():
    # ok: basalto.python.tls-sin-verificar
    r = requests.get(API, timeout=5, verify=CA_INTERNO)
    return jsonify(estado=r.status_code)


@app.route("/estado-explicito")
def estado_explicito():
    with requests.Session() as sesion:
        # ok: basalto.python.tls-sin-verificar
        sesion.verify = CA_INTERNO
        # ok: basalto.python.tls-sin-verificar
        r = sesion.get(API, timeout=5, verify=True)
    return jsonify(estado=r.status_code)


def validar_formulario(formulario):
    # ok: basalto.python.tls-sin-verificar
    formulario.verify = False
    return formulario
