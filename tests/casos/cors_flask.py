from flask import Blueprint, Flask, jsonify
from flask_cors import CORS, cross_origin

app = Flask(__name__)
api = Blueprint("api", __name__)
publica = Blueprint("publica", __name__)
socios = Blueprint("socios", __name__)
interna = Blueprint("interna", __name__)

# Por defecto origins="*", y flask-cors responde con el Origin recibido.
# ruleid: basalto.python.cors-flask
CORS(app, supports_credentials=True)

# ruleid: basalto.python.cors-flask
CORS(api, origins="*", supports_credentials=True, methods=["GET", "POST"])

# ruleid: basalto.python.cors-flask
CORS(socios, resources={r"/socios/*": {"origins": [r".*"]}}, supports_credentials=True)

# ok: basalto.python.cors-flask
CORS(interna, origins=["https://panel.ejemplo.com", "https://app.ejemplo.com"], supports_credentials=True)

# ok: basalto.python.cors-flask
CORS(publica, resources={r"/publica/*": {"origins": "https://app.ejemplo.com"}}, supports_credentials=True)

# Un comodín sin credenciales es una API pública: no se marca.
# ok: basalto.python.cors-flask
CORS(publica, origins="*")


@app.get("/perfil")
# ruleid: basalto.python.cors-flask
@cross_origin(supports_credentials=True)
def perfil():
    return jsonify(nombre="Ana")


@app.get("/pedidos")
# ruleid: basalto.python.cors-flask
@cross_origin(origins=["*"], supports_credentials=True)
def pedidos():
    return jsonify(pedidos=[])


@app.get("/catalogo")
# ok: basalto.python.cors-flask
@cross_origin(origins="https://tienda.ejemplo.com", supports_credentials=True)
def catalogo():
    return jsonify(productos=[])


@app.get("/estado")
# ok: basalto.python.cors-flask
@cross_origin()
def estado():
    return jsonify(estado="ok")
