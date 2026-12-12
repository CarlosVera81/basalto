import html

import bleach
from flask import Flask, jsonify, make_response, render_template, request
from markupsafe import Markup, escape

app = Flask(__name__)


@app.route("/saludo")
def saludo():
    nombre = request.args.get("nombre", "")
    # ruleid: basalto.python.xss-respuesta
    return f"<h1>Hola {nombre}</h1>"


@app.route("/perfil/<usuario>")
def perfil(usuario):
    # ruleid: basalto.python.xss-respuesta
    return "<p>Perfil de " + usuario.strip() + "</p>", 200


@app.post("/comentarios")
def comentarios():
    texto = request.form["texto"]
    pagina = "<ul>"
    pagina += "<li>%s</li>" % texto
    pagina += "</ul>"
    # ruleid: basalto.python.xss-respuesta
    return pagina


@app.route("/navegador")
def navegador():
    agente = request.headers.get("User-Agent", "")
    # ruleid: basalto.python.xss-respuesta
    respuesta = make_response("<p>Tu navegador: {}</p>".format(agente))
    respuesta.headers["Cache-Control"] = "no-store"
    return respuesta


@app.route("/eco", methods=["POST"])
def eco():
    datos = request.get_json()
    # ruleid: basalto.python.xss-respuesta
    return make_response(datos["mensaje"])


@app.route("/firma", methods=["POST"])
def firma():
    # ruleid: basalto.python.xss-respuesta
    firma = Markup(request.form["firma"])
    return render_template("perfil.html", firma=firma)


@app.route("/aviso")
def aviso():
    mensaje = request.args.get("m", "")
    # ruleid: basalto.python.html-seguro-armado
    destacado = Markup(f"<strong>{mensaje}</strong>")
    return render_template("aviso.html", aviso=destacado)


@app.route("/pie")
def pie():
    # ruleid: basalto.python.html-seguro-armado
    return render_template("pie.html", pie=Markup("<small>" + version_actual() + "</small>"))


@app.route("/hola")
def hola():
    nombre = request.args.get("nombre", "")
    # ruleid: basalto.python.xss-respuesta
    return f"Hola, {nombre}"


@app.get("/repetir")
def repetir():
    # ruleid: basalto.python.xss-respuesta
    return request.args.get("texto", "")


def crear_app():
    aplicacion = Flask(__name__)

    @aplicacion.post("/firmar")
    def firmar():
        autor = request.form.get("autor", "")
        # ruleid: basalto.python.xss-respuesta
        return "Firmado por " + autor

    return aplicacion


@app.errorhandler(404)
def no_encontrado(error):
    # ruleid: basalto.python.xss-respuesta
    return "No existe la página " + request.path, 404


@app.route("/acerca")
def acerca():
    # ok: basalto.python.xss-respuesta
    return f"Estás en {request.path}"


@app.route("/filtros")
def filtros():
    # ruleid: basalto.python.xss-respuesta
    return f"Filtros: {request.query_string.decode()}"


@app.route("/etiquetas")
def etiquetas():
    elegidas = []
    for etiqueta in request.args.getlist("etiqueta"):
        elegidas.append(etiqueta.strip())
    # ruleid: basalto.python.xss-respuesta
    return "Etiquetas: " + ", ".join(elegidas)


@app.route("/titulo")
def titulo():
    texto = request.args.get("t", "")
    # ruleid: basalto.python.xss-respuesta
    return f"<h2>{texto[:40]}</h2>"


@app.route("/titulo-seguro")
def titulo_seguro():
    texto = request.args.get("t", "")
    # ok: basalto.python.xss-respuesta
    return f"<h2>{escape(texto[:40])}</h2>"


@app.route("/etiquetas-seguras")
def etiquetas_seguras():
    elegidas = []
    for etiqueta in request.args.getlist("etiqueta"):
        elegidas.append(html.escape(etiqueta))
    # ok: basalto.python.xss-respuesta
    return "Etiquetas: " + ", ".join(elegidas)


@app.route("/hola-seguro")
def hola_seguro():
    nombre = request.args.get("nombre", "")
    # ok: basalto.python.xss-respuesta
    return f"Hola, {escape(nombre)}"


@app.route("/saludo-seguro")
def saludo_seguro():
    nombre = request.args.get("nombre", "")
    # ok: basalto.python.xss-respuesta
    return f"<h1>Hola {escape(nombre)}</h1>"


@app.route("/saludo-html")
def saludo_html():
    nombre = request.args.get("nombre", "")
    # ok: basalto.python.xss-respuesta
    return "<h1>Hola " + html.escape(nombre) + "</h1>"


@app.route("/plantilla")
def plantilla():
    nombre = request.args.get("nombre", "")
    # ok: basalto.python.xss-respuesta
    return render_template("saludo.html", nombre=nombre)


@app.route("/total")
def total():
    cantidad = contar_pedidos()
    # ok: basalto.python.xss-respuesta
    return f"<p>Pedidos: {cantidad}</p>"


@app.route("/bio", methods=["POST"])
def bio():
    # ok: basalto.python.xss-respuesta
    return make_response(bleach.clean(request.form["bio"]))


@app.route("/api/buscar")
def api_buscar():
    q = request.args.get("q", "")
    # ok: basalto.python.xss-respuesta
    return {"q": q, "ayuda": "<b>usa comillas</b>"}


@app.route("/api/eco")
def api_eco():
    q = request.args.get("q", "")
    # ok: basalto.python.xss-respuesta
    return jsonify(q=q)


@app.route("/pedido/<int:numero>")
def pedido(numero):
    # ok: basalto.python.xss-respuesta
    return f"<p>Pedido {numero}</p>"


@app.route("/pagina")
def pagina():
    numero = request.args.get("n", 1, type=int)
    q = request.args.get("q", "")
    # ok: basalto.python.xss-respuesta
    return f"<p>Página {numero}, {len(q)} letras</p>"


@app.route("/aviso-seguro")
def aviso_seguro():
    mensaje = request.args.get("m", "")
    # ok: basalto.python.html-seguro-armado
    destacado = Markup("<strong>{}</strong>").format(mensaje)
    # ok: basalto.python.xss-respuesta
    return render_template("aviso.html", aviso=destacado, salto=Markup("<br>"))


def contar_pedidos() -> int:
    return 3


def version_actual() -> str:
    return "1.0"
