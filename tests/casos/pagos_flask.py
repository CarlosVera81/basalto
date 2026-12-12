import stripe
from flask import Flask, abort, jsonify, request

from tienda.modelos import Producto, calcular_total

app = Flask(__name__)
PRECIOS = {"basico": 990, "pro": 2990}
PRECIOS_STRIPE = {"basico": "price_basico", "pro": "price_pro"}
EXITO = "https://tienda.ejemplo.com/exito"
CANCELADO = "https://tienda.ejemplo.com/cancelado"


@app.post("/pagar")
def pagar():
    # ruleid: basalto.python.monto-de-la-peticion
    intento = stripe.PaymentIntent.create(amount=request.json["amount"], currency="usd")
    return jsonify(secreto=intento.client_secret)


@app.post("/checkout")
def checkout():
    sesion = stripe.checkout.Session.create(
        line_items=[{
            "price_data": {
                "currency": "usd",
                # ruleid: basalto.python.monto-de-la-peticion
                "unit_amount": int(request.form["precio"]),
                "product_data": {"name": request.form["nombre"]},
            },
            "quantity": 1,
        }],
        mode="payment",
        success_url=EXITO,
        cancel_url=CANCELADO,
    )
    return jsonify(url=sesion.url)


@app.post("/pagar-total")
def pagar_total():
    datos = request.get_json()
    monto = int(datos["total"])
    # ruleid: basalto.python.monto-de-la-peticion
    return jsonify(secreto=stripe.PaymentIntent.create(amount=monto, currency="usd").client_secret)


@app.post("/donar/<int:centavos>")
def donar(centavos):
    # ruleid: basalto.python.monto-de-la-peticion
    intento = stripe.PaymentIntent.create(amount=centavos, currency="usd")
    return jsonify(secreto=intento.client_secret)


@app.post("/carrito")
def carrito():
    items = [{
        # ruleid: basalto.python.monto-de-la-peticion
        "price_data": {"currency": "usd", "unit_amount": item["precio"]},
        "quantity": item["cantidad"],
    } for item in request.json["items"]]
    sesion = stripe.checkout.Session.create(line_items=items, mode="payment",
                                            success_url=EXITO, cancel_url=CANCELADO)
    return jsonify(url=sesion.url)


@app.post("/seguro/comprar")
def comprar():
    producto = Producto.query.get_or_404(request.json["producto_id"])
    # ok: basalto.python.monto-de-la-peticion
    intento = stripe.PaymentIntent.create(amount=producto.precio_centavos, currency="usd")
    return jsonify(secreto=intento.client_secret)


@app.post("/seguro/plan")
def plan():
    # ok: basalto.python.monto-de-la-peticion
    intento = stripe.PaymentIntent.create(amount=PRECIOS[request.json["plan"]], currency="usd")
    return jsonify(secreto=intento.client_secret)


@app.post("/seguro/carrito")
def carrito_seguro():
    total = calcular_total(request.json["items"])
    # ok: basalto.python.monto-de-la-peticion
    intento = stripe.PaymentIntent.create(amount=total, currency="usd")
    return jsonify(secreto=intento.client_secret)


@app.post("/seguro/donar")
def donar_acotado():
    monto = int(request.json["monto"])
    if not 100 <= monto <= 1_000_000:
        abort(400)
    # ok: basalto.python.monto-de-la-peticion
    intento = stripe.PaymentIntent.create(amount=monto, currency="usd")
    return jsonify(secreto=intento.client_secret)


@app.post("/seguro/suscripcion")
def suscripcion():
    sesion = stripe.checkout.Session.create(
        # ok: basalto.python.monto-de-la-peticion
        line_items=[{"price": PRECIOS_STRIPE[request.json["plan"]], "quantity": 1}],
        mode="subscription",
        success_url=EXITO,
        cancel_url=CANCELADO,
    )
    return jsonify(url=sesion.url)
