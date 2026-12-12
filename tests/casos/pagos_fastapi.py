import stripe
from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel

from tienda.modelos import obtener_producto

app = FastAPI()
PRECIOS = {"basico": 990, "pro": 2990}
MINIMO = 100
MAXIMO = 1_000_000


class Pago(BaseModel):
    monto: int
    moneda: str = "usd"


class Compra(BaseModel):
    producto_id: int
    plan: str = "basico"


@app.post("/pagar")
async def pagar(pago: Pago):
    # ruleid: basalto.python.monto-de-la-peticion
    intento = stripe.PaymentIntent.create(amount=pago.monto, currency=pago.moneda)
    return {"secreto": intento.client_secret}


@app.post("/cobrar")
async def cobrar(monto: int):
    # ruleid: basalto.python.monto-de-la-peticion
    intento = stripe.PaymentIntent.create(amount=monto, currency="usd")
    return {"secreto": intento.client_secret}


@app.post("/cobrar-json")
async def cobrar_json(request: Request):
    datos = await request.json()
    # ruleid: basalto.python.monto-de-la-peticion
    intento = stripe.PaymentIntent.create(amount=int(datos["amount"]), currency="usd")
    return {"secreto": intento.client_secret}


@app.post("/seguro/comprar")
async def comprar(compra: Compra):
    producto = await obtener_producto(compra.producto_id)
    # ok: basalto.python.monto-de-la-peticion
    intento = stripe.PaymentIntent.create(amount=producto.precio_centavos, currency="usd")
    return {"secreto": intento.client_secret}


@app.post("/seguro/plan")
async def plan(compra: Compra):
    # ok: basalto.python.monto-de-la-peticion
    intento = stripe.PaymentIntent.create(amount=PRECIOS[compra.plan], currency="usd")
    return {"secreto": intento.client_secret}


@app.post("/seguro/donar")
async def donar(pago: Pago):
    if pago.monto < MINIMO or pago.monto > MAXIMO:
        raise HTTPException(status_code=400)
    # ok: basalto.python.monto-de-la-peticion
    intento = stripe.PaymentIntent.create(amount=pago.monto, currency="usd")
    return {"secreto": intento.client_secret}
