import json

import stripe
from django.http import JsonResponse
from django.shortcuts import get_object_or_404

from tienda.models import Producto


def pagar(request):
    # ruleid: basalto.python.monto-de-la-peticion
    intento = stripe.PaymentIntent.create(amount=int(request.POST["amount"]), currency="usd")
    return JsonResponse({"secreto": intento.client_secret})


def cobrar_json(request):
    datos = json.loads(request.body)
    # ruleid: basalto.python.monto-de-la-peticion
    cargo = stripe.Charge.create(amount=datos["total"], currency="usd", source=datos["fuente"])
    return JsonResponse({"id": cargo.id})


def pagar_ruta(request, monto):
    # ruleid: basalto.python.monto-de-la-peticion
    intento = stripe.PaymentIntent.create(amount=int(monto), currency="usd")
    return JsonResponse({"secreto": intento.client_secret})


def comprar(request):
    producto = Producto.objects.get(pk=request.POST["producto"])
    # ok: basalto.python.monto-de-la-peticion
    intento = stripe.PaymentIntent.create(amount=producto.precio_centavos, currency="usd")
    return JsonResponse({"secreto": intento.client_secret})


def comprar_404(request, producto_id):
    producto = get_object_or_404(Producto, pk=producto_id)
    # ok: basalto.python.monto-de-la-peticion
    intento = stripe.PaymentIntent.create(amount=producto.precio_centavos, currency="usd")
    return JsonResponse({"secreto": intento.client_secret})
