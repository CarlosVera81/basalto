from dataclasses import dataclass
from decimal import Decimal


@dataclass
class Pedido:
    total: object = None


def leer_precio(texto: str):
    # ruleid: basalto.python.monto-en-coma-flotante
    precio = float(texto)
    return precio


def sumar_lineas(lineas: list[dict]):
    total = Decimal("0")
    for linea in lineas:
        # ruleid: basalto.python.monto-en-coma-flotante
        total += float(linea["monto"])
    return total


def cerrar(pedido: Pedido, datos: dict) -> None:
    # ruleid: basalto.python.monto-en-coma-flotante
    pedido.total = float(datos["total"]) * 1.19


def respuesta(valor: str) -> dict:
    # ruleid: basalto.python.monto-en-coma-flotante
    return {"amount": float(valor), "moneda": "CLP"}


def nuevo_pedido(valor: str) -> Pedido:
    neto = float(valor)
    # ruleid: basalto.python.monto-en-coma-flotante
    return Pedido(total=neto * 1.19)


def leer_precio_decimal(texto: str) -> Decimal:
    # ok: basalto.python.monto-en-coma-flotante
    precio = Decimal(texto)
    return precio


def a_centavos(texto: str) -> int:
    # ok: basalto.python.monto-en-coma-flotante
    amount_cents = round(float(texto) * 100)
    return amount_cents


def medir(segundos: str, perdida: str) -> tuple[float, float]:
    # ok: basalto.python.monto-en-coma-flotante
    total_time = float(segundos)
    # ok: basalto.python.monto-en-coma-flotante
    total_loss = float(perdida)
    return total_time, total_loss


def minimo(precios: list[Decimal]) -> object:
    # ok: basalto.python.monto-en-coma-flotante
    precio_minimo = float("inf")
    for p in precios:
        precio_minimo = min(precio_minimo, p)
    return precio_minimo


def pesar(texto: str) -> float:
    # ok: basalto.python.monto-en-coma-flotante
    peso = float(texto)
    return peso
