# El objeto de las rutas viene de otro módulo: puede ser de Flask (el texto devuelto es HTML) o
# de FastAPI (es JSON). Solo cuenta si lo devuelto lleva HTML.
from .rutas import router


@router.get("/eco")
async def eco(q: str):
    # ok: basalto.python.xss-respuesta
    return f"Buscaste {q}"


@router.get("/eco-html")
async def eco_html(q: str):
    # ruleid: basalto.python.xss-respuesta
    return f"<p>Buscaste {q}</p>"
