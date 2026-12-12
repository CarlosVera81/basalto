import os

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.cors import CORSMiddleware as CORSMiddlewareStarlette
from starlette.responses import JSONResponse
from starlette.routing import Route

app = FastAPI()
admin = FastAPI()
publica = FastAPI()
socios = FastAPI()

# ruleid: basalto.python.cors-starlette
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ruleid: basalto.python.cors-starlette
admin.add_middleware(CORSMiddleware, allow_origin_regex=r"https://.*", allow_credentials=True)

# ok: basalto.python.cors-starlette
socios.add_middleware(CORSMiddleware, allow_origin_regex=r"https://[a-z]+\.ejemplo\.com", allow_credentials=True)

# Comodín sin credenciales: una API pública.
# ok: basalto.python.cors-starlette
publica.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["GET"])

ORIGENES = os.environ.get("ORIGENES", "https://app.ejemplo.com").split(",")


@app.get("/perfil")
async def perfil():
    return {"nombre": "Ana"}


async def inicio(request):
    return JSONResponse({"estado": "ok"})


aplicacion = Starlette(
    routes=[Route("/", inicio)],
    middleware=[
        # ruleid: basalto.python.cors-starlette
        Middleware(CORSMiddlewareStarlette, allow_origins=("*",), allow_credentials=True),
    ],
)

segura = Starlette(
    routes=[Route("/", inicio)],
    middleware=[
        # ok: basalto.python.cors-starlette
        Middleware(CORSMiddlewareStarlette, allow_origins=ORIGENES, allow_credentials=True),
    ],
)
