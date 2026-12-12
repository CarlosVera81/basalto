import os

from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt

app = FastAPI()
esquema = OAuth2PasswordBearer(tokenUrl="token")
CLAVE = os.environ["JWT_CLAVE"]
CLAVES_POR_KID = {"k1": os.environ.get("JWT_CLAVE_K1", "")}


def usuario_sin_verificar(token: str = Depends(esquema)) -> str:
    # ruleid: basalto.python.jwt-sin-verificar
    datos = jwt.decode(token, CLAVE, algorithms=["HS256"], options={"verify_signature": False})
    return datos["sub"]


def usuario_actual(token: str = Depends(esquema)) -> str:
    try:
        # ok: basalto.python.jwt-sin-verificar
        datos = jwt.decode(token, CLAVE, algorithms=["HS256"])
    except JWTError as e:
        raise HTTPException(status_code=401, detail="Token inválido") from e
    return datos["sub"]


def usuario_por_kid(token: str = Depends(esquema)) -> str:
    # ok: basalto.python.jwt-sin-verificar
    kid = jwt.get_unverified_header(token).get("kid")
    clave = CLAVES_POR_KID.get(kid)
    if not clave:
        raise HTTPException(status_code=401, detail="Token inválido")
    try:
        # ok: basalto.python.jwt-sin-verificar
        datos = jwt.decode(token, clave, algorithms=["HS256"])
    except JWTError as e:
        raise HTTPException(status_code=401, detail="Token inválido") from e
    return datos["sub"]


@app.get("/pedidos")
def pedidos(usuario: str = Depends(usuario_sin_verificar)):
    return {"usuario": usuario, "pedidos": []}


@app.get("/pedidos-seguros")
def pedidos_seguros(usuario: str = Depends(usuario_actual)):
    return {"usuario": usuario, "pedidos": []}


@app.post("/token-sin-firma")
def token_sin_firma():
    # ruleid: basalto.python.jwt-sin-verificar
    return {"token": jwt.encode({"sub": "invitado"}, "", algorithm="none")}


@app.post("/token")
def token():
    # ok: basalto.python.jwt-sin-verificar
    return {"token": jwt.encode({"sub": "ana"}, CLAVE, algorithm="HS256")}
