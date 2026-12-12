import base64
import os

from Crypto.Cipher import AES, ARC4, DES, DES3, Blowfish
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad
from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI()
CLAVE = base64.b64decode(os.environ["CLAVE_DATOS"])


class Mensaje(BaseModel):
    texto: str


@app.post("/mensajes")
async def cifrar(mensaje: Mensaje):
    # ruleid: basalto.python.cifrado-debil-pycryptodome
    cifrador = AES.new(CLAVE, AES.MODE_ECB)
    return {"dato": cifrador.encrypt(pad(mensaje.texto.encode(), 16)).hex()}


@app.post("/mensajes/des")
async def cifrar_des(mensaje: Mensaje):
    # ruleid: basalto.python.cifrado-debil-pycryptodome
    cifrador = DES.new(CLAVE[:8], DES.MODE_CBC)
    return {"iv": cifrador.iv.hex(), "dato": cifrador.encrypt(pad(mensaje.texto.encode(), 8)).hex()}


@app.post("/mensajes/3des")
async def cifrar_3des(mensaje: Mensaje):
    modo = DES3.MODE_CFB
    # ruleid: basalto.python.cifrado-debil-pycryptodome
    cifrador = DES3.new(CLAVE[:24], modo)
    return {"iv": cifrador.iv.hex(), "dato": cifrador.encrypt(mensaje.texto.encode()).hex()}


def cifrar_flujo(datos: bytes) -> bytes:
    # ruleid: basalto.python.cifrado-debil-pycryptodome
    return ARC4.new(CLAVE).encrypt(datos)


def cifrar_bloques(datos: bytes) -> bytes:
    # ruleid: basalto.python.cifrado-debil-pycryptodome
    return Blowfish.new(CLAVE[:16], Blowfish.MODE_CBC).encrypt(pad(datos, 8))


def modo_por_defecto(datos: bytes) -> bytes:
    # PyCrypto: sin modo, AES.new cifra en ECB.
    # ruleid: basalto.python.cifrado-debil-pycryptodome
    return AES.new(CLAVE).encrypt(pad(datos, 16))


def modo_elegido() -> int:
    # ruleid: basalto.python.cifrado-debil-pycryptodome
    return AES.MODE_ECB


@app.post("/mensajes/v2")
async def cifrar_gcm(mensaje: Mensaje):
    # ok: basalto.python.cifrado-debil-pycryptodome
    cifrador = AES.new(CLAVE, AES.MODE_GCM)
    dato, tag = cifrador.encrypt_and_digest(mensaje.texto.encode())
    return {"nonce": cifrador.nonce.hex(), "dato": dato.hex(), "tag": tag.hex()}


@app.post("/mensajes/v3")
async def cifrar_ctr(mensaje: Mensaje):
    nonce = get_random_bytes(8)
    # ok: basalto.python.cifrado-debil-pycryptodome
    cifrador = AES.new(CLAVE, AES.MODE_CTR, nonce=nonce)
    return {"nonce": nonce.hex(), "dato": cifrador.encrypt(mensaje.texto.encode()).hex()}
