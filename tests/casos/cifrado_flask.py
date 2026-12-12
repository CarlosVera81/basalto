import base64
import hashlib
import hmac
import os

from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES as TripleDESDecrepito
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives import hmac as chmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import Flask, jsonify, request

app = Flask(__name__)
CLAVE = base64.b64decode(os.environ["CLAVE_DATOS"])
CLAVE_FIRMA = os.environ["CLAVE_FIRMA"].encode()


@app.post("/notas")
def cifrar_nota():
    nota = request.get_json()["texto"].encode()
    relleno = padding.PKCS7(128).padder()
    datos = relleno.update(nota) + relleno.finalize()
    # ruleid: basalto.python.cifrado-debil
    cifrador = Cipher(algorithms.AES(CLAVE), modes.ECB()).encryptor()
    return jsonify(nota=base64.b64encode(cifrador.update(datos) + cifrador.finalize()).decode())


@app.post("/legado")
def cifrar_legado():
    iv = os.urandom(8)
    # ruleid: basalto.python.cifrado-debil
    cifrador = Cipher(algorithms.TripleDES(CLAVE[:24]), modes.CBC(iv)).encryptor()
    return jsonify(dato=cifrador.update(request.get_data()).hex())


@app.post("/legado/flujo")
def cifrar_flujo():
    # ruleid: basalto.python.cifrado-debil
    cifrador = Cipher(algorithms.ARC4(CLAVE), mode=None).encryptor()
    return jsonify(dato=cifrador.update(request.get_data()).hex())


def descifrar_respaldo(datos: bytes, iv: bytes) -> bytes:
    # ruleid: basalto.python.cifrado-debil
    descifrador = Cipher(TripleDESDecrepito(CLAVE[:24]), modes.CBC(iv)).decryptor()
    return descifrador.update(datos) + descifrador.finalize()


@app.post("/notas/v2")
def cifrar_nota_gcm():
    nonce = os.urandom(12)
    # ok: basalto.python.cifrado-debil
    cifrado = AESGCM(CLAVE).encrypt(nonce, request.get_json()["texto"].encode(), None)
    return jsonify(nota=base64.b64encode(nonce + cifrado).decode())


@app.post("/notas/v3")
def cifrar_nota_ctr():
    nonce = os.urandom(16)
    # ok: basalto.python.cifrado-debil
    cifrador = Cipher(algorithms.AES(CLAVE), modes.GCM(nonce)).encryptor()
    return jsonify(nota=cifrador.update(request.get_data()).hex(), tag=cifrador.tag.hex())


@app.get("/archivos/<nombre>/huella")
def huella(nombre):
    with open(os.path.join("/srv/archivos", os.path.basename(nombre)), "rb") as f:
        # ruleid: basalto.python.hash-debil
        return jsonify(md5=hashlib.md5(f.read()).hexdigest())


@app.post("/firmas")
def firmar():
    # ruleid: basalto.python.hash-debil
    resumen = hashes.Hash(hashes.SHA1())
    resumen.update(request.get_data())
    return jsonify(firma=resumen.finalize().hex())


@app.get("/cache/<recurso>")
def etag(recurso):
    # ok: basalto.python.hash-debil
    return jsonify(etag=hashlib.md5(recurso.encode(), usedforsecurity=False).hexdigest())


@app.post("/integridad")
def integridad():
    # ok: basalto.python.hash-debil
    return jsonify(sha256=hashlib.sha256(request.get_data()).hexdigest())


@app.post("/webhook")
def webhook():
    # HMAC-SHA1 (como en TOTP): su seguridad no depende de que SHA-1 resista colisiones.
    # ok: basalto.python.hash-debil
    esperado = hmac.new(CLAVE_FIRMA, request.get_data(), hashlib.sha1).hexdigest()
    if not hmac.compare_digest(esperado, request.headers.get("X-Firma", "")):
        return jsonify(error="firma inválida"), 401
    return jsonify(ok=True)


def firmar_con_hmac(datos: bytes) -> bytes:
    # ok: basalto.python.hash-debil
    firma = chmac.HMAC(CLAVE_FIRMA, hashes.SHA1())
    firma.update(datos)
    return firma.finalize()
