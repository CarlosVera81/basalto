import hashlib
import os

from Cryptodome.Cipher import AES, DES3, ChaCha20_Poly1305
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from django.http import JsonResponse
from django.views import View
from django.views.decorators.http import require_POST

CLAVE = bytes.fromhex(os.environ["CLAVE_DATOS"])


@require_POST
def guardar_documento(request):
    contenido = request.FILES["documento"].read()
    # ruleid: basalto.python.hash-debil
    huella = hashlib.sha1(contenido).hexdigest()
    return JsonResponse({"huella": huella})


@require_POST
def firmar_lote(request):
    # ruleid: basalto.python.hash-debil
    resumen = hashlib.new("md5")
    resumen.update(request.body)
    return JsonResponse({"resumen": resumen.hexdigest()})


def verificar_clave_publica(clave_publica, firma: bytes, datos: bytes) -> None:
    clave_publica.verify(
        firma, datos,
        # ruleid: basalto.python.hash-debil
        padding.PKCS1v15(), hashes.MD5())


class Exportar(View):
    def post(self, request):
        # ruleid: basalto.python.cifrado-debil-pycryptodome
        cifrador = DES3.new(CLAVE[:24], DES3.MODE_EAX)
        dato, tag = cifrador.encrypt_and_digest(request.body)
        return JsonResponse({"dato": dato.hex(), "tag": tag.hex()})


class ExportarSeguro(View):
    def post(self, request):
        # ok: basalto.python.cifrado-debil-pycryptodome
        cifrador = ChaCha20_Poly1305.new(key=CLAVE[:32])
        dato, tag = cifrador.encrypt_and_digest(request.body)
        return JsonResponse({"nonce": cifrador.nonce.hex(), "dato": dato.hex(), "tag": tag.hex()})


def cifrar_respaldo(datos: bytes) -> bytes:
    # ruleid: basalto.python.cifrado-debil-pycryptodome
    return AES.new(CLAVE[:32], AES.MODE_ECB).encrypt(datos)


def huella_de_descarga(datos: bytes) -> str:
    # ok: basalto.python.hash-debil
    return hashlib.new("sha1", datos, usedforsecurity=False).hexdigest()


def huella_segura(datos: bytes) -> str:
    # ok: basalto.python.hash-debil
    return hashlib.new("sha256", datos).hexdigest()
