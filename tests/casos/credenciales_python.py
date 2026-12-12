import hashlib
import os

import bcrypt
from argon2 import PasswordHasher
from django.contrib.auth.hashers import check_password, make_password
from passlib.context import CryptContext

contexto = CryptContext(schemes=["argon2"])
ITERACIONES = 600_000


def hash_md5(password: str) -> str:
    # ruleid: basalto.python.hash-rapido-de-contrasena
    # ruleid: basalto.python.hash-debil
    return hashlib.md5(password.encode()).hexdigest()


def hash_con_sal(contrasena: str, sal: str) -> str:
    # ruleid: basalto.python.hash-rapido-de-contrasena
    return hashlib.sha256((sal + contrasena).encode("utf-8")).hexdigest()


def hash_incremental(clave: str) -> str:
    # ruleid: basalto.python.hash-debil
    h = hashlib.sha1()
    # ruleid: basalto.python.hash-rapido-de-contrasena
    h.update(clave.encode())
    return h.hexdigest()


def hash_new(usuario) -> str:
    # ruleid: basalto.python.hash-rapido-de-contrasena
    return hashlib.new("sha512", usuario.pwd.encode()).hexdigest()


def pbkdf2_debil(password: str, sal: bytes) -> bytes:
    # ruleid: basalto.python.hash-rapido-de-contrasena
    return hashlib.pbkdf2_hmac("sha256", password.encode(), sal, 1000)


def pbkdf2_debil_con_nombre(password: str, sal: bytes) -> bytes:
    # ruleid: basalto.python.hash-rapido-de-contrasena
    return hashlib.pbkdf2_hmac("sha256", password.encode(), sal, iterations=10_000)


def con_bcrypt(password: str) -> bytes:
    # ok: basalto.python.hash-rapido-de-contrasena
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt())


def con_argon2(password: str) -> str:
    # ok: basalto.python.hash-rapido-de-contrasena
    return PasswordHasher().hash(password)


def con_scrypt(password: str) -> bytes:
    sal = os.urandom(16)
    # ok: basalto.python.hash-rapido-de-contrasena
    return hashlib.scrypt(password.encode(), salt=sal, n=2**14, r=8, p=1)


def con_pbkdf2_fuerte(password: str, sal: bytes) -> bytes:
    # ok: basalto.python.hash-rapido-de-contrasena
    return hashlib.pbkdf2_hmac("sha256", password.encode(), sal, 600_000)


def con_pbkdf2_constante(password: str, sal: bytes) -> bytes:
    # ok: basalto.python.hash-rapido-de-contrasena
    return hashlib.pbkdf2_hmac("sha256", password.encode(), sal, ITERACIONES)


def con_django(password: str, guardado: str) -> bool:
    # ok: basalto.python.hash-rapido-de-contrasena
    nuevo = make_password(password)
    return nuevo != guardado and check_password(password, guardado)


def con_passlib(password: str) -> str:
    # ok: basalto.python.hash-rapido-de-contrasena
    return contexto.hash(password)


def suma_de_archivo(contenido: bytes) -> str:
    # ok: basalto.python.hash-rapido-de-contrasena
    return hashlib.sha256(contenido).hexdigest()


def etag(cuerpo: bytes) -> str:
    # ok: basalto.python.hash-rapido-de-contrasena
    return hashlib.md5(cuerpo, usedforsecurity=False).hexdigest()


def huella_de_token(reset_password_token: str) -> str:
    # ok: basalto.python.hash-rapido-de-contrasena
    return hashlib.sha256(reset_password_token.encode()).hexdigest()
