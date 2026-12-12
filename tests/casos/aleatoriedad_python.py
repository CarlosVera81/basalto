import random
import secrets
import string
import uuid
from dataclasses import dataclass
from random import choices

from flask import session

ALFABETO = string.ascii_letters + string.digits
GENERADOR = random.Random()


@dataclass
class Usuario:
    correo: str
    reset_token: str = ""


def crear_token_de_sesion() -> str:
    # ruleid: basalto.python.aleatoriedad-insegura
    token = "".join(random.choice(ALFABETO) for _ in range(32))
    return token


def generar_otp() -> str:
    # ruleid: basalto.python.aleatoriedad-insegura
    codigo = str(random.randint(100000, 999999))
    return codigo


def generate_api_key() -> str:
    # ruleid: basalto.python.aleatoriedad-insegura
    return "".join(choices(ALFABETO, k=40))


def restablecer(usuario: Usuario) -> None:
    # ruleid: basalto.python.aleatoriedad-insegura
    usuario.reset_token = "%032x" % random.getrandbits(128)


def respuesta_de_ingreso() -> dict:
    # ruleid: basalto.python.aleatoriedad-insegura
    return {"usuario": "ana", "csrf_token": str(random.random())}


def nuevo_usuario(correo: str) -> Usuario:
    # ruleid: basalto.python.aleatoriedad-insegura
    return Usuario(correo=correo, reset_token=uuid.uuid1().hex)


def armar_pin() -> str:
    pin = ""
    for _ in range(4):
        # ruleid: basalto.python.aleatoriedad-insegura
        pin += str(random.randrange(10))
    return pin


def crear_nonce() -> str:
    # ruleid: basalto.python.aleatoriedad-insegura
    nonce = f"{random.uniform(0, 1):.12f}"[2:]
    return nonce


def codigo_de_restablecimiento() -> str:
    # ruleid: basalto.python.aleatoriedad-insegura
    reset_code = str(random.random())[2:10]
    return reset_code


def valor_de_muestra() -> str:
    # ok: basalto.python.aleatoriedad-insegura
    valor = str(random.random())[2:]
    return valor


def crear_salt() -> str:
    # ruleid: basalto.python.aleatoriedad-insegura
    salt = "%016x" % GENERADOR.getrandbits(64)
    return salt


def iniciar_oauth() -> str:
    estado = "".join(random.choices(ALFABETO, k=24))
    # ruleid: basalto.python.aleatoriedad-insegura
    session["oauth_state"] = estado
    return estado


def enviar_verificacion(request) -> None:
    numero = random.randint(1000, 9999)
    # ruleid: basalto.python.aleatoriedad-insegura
    request.session["verificacion"] = numero


def iniciar_oauth_seguro() -> str:
    estado = secrets.token_urlsafe(24)
    # ok: basalto.python.aleatoriedad-insegura
    session["oauth_state"] = estado
    return estado


def recordar_tema(request) -> None:
    # ok: basalto.python.aleatoriedad-insegura
    request.session["tema"] = "oscuro"


def crear_salt_seguro() -> str:
    # ok: basalto.python.aleatoriedad-insegura
    salt = "%016x" % random.SystemRandom().getrandbits(64)
    return salt


def crear_token_seguro() -> str:
    # ok: basalto.python.aleatoriedad-insegura
    token = secrets.token_urlsafe(32)
    return token


def generar_otp_seguro() -> str:
    # ok: basalto.python.aleatoriedad-insegura
    codigo = f"{secrets.randbelow(10**6):06d}"
    return codigo


def elegir_preguntas(preguntas: list[str]) -> list[str]:
    # ok: basalto.python.aleatoriedad-insegura
    seleccion = random.sample(preguntas, 5)
    random.shuffle(seleccion)
    return seleccion


def esperar_con_jitter(intento: int) -> float:
    # ok: basalto.python.aleatoriedad-insegura
    retry_delay = 2**intento + random.uniform(0, 1)
    return retry_delay


def largo_del_token() -> int:
    # ok: basalto.python.aleatoriedad-insegura
    token_length = random.randint(16, 32)
    return token_length


def muestra_de_claves(mapa: dict) -> str:
    # ok: basalto.python.aleatoriedad-insegura
    key = random.choice(list(mapa))
    return key


def simular_respuesta() -> int:
    # ok: basalto.python.aleatoriedad-insegura
    status_code = random.choice([200, 500])
    return status_code


def id_de_pedido() -> str:
    # ok: basalto.python.aleatoriedad-insegura
    session_id = uuid.uuid4().hex
    return session_id
