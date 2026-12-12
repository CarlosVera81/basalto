"""Excepciones del gate (ADR-0015): `.basalto/excepciones.yaml`, versionado, que crea el humano.

Una excepción cubre un hallazgo por su huella y su regla (punto 1), no vence (punto 2) y el gate la
lee del árbol que se commitea (punto 4). El archivo se carga con el YAML estricto del perfil: una
clave repetida, un alias o un campo desconocido lo invalidan, y un archivo inválido en lo que se
analiza hace fallar el gate cerrado.
"""

import datetime as dt
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

import yaml

from basalto import git as g
from basalto.carga import DocumentoInvalido, cargar_yaml

RUTA = ".basalto/excepciones.yaml"
VERSION = 1
TOPE_BYTES = 256 * 1024
LARGO_DE_HUELLA = 24
_HUELLA = re.compile(r"[0-9a-f]{24}")
_CWE = re.compile(r"CWE-[1-9][0-9]{0,5}")
# Campo → largo máximo; todos son una línea de texto salvo `creada`.
_TEXTOS = {"huella": LARGO_DE_HUELLA, "regla": 200, "cwe": 20, "donde": 500, "autor": 200,
           "justificacion": 1000}
CAMPOS = (*_TEXTOS, "creada")
CABECERA = (
    "# Excepciones del gate de basalto (ADR-0015). Cada una cubre un hallazgo por su huella y su\n"
    "# regla, y vale hasta que se borra su entrada. Las crea el humano con\n"
    "# `basalto excepcion agregar <id>`; el agente no las crea ni las edita.\n")


class ExcepcionesInvalidas(ValueError):
    def __init__(self, errores: list[str]):
        super().__init__("; ".join(errores))
        self.errores = errores


class _Hallazgo(Protocol):
    huella: str
    regla: str


@dataclass(frozen=True)
class Excepcion:
    huella: str
    regla: str
    cwe: str
    donde: str
    autor: str
    justificacion: str
    creada: dt.date

    def cubre(self, hallazgo: _Hallazgo) -> bool:
        return hallazgo.huella == self.huella and hallazgo.regla == self.regla

    def como_dict(self) -> dict:
        return {"huella": self.huella, "regla": self.regla, "cwe": self.cwe, "donde": self.donde,
                "autor": self.autor, "justificacion": self.justificacion,
                "creada": self.creada.isoformat()}


def _texto(valor, campo: str, donde: str, errores: list[str]) -> str | None:
    if not isinstance(valor, str) or not valor.strip():
        errores.append(f"{donde}: `{campo}` tiene que ser un texto no vacío")
        return None
    if "\n" in valor or "\r" in valor:
        errores.append(f"{donde}: `{campo}` tiene que ser de una línea")
        return None
    if len(valor) > _TEXTOS[campo]:
        errores.append(f"{donde}: `{campo}` pasa de {_TEXTOS[campo]} caracteres")
        return None
    return valor.strip()


def _fecha(valor, donde: str, errores: list[str]) -> dt.date | None:
    # YAML lee `2026-11-06` sin comillas como fecha; entre comillas, como texto.
    if isinstance(valor, dt.date) and not isinstance(valor, dt.datetime):
        return valor
    if isinstance(valor, str):
        try:
            return dt.date.fromisoformat(valor)
        except ValueError:
            pass
    errores.append(f"{donde}: `creada` tiene que ser una fecha AAAA-MM-DD")
    return None


def _entrada(datos, i: int, errores: list[str]) -> Excepcion | None:
    donde = f"excepción {i}"
    if not isinstance(datos, dict):
        errores.append(f"{donde}: tiene que ser un mapa con {', '.join(CAMPOS)}")
        return None
    desconocidos = sorted(str(k) for k in datos if k not in CAMPOS)
    faltan = [c for c in CAMPOS if c not in datos]
    if desconocidos:
        errores.append(f"{donde}: campos desconocidos: {', '.join(desconocidos)}")
    if faltan:
        errores.append(f"{donde}: faltan {', '.join(faltan)}")
    if desconocidos or faltan:
        return None
    n = len(errores)
    valores = {c: _texto(datos[c], c, donde, errores) for c in _TEXTOS}
    creada = _fecha(datos["creada"], donde, errores)
    if valores["huella"] is not None and not _HUELLA.fullmatch(valores["huella"]):
        errores.append(f"{donde}: `huella` tiene que ser de {LARGO_DE_HUELLA} caracteres "
                       "hexadecimales en minúscula, como la da basalto")
    if valores["cwe"] is not None and not _CWE.fullmatch(valores["cwe"]):
        errores.append(f"{donde}: `cwe` tiene que ser de la forma CWE-89")
    if len(errores) > n or creada is None:
        return None
    return Excepcion(creada=creada, **valores)


def validar(datos) -> list[Excepcion]:
    if datos is None:
        return []  # un archivo vacío o solo con comentarios
    if not isinstance(datos, dict):
        raise ExcepcionesInvalidas(["el archivo tiene que ser un mapa con version y excepciones"])
    errores: list[str] = []
    desconocidas = sorted(str(k) for k in datos if k not in ("version", "excepciones"))
    if desconocidas:
        errores.append(f"claves desconocidas: {', '.join(desconocidas)}")
    if datos.get("version") != VERSION:
        errores.append(f"`version` tiene que ser {VERSION}")
    lista = datos.get("excepciones")
    if lista is None:
        lista = []
    if not isinstance(lista, list):
        errores.append("`excepciones` tiene que ser una lista")
        lista = []
    salida = [e for i, x in enumerate(lista, 1) if (e := _entrada(x, i, errores)) is not None]
    vistas: set[str] = set()
    for e in salida:
        if e.huella in vistas:
            errores.append(f"la huella {e.huella} está repetida")
        vistas.add(e.huella)
    if errores:
        raise ExcepcionesInvalidas(errores)
    return salida


def cargar(contenido: bytes) -> list[Excepcion]:
    if len(contenido) > TOPE_BYTES:
        raise ExcepcionesInvalidas([f"el archivo pasa de {TOPE_BYTES // 1024} KiB"])
    try:
        texto = contenido.decode("utf-8-sig")
    except UnicodeDecodeError as e:
        raise ExcepcionesInvalidas(["el archivo no está en UTF-8"]) from e
    try:
        return validar(cargar_yaml(texto))
    except DocumentoInvalido as e:
        raise ExcepcionesInvalidas([str(e)]) from e
    except ExcepcionesInvalidas:
        raise
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError) as e:
        # Como el perfil: lo que la validación no previó también es un archivo inválido, para
        # que el gate lo rechace como contenido del paso y no como una falla del entorno.
        raise ExcepcionesInvalidas([f"no se pudo validar ({type(e).__name__}): "
                                    f"{str(e)[:200]}"]) from e


def del_arbol(repo: Path, ref: str | None) -> list[Excepcion]:
    """Las excepciones del árbol o commit `ref` (None = el índice), leídas de git."""
    contenido = g.leer_archivos(repo, ref, [RUTA]).get(RUTA)
    return [] if contenido is None else cargar(contenido)


def del_disco(repo: Path) -> list[Excepcion]:
    archivo = repo / RUTA
    return cargar(archivo.read_bytes()) if archivo.is_file() else []


def aplicar(hallazgos: Iterable, excepciones: list[Excepcion]) -> tuple[list, list[tuple]]:
    """Separa los `hallazgos` que no cubre ninguna excepción de los cubiertos, que van con la
    excepción que los cubre."""
    restantes, cubiertos = [], []
    for h in hallazgos:
        excepcion = next((e for e in excepciones if e.cubre(h)), None)
        if excepcion is None:
            restantes.append(h)
        else:
            cubiertos.append((h, excepcion))
    return restantes, cubiertos


def nuevas(base: list[Excepcion], nuevo: list[Excepcion]) -> list[Excepcion]:
    """Las excepciones de `nuevo` que no estaban tal cual en `base`: también una que cambió."""
    previas = set(base)
    return [e for e in nuevo if e not in previas]


def _entrada_yaml(e: Excepcion) -> str:
    datos = e.como_dict()
    datos["creada"] = e.creada  # sin comillas, como la escribiría el humano
    texto = yaml.safe_dump([datos], allow_unicode=True, sort_keys=False, width=1000)
    return "".join(f"  {linea}" if linea.strip() else linea
                   for linea in texto.splitlines(keepends=True))


def _completo(excepciones: list[Excepcion]) -> str:
    cuerpo = "".join(_entrada_yaml(e) for e in excepciones)
    return f"{CABECERA}version: {VERSION}\nexcepciones:\n{cuerpo}"


def con_una_mas(actual: bytes | None, nueva: Excepcion) -> tuple[str, bool]:
    """El texto del archivo con `nueva` al final. Se agrega como texto, para no perder los
    comentarios del humano; si así no queda bien (otro orden de claves, `excepciones: []`), se
    reescribe entero. Devuelve el texto y si se reescribió. `actual` tiene que ser válido."""
    anteriores = cargar(actual) if actual else []
    texto = actual.decode("utf-8-sig") if actual else ""
    if not texto.strip():
        return _completo([nueva]), False
    agregado = (texto if texto.endswith("\n") else texto + "\n") + _entrada_yaml(nueva)
    try:
        if cargar(agregado.encode("utf-8")) == [*anteriores, nueva]:
            return agregado, False
    except ExcepcionesInvalidas:
        pass
    return _completo([*anteriores, nueva]), True
