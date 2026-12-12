"""Reglas del proyecto (ADR-0020): las que propone el agente y aprueba el humano.

Una propuesta es un YAML con `version`, `regla` (una regla de Opengrep con los metadatos de las del
catálogo) y `casos` (vulnerables y benignos). `basalto regla probar` la corre sobre sus casos (en
`gate.probar_regla`) y `basalto regla aprobar` la escribe en `.basalto/reglas/<nombre>.yaml` con un
bloque `aprobacion`. El gate corre las aprobadas del árbol nuevo en los dos lados del paso; un
archivo inválido en esa carpeta lo hace fallar cerrado, como contenido del paso (punto 4).

Se carga con el YAML estricto del perfil: una clave repetida o un alias invalidan el archivo.
"""

import datetime as dt
import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

import yaml

from basalto import git as g
from basalto import politicas
from basalto.carga import DocumentoInvalido, cargar_yaml

CARPETA = ".basalto/reglas"
VERSION = 1
PREFIJO = "proyecto."
TOPE_BYTES = 128 * 1024
TOPE_CASOS = 20  # por tipo
TOPE_CODIGO = 20_000  # caracteres por caso
# Sin puntos: así el id no se confunde con los del catálogo, que empiezan con `basalto.`.
_NOMBRE = re.compile(r"[a-z0-9][a-z0-9-]{0,59}")
# El nombre del archivo de un caso, sin carpetas: su extensión (o su nombre, como Dockerfile) dice
# el lenguaje.
_ARCHIVO = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}")
_TEXTOS = {"autor": 200, "justificacion": 1000}
CLAVES = ("version", "regla", "casos", "aprobacion")
TIPOS_DE_CASO = ("vulnerables", "benignos")


class ReglaInvalida(ValueError):
    def __init__(self, errores: list[str]):
        super().__init__("; ".join(errores))
        self.errores = errores


@dataclass(frozen=True)
class Caso:
    archivo: str
    codigo: str


@dataclass(frozen=True)
class Aprobacion:
    autor: str
    justificacion: str
    fecha: dt.date

    def como_dict(self) -> dict:
        return {"autor": self.autor, "justificacion": self.justificacion,
                "fecha": self.fecha.isoformat()}


@dataclass(frozen=True, eq=False)
class ReglaDelProyecto:
    id: str
    regla: dict  # la regla de Opengrep, tal cual
    vulnerables: tuple[Caso, ...]
    benignos: tuple[Caso, ...]
    aprobacion: Aprobacion | None
    huella: str  # del archivo entero: si cambia, el paso cambia la regla
    ruta: str = ""  # en el repositorio, si está aprobada

    @property
    def nombre(self) -> str:
        return self.id[len(PREFIJO):]


def ruta_de(nombre: str) -> str:
    return f"{CARPETA}/{nombre}.yaml"


def es_de_la_carpeta(ruta: str) -> bool:
    return ruta.startswith(CARPETA + "/")


def _texto(valor, campo: str, errores: list[str]) -> str | None:
    if not isinstance(valor, str) or not valor.strip():
        errores.append(f"aprobacion.{campo}: tiene que ser un texto no vacío")
        return None
    if "\n" in valor or "\r" in valor or len(valor) > _TEXTOS[campo]:
        errores.append(f"aprobacion.{campo}: una línea de hasta {_TEXTOS[campo]} caracteres")
        return None
    return valor.strip()


def _aprobacion(valor, errores: list[str]) -> Aprobacion | None:
    if not isinstance(valor, dict) or set(valor) != {*_TEXTOS, "fecha"}:
        errores.append("aprobacion: tiene que ser un mapa con autor, justificacion y fecha")
        return None
    n = len(errores)
    textos = {c: _texto(valor[c], c, errores) for c in _TEXTOS}
    fecha = valor["fecha"]
    if isinstance(fecha, str):
        try:
            fecha = dt.date.fromisoformat(fecha)
        except ValueError:
            pass
    if not isinstance(fecha, dt.date) or isinstance(fecha, dt.datetime):
        errores.append("aprobacion.fecha: tiene que ser una fecha AAAA-MM-DD")
    if len(errores) > n:
        return None
    return Aprobacion(textos["autor"], textos["justificacion"], fecha)


def aprobacion(autor: str, justificacion: str, fecha: dt.date) -> Aprobacion:
    """La aprobación que escribe `basalto regla aprobar`, validada como la del archivo."""
    errores: list[str] = []
    resultado = _aprobacion({"autor": autor, "justificacion": justificacion, "fecha": fecha},
                            errores)
    if resultado is None:
        raise ReglaInvalida(errores)
    return resultado


def _casos(valor, errores: list[str]) -> dict[str, tuple[Caso, ...]]:
    salida: dict[str, tuple[Caso, ...]] = {t: () for t in TIPOS_DE_CASO}
    if not isinstance(valor, dict) or set(valor) != set(TIPOS_DE_CASO):
        errores.append("casos: tiene que ser un mapa con vulnerables y benignos")
        return salida
    for tipo in TIPOS_DE_CASO:
        lista = valor[tipo]
        if not isinstance(lista, list) or not lista or len(lista) > TOPE_CASOS:
            errores.append(f"casos.{tipo}: una lista de 1 a {TOPE_CASOS} casos")
            continue
        casos = []
        for i, caso in enumerate(lista, 1):
            donde = f"casos.{tipo}[{i}]"
            if not isinstance(caso, dict) or set(caso) != {"archivo", "codigo"}:
                errores.append(f"{donde}: tiene que ser un mapa con archivo y codigo")
                continue
            if not isinstance(caso["archivo"], str) or not _ARCHIVO.fullmatch(caso["archivo"]):
                errores.append(f"{donde}.archivo: un nombre de archivo sin carpetas (letras, "
                               "dígitos, punto, guion o guion bajo), cuya extensión diga el "
                               "lenguaje")
                continue
            codigo = caso["codigo"]
            if not isinstance(codigo, str) or not codigo.strip() or len(codigo) > TOPE_CODIGO:
                errores.append(f"{donde}.codigo: un texto no vacío de hasta {TOPE_CODIGO} "
                               "caracteres")
                continue
            casos.append(Caso(caso["archivo"], codigo))
        salida[tipo] = tuple(casos)
    return salida


def _regla(valor, errores: list[str]) -> str | None:
    if not isinstance(valor, dict):
        errores.append("regla: tiene que ser un mapa con una regla de Opengrep")
        return None
    ident = valor.get("id")
    if (not isinstance(ident, str) or not ident.startswith(PREFIJO)
            or not _NOMBRE.fullmatch(ident[len(PREFIJO):])):
        errores.append(f"regla.id: {PREFIJO}<nombre>, con el nombre en minúsculas, dígitos y "
                       "guiones (sin puntos)")
        ident = None
    # Lo que basalto lee de la regla, como en las del catálogo; el resto lo valida Opengrep al
    # probarla.
    politicas._regla(valor, "regla", errores)
    if not isinstance(valor.get("message"), str) or not valor["message"].strip():
        errores.append("regla.message: el mensaje que exige Opengrep (basalto no lo usa)")
    return ident


def validar(datos, *, aprobada: bool, contenido: bytes = b"") -> ReglaDelProyecto:
    """La regla de `datos`. Con `aprobada`, el bloque `aprobacion` es obligatorio; en una propuesta
    puede venir (al volver a aprobar una regla) y se reemplaza."""
    if not isinstance(datos, dict):
        raise ReglaInvalida([f"el archivo tiene que ser un mapa con {', '.join(CLAVES[:3])}"])
    errores: list[str] = []
    desconocidas = sorted(str(k) for k in datos if k not in CLAVES)
    if desconocidas:
        errores.append(f"claves desconocidas: {', '.join(desconocidas)}")
    if type(datos.get("version")) is not int or datos["version"] != VERSION:
        errores.append(f"version: tiene que ser {VERSION}")
    ident = _regla(datos.get("regla"), errores)
    casos = _casos(datos.get("casos"), errores)
    aprobacion = None
    if "aprobacion" in datos:
        aprobacion = _aprobacion(datos["aprobacion"], errores)
    elif aprobada:
        errores.append("aprobacion: falta; una regla entra al gate con basalto regla aprobar")
    if errores:
        raise ReglaInvalida(errores)
    return ReglaDelProyecto(ident, datos["regla"], casos["vulnerables"], casos["benignos"],
                            aprobacion, hashlib.sha256(contenido).hexdigest()[:24])


def cargar(contenido: bytes, *, aprobada: bool) -> ReglaDelProyecto:
    if len(contenido) > TOPE_BYTES:
        raise ReglaInvalida([f"el archivo pasa de {TOPE_BYTES // 1024} KiB"])
    try:
        texto = contenido.decode("utf-8-sig")
    except UnicodeDecodeError as e:
        raise ReglaInvalida(["el archivo no está en UTF-8"]) from e
    try:
        return validar(cargar_yaml(texto), aprobada=aprobada, contenido=contenido)
    except DocumentoInvalido as e:
        raise ReglaInvalida([str(e)]) from e
    except ReglaInvalida:
        raise
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError) as e:
        # Como el perfil y las excepciones: lo que la validación no previó también es un archivo
        # inválido, para que el gate lo rechace como contenido del paso.
        raise ReglaInvalida([f"no se pudo validar ({type(e).__name__}): {str(e)[:200]}"]) from e


def _de_la_carpeta(archivos: dict[str, bytes], otras: list[str]) -> list[ReglaDelProyecto]:
    """Las reglas aprobadas de los `archivos` de la carpeta (ruta → contenido). Todo lo que hay en
    ella tiene que ser un `<nombre>.yaml` aprobado con el id de su nombre; `otras` son las entradas
    que no son archivos (submódulos)."""
    errores = [f"{r}: no es un archivo" for r in otras]
    reglas = []
    for ruta in sorted(archivos):
        relativa = ruta[len(CARPETA) + 1:]
        nombre = relativa.removesuffix(".yaml")
        if not relativa.endswith(".yaml") or not _NOMBRE.fullmatch(nombre):
            errores.append(f"{ruta}: en {CARPETA}/ solo van archivos <nombre>.yaml, uno por regla")
            continue
        try:
            regla = cargar(archivos[ruta], aprobada=True)
        except ReglaInvalida as e:
            errores += [f"{ruta}: {x}" for x in e.errores]
            continue
        if regla.id != PREFIJO + nombre:
            errores.append(f"{ruta}: el id de la regla tiene que ser {PREFIJO}{nombre}, como el "
                           "nombre del archivo")
            continue
        reglas.append(ReglaDelProyecto(regla.id, regla.regla, regla.vulnerables, regla.benignos,
                                       regla.aprobacion, regla.huella, ruta))
    if errores:
        raise ReglaInvalida(errores)
    return reglas


def del_arbol(repo: Path, ref: str | None) -> list[ReglaDelProyecto]:
    """Las reglas aprobadas del árbol o commit `ref` (None = el índice), leídas de git."""
    archivos, otras = g.leer_carpeta(repo, ref, CARPETA)
    return _de_la_carpeta(archivos, otras)


def del_disco(repo: Path) -> list[ReglaDelProyecto]:
    carpeta = repo / CARPETA
    if not carpeta.is_dir():
        return []
    archivos, otras = {}, []
    for archivo in sorted(carpeta.rglob("*")):
        ruta = archivo.relative_to(repo).as_posix()
        if archivo.is_file() and not archivo.is_symlink():
            archivos[ruta] = archivo.read_bytes()
        elif not archivo.is_dir():
            otras.append(ruta)
    return _de_la_carpeta(archivos, otras)


def cambios(base: list[ReglaDelProyecto], nuevo: list[ReglaDelProyecto]) -> list[tuple[str, str]]:
    """Lo que el paso hace con las reglas: ("agrega" | "cambia" | "quita", id)."""
    antes = {r.id: r.huella for r in base}
    despues = {r.id: r.huella for r in nuevo}
    salida = [("agrega" if i not in antes else "cambia", i) for i in despues
              if antes.get(i) != despues[i]]
    return salida + [("quita", i) for i in antes if i not in despues]


def configuracion(reglas: list[ReglaDelProyecto]) -> dict[str, dict]:
    """Id → regla de Opengrep, para sumarlas a las del catálogo en la misma invocación."""
    return {r.id: r.regla for r in reglas}


def aprobada(contenido: bytes, propuesta: ReglaDelProyecto, aprobacion: Aprobacion) -> str:
    """El texto del archivo aprobado: la propuesta con el bloque `aprobacion` al final. Se agrega
    como texto, para no perder los comentarios; si así no queda bien (la propuesta ya traía uno),
    se reescribe entero."""
    bloque = yaml.safe_dump({"aprobacion": {"autor": aprobacion.autor,
                                            "justificacion": aprobacion.justificacion,
                                            "fecha": aprobacion.fecha}},
                            allow_unicode=True, sort_keys=False, width=1000)
    texto = contenido.decode("utf-8-sig").replace("\r\n", "\n")
    agregado = (texto if texto.endswith("\n") else texto + "\n") + bloque
    try:
        nueva = cargar(agregado.encode("utf-8"), aprobada=True)
        if (nueva.aprobacion == aprobacion and nueva.regla == propuesta.regla
                and (nueva.vulnerables, nueva.benignos)
                == (propuesta.vulnerables, propuesta.benignos)):
            return agregado
    except ReglaInvalida:
        pass
    casos = {t: [{"archivo": c.archivo, "codigo": c.codigo} for c in getattr(propuesta, t)]
             for t in TIPOS_DE_CASO}
    return _volcar({"version": VERSION, "regla": propuesta.regla, "casos": casos}) + bloque


def _volcar(datos: dict) -> str:
    """Como `volcar_yaml`, con el código de los casos en bloque (`|`), para que se lea."""

    class _Legible(yaml.SafeDumper):
        def ignore_aliases(self, data):
            return True

    def _texto(dumper, valor: str):
        estilo = "|" if "\n" in valor and not valor.startswith((" ", "\t")) else None
        return dumper.represent_scalar("tag:yaml.org,2002:str", valor, style=estilo)

    _Legible.add_representer(str, _texto)
    return yaml.dump(datos, Dumper=_Legible, sort_keys=False, allow_unicode=True, width=1000)
