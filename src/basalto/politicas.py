"""Políticas y reglas del catálogo (ADR-0009, puntos 4 y 10; ADR-0010, puntos 2 y 3).

Una política es una directriz para el agente, con su trazado a CWE, OWASP Top 10:2025 y ASVS
5.0.0, su condición de activación y las reglas de Opengrep que la verifican (puede no tener).
Viven en `politicas/*.yaml` y las reglas en `reglas/*.yaml`, dentro del paquete. El perfil activa
directrices; las reglas corren siempre. Cada regla pertenece a exactamente una política, que es
la directriz que el gate le devuelve al agente.
"""

import re
from dataclasses import dataclass
from importlib import resources
from pathlib import Path

from basalto import perfil
from basalto.carga import DocumentoInvalido, cargar_yaml

VERSION = 2
SIEMPRE = "siempre"
IDIOMAS = ("es", "en")
TOPE_DIRECTRIZ = 160
TOPE_TITULO = 80
TOPE_MENSAJE = 300
SEVERIDADES = ("ERROR", "WARNING")  # ERROR bloquea; WARNING avisa (ADR-0010, punto 3)
PRIORIDADES = ("alta", "media", "baja")  # ADR-0010, puntos 1 y 2: qué lleva regla primero
_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,79}$")
_CWE = re.compile(r"^CWE-[1-9][0-9]*$")
_OWASP = re.compile(r"^A(0[1-9]|10):2025$")
_ASVS = re.compile(r"^V[1-9][0-9]?\.[1-9][0-9]?\.[1-9][0-9]?$")


class ErrorDePoliticas(RuntimeError):
    """El catálogo del paquete no es válido: el gate no sabe qué reglas aplicar y falla cerrado."""


@dataclass(frozen=True)
class Texto:
    """Un texto del catálogo en los dos idiomas (ADR-0010, punto 9)."""
    es: str
    en: str

    def __call__(self, idioma: str) -> str:
        return self.en if idioma == "en" else self.es


@dataclass(frozen=True)
class Politica:
    id: str
    titulo: Texto
    directriz: Texto
    cwe: tuple[str, ...]
    owasp: tuple[str, ...]
    asvs: tuple[str, ...]
    reglas: tuple[str, ...]
    # None = siempre; si no, condición → valores: activa si el perfil tiene alguno.
    activa_si: tuple[tuple[str, tuple[str, ...]], ...] | None
    prioridad: str
    archivo: str

    @property
    def siempre(self) -> bool:
        return self.activa_si is None

    def activa(self, activacion: dict[str, frozenset[str]]) -> bool:
        if self.activa_si is None:
            return True
        return any(activacion.get(clave, frozenset()) & set(valores)
                   for clave, valores in self.activa_si)


def directorio_politicas() -> Path:
    return Path(str(resources.files("basalto") / "politicas"))


def directorio_reglas() -> Path:
    return Path(str(resources.files("basalto") / "reglas"))


def _yaml(archivo: Path):
    try:
        return cargar_yaml(archivo.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, DocumentoInvalido) as e:
        raise ErrorDePoliticas(f"{archivo.name}: {e}") from e


def _una_linea(valor, tope: int) -> bool:
    return (isinstance(valor, str) and bool(valor.strip()) and "\n" not in valor
            and len(valor) <= tope and "<!--" not in valor and "-->" not in valor
            and "@" not in valor)


def _texto(valor, tope: int, donde: str, errores: list[str]) -> Texto | None:
    """Un mapa {es, en} de líneas de hasta `tope` caracteres, sin comentarios HTML ni `@` (las
    directrices van al bloque de AGENTS.md, que Claude Code lee importando `@ruta`)."""
    if (not isinstance(valor, dict) or set(valor) != set(IDIOMAS)
            or not all(_una_linea(valor[i], tope) for i in IDIOMAS)):
        errores.append(f"{donde}: tiene que ser {{es, en}}, cada uno una línea de hasta {tope} "
                       "caracteres, sin comentarios HTML ni @")
        return None
    return Texto(valor["es"], valor["en"])


def _lista(valor, patron: re.Pattern, vacia: bool) -> bool:
    return (isinstance(valor, list) and (vacia or bool(valor))
            and all(isinstance(x, str) and patron.match(x) for x in valor)
            and len(set(valor)) == len(valor))


def _regla(regla, donde: str, errores: list[str]) -> None:
    """Lo que basalto lee de una regla: severidad, lenguajes, CWE, mensaje y directriz en los dos
    idiomas. El resto lo valida Opengrep al correrla."""
    if regla.get("severity") not in SEVERIDADES:
        errores.append(f"{donde}.severity: {' o '.join(SEVERIDADES)}")
    if not isinstance(regla.get("languages"), list) or not regla["languages"]:
        errores.append(f"{donde}.languages: lista no vacía")
    meta = regla.get("metadata")
    if not isinstance(meta, dict):
        errores.append(f"{donde}.metadata: falta")
        return
    if not isinstance(meta.get("cwe"), str) or not _CWE.match(meta["cwe"]):
        errores.append(f"{donde}.metadata.cwe: CWE-n")
    _texto(meta.get("mensaje"), TOPE_MENSAJE, f"{donde}.metadata.mensaje", errores)
    _texto(meta.get("directriz"), TOPE_MENSAJE, f"{donde}.metadata.directriz", errores)


def reglas(directorio: Path | None = None) -> dict[str, dict]:
    """Las reglas de Opengrep del paquete, por id, en el orden de los archivos."""
    salida: dict[str, dict] = {}
    errores: list[str] = []
    for archivo in sorted((directorio or directorio_reglas()).glob("*.yaml")):
        datos = _yaml(archivo)
        lista = datos.get("rules") if isinstance(datos, dict) else None
        if not isinstance(lista, list):
            raise ErrorDePoliticas(f"{archivo.name}: falta la lista rules")
        for regla in lista:
            ident = regla.get("id") if isinstance(regla, dict) else None
            if not isinstance(ident, str) or not _ID.match(ident):
                raise ErrorDePoliticas(f"{archivo.name}: una regla no tiene un id válido")
            if ident in salida:
                raise ErrorDePoliticas(f"{archivo.name}: la regla {ident} está repetida")
            _regla(regla, f"{archivo.name}: {ident}", errores)
            salida[ident] = regla
    if errores:
        raise ErrorDePoliticas("las reglas de basalto no son válidas:\n" + "\n".join(errores))
    return salida


def _activa_si(valor, donde: str, errores: list[str]):
    if valor == SIEMPRE:
        return None
    if not isinstance(valor, dict) or not valor:
        errores.append(f"{donde}.activa_si: tiene que ser «siempre» o un mapa con alguna de "
                       f"{', '.join(perfil.CONDICIONES)}")
        return None
    condiciones = []
    for clave, valores in valor.items():
        validos = perfil.CONDICIONES.get(clave)
        if validos is None:
            errores.append(f"{donde}.activa_si.{clave}: condición desconocida")
            continue
        if (not isinstance(valores, list) or not valores
                or any(v not in validos for v in valores)):
            errores.append(f"{donde}.activa_si.{clave}: tiene que ser una lista no vacía de "
                           f"{', '.join(validos)}")
            continue
        condiciones.append((clave, tuple(valores)))
    return tuple(condiciones)


_CLAVES = ("id", "titulo", "directriz", "cwe", "owasp", "asvs", "reglas", "activa_si",
           "prioridad")


def _politica(datos, donde: str, archivo: str, errores: list[str]) -> Politica | None:
    if not isinstance(datos, dict):
        errores.append(f"{donde}: tiene que ser un mapa")
        return None
    for clave in datos:
        if clave not in _CLAVES:
            errores.append(f"{donde}.{clave}: clave desconocida")
    for clave in _CLAVES:
        if clave not in datos:
            errores.append(f"{donde}.{clave}: falta")
    antes = len(errores)
    if not isinstance(datos.get("id"), str) or not _ID.match(datos["id"]):
        errores.append(f"{donde}.id: minúsculas, dígitos, punto, guion o guion bajo")
    titulo = _texto(datos.get("titulo"), TOPE_TITULO, f"{donde}.titulo", errores)
    directriz = _texto(datos.get("directriz"), TOPE_DIRECTRIZ, f"{donde}.directriz", errores)
    if not _lista(datos.get("cwe"), _CWE, vacia=False):
        errores.append(f"{donde}.cwe: lista no vacía de CWE-n, sin repetir")
    if not _lista(datos.get("owasp"), _OWASP, vacia=True):
        errores.append(f"{donde}.owasp: lista de categorías A01:2025 a A10:2025 ([] si el CWE "
                       "no tiene una)")
    if not _lista(datos.get("asvs"), _ASVS, vacia=True):
        errores.append(f"{donde}.asvs: lista de requisitos de ASVS 5.0.0 (V1.2.3)")
    ids = datos.get("reglas")
    if not isinstance(ids, list) or not all(isinstance(r, str) and r for r in ids):
        errores.append(f"{donde}.reglas: lista de ids de reglas de Opengrep ([] si no tiene)")
    condicion = _activa_si(datos.get("activa_si"), donde, errores)
    if datos.get("prioridad") not in PRIORIDADES:
        errores.append(f"{donde}.prioridad: " + ", ".join(PRIORIDADES))
    if len(errores) > antes:
        return None
    return Politica(datos["id"], titulo, directriz, tuple(datos["cwe"]), tuple(datos["owasp"]),
                    tuple(datos["asvs"]), tuple(ids), condicion, datos["prioridad"], archivo)


def cargar(directorio: Path | None = None, directorio_de_reglas: Path | None = None
           ) -> list[Politica]:
    """Todas las políticas, por archivo en orden de nombre y en el orden de cada archivo: el
    bloque de AGENTS.md sale siempre igual. ErrorDePoliticas si algo no vale."""
    errores: list[str] = []
    politicas: list[Politica] = []
    for archivo in sorted((directorio or directorio_politicas()).glob("*.yaml")):
        politicas += _archivo(archivo, errores)
    _referencias(politicas, reglas(directorio_de_reglas), errores)
    if errores:
        raise ErrorDePoliticas("el catálogo de basalto no es válido:\n" + "\n".join(errores))
    return politicas


def _archivo(archivo: Path, errores: list[str]) -> list[Politica]:
    datos = _yaml(archivo)
    if not isinstance(datos, dict) or set(datos) != {"version", "politicas"}:
        errores.append(f"{archivo.name}: tiene que tener solo version y politicas")
        return []
    if type(datos["version"]) is not int or datos["version"] != VERSION:
        errores.append(f"{archivo.name}: version tiene que ser {VERSION}")
    if not isinstance(datos["politicas"], list):
        errores.append(f"{archivo.name}: politicas tiene que ser una lista")
        return []
    salida = []
    for i, entrada in enumerate(datos["politicas"]):
        p = _politica(entrada, f"{archivo.name}: politicas[{i}]", archivo.name, errores)
        if p is not None:
            salida.append(p)
    return salida


def _referencias(politicas: list[Politica], conocidas: dict[str, dict],
                 errores: list[str]) -> None:
    """Ids únicos, cada regla del paquete en exactamente una política y con un CWE de ella."""
    vistas: dict[str, str] = {}
    duenas: dict[str, str] = {}
    for p in politicas:
        if p.id in vistas:
            errores.append(f"{p.archivo}: la política {p.id} ya está en {vistas[p.id]}")
        vistas[p.id] = p.archivo
        for regla in p.reglas:
            if regla not in conocidas:
                errores.append(f"{p.archivo}: {p.id} nombra la regla {regla}, que no existe")
            elif regla in duenas:
                errores.append(f"{p.archivo}: la regla {regla} ya es de {duenas[regla]}")
            else:
                duenas[regla] = p.id
                if conocidas[regla]["metadata"]["cwe"] not in p.cwe:
                    errores.append(f"{p.archivo}: la regla {regla} tiene un CWE que no está en "
                                   f"{p.id}")
    huerfanas = [r for r in conocidas if r not in duenas]
    if huerfanas:
        errores.append(f"reglas sin política: {', '.join(huerfanas)}")


def activas(activacion: dict[str, frozenset[str]],
            todas: list[Politica] | None = None) -> list[Politica]:
    """Las políticas cuya directriz activa el perfil."""
    return [p for p in (cargar() if todas is None else todas) if p.activa(activacion)]


def todas_las_reglas() -> list[str]:
    """Los ids de todas las reglas, que corren siempre (ADR-0010, punto 3). Valida el catálogo
    entero: si no vale, el gate falla cerrado."""
    return [r for p in cargar() for r in p.reglas]


def de_la_regla(regla: str, todas: list[Politica] | None = None) -> Politica | None:
    return next((p for p in (cargar() if todas is None else todas) if regla in p.reglas), None)
