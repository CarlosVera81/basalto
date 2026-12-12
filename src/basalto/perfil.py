"""Perfil del proyecto, `.basalto/perfil.yaml` (ADR-0009, puntos 1, 3 a 5).

Hechos del proyecto que el código no dice con certeza, con esquema cerrado: claves y valores
conocidos, validados sin LLM. Los valores de cada lista son constantes de este módulo; la Fase E
agrega las superficies que cubra el catálogo.

El perfil solo agrega (ADR-0003): `guardar` rechaza las reducciones respecto del último commit,
de lo preparado, del disco y del perfil máximo local, y el gate activa las políticas con la unión
del perfil de la base y del nuevo (y, en los hooks locales, del máximo; punto 13).
"""

import re
import unicodedata
from pathlib import Path, PurePosixPath

from basalto import git as g
from basalto.carga import DocumentoInvalido, cargar_yaml

RUTA = ".basalto/perfil.yaml"
VERSION = 1
TOPE_BYTES = 64 * 1024

TIPOS = ("api_web", "app_web", "cli", "biblioteca", "trabajo_programado", "otro")
# De menor a mayor: bajar la exposición es una reducción.
EXPOSICIONES = ("local", "red_interna", "internet")
AUTENTICACIONES = ("ninguna", "propia", "externa")
DATOS = ("personales", "sensibles", "credenciales_de_usuarios", "secretos_de_integraciones",
         "financieros", "tarjetas")
CUMPLIMIENTO = ("ley_21719", "gdpr", "pci_dss", "hipaa", "otra")
SUPERFICIES = ("pagos", "subida_archivos", "llm", "webhooks")
FUENTES = ("inferido", "respondido")

ANONIMO = "anonimo"
# Valores derivados de los roles (ADR-0010, punto 4): `varios` si hay dos o más sin contar
# `anonimo`, y `anonimo` si hay partes que se usan sin iniciar sesión.
ROLES = ("varios", ANONIMO)

# Lo que puede activar una directriz (`activa_si`) y sus valores.
CONDICIONES = {"superficies": SUPERFICIES, "datos": DATOS, "cumplimiento": CUMPLIMIENTO,
               "autenticacion": AUTENTICACIONES, "tipo": TIPOS, "exposicion": EXPOSICIONES,
               "roles": ROLES}
# El núcleo fijo de temas: obligatorio en el esquema, cada uno con su evidencia (punto 1).
NUCLEO = ("aplicacion.tipo", "aplicacion.exposicion", "usuarios.autenticacion", "usuarios.roles",
          "datos", "cumplimiento", "superficies")
CLAVES = ("version", "aplicacion", "usuarios", "datos", "cumplimiento", "superficies",
          "evidencia", "dependencias_sin_cobertura", "contexto")

TOPE_ROLES = 10
TOPE_LARGO_ROL = 40
TOPE_ARCHIVOS_EVIDENCIA = 20
TOPE_DEPENDENCIAS = 50
TOPE_NOMBRE_DEPENDENCIA = 100
TOPE_MOTIVO_DEPENDENCIA = 300
TOPE_DIGITOS_LINEA = 9
TOPE_LINEAS_CONTEXTO = 15
TOPE_CARACTERES_CONTEXTO = 1500

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_CITA = re.compile(r"^(?P<ruta>.+?)(?::(?P<linea>[0-9]+))?$")


class PerfilInvalido(ValueError):
    """El perfil no cumple el esquema. `errores` lleva un mensaje por problema, con la ruta del
    campo, para que el agente lo corrija."""

    def __init__(self, errores: list[str]):
        self.errores = errores
        super().__init__("\n".join(errores))


def _texto_de_una_linea(valor, campo: str, tope: int, errores: list[str]) -> bool:
    if not isinstance(valor, str) or not valor.strip():
        errores.append(f"{campo}: tiene que ser un texto no vacío")
        return False
    if "\n" in valor or "\r" in valor or _CONTROL.search(valor):
        errores.append(f"{campo}: tiene que ser una sola línea, sin caracteres de control")
        return False
    if len(valor) > tope:
        errores.append(f"{campo}: tiene {len(valor)} caracteres; el máximo es {tope}")
        return False
    return True


def _desconocidas(mapa: dict, permitidas, campo: str, errores: list[str]) -> None:
    for clave in mapa:
        if clave not in permitidas:
            donde = f"{campo}." if campo else ""
            errores.append(f"{donde}{clave}: clave desconocida; las válidas son "
                           f"{', '.join(permitidas)}")


def _valor(valor, campo: str, validos, errores: list[str]) -> None:
    if not isinstance(valor, str) or valor not in validos:
        errores.append(f"{campo}: {valor!r} no es válido; usa uno de {', '.join(validos)}")


def _lista(valor, campo: str, validos, errores: list[str]) -> None:
    if not isinstance(valor, list):
        errores.append(f"{campo}: tiene que ser una lista ([] si no hay ninguno); valores "
                       f"válidos: {', '.join(validos)}")
        return
    vistos = set()
    for i, x in enumerate(valor):
        _valor(x, f"{campo}[{i}]", validos, errores)
        if isinstance(x, str) and x in vistos:
            errores.append(f"{campo}[{i}]: {x} está repetido")
        if isinstance(x, str):
            vistos.add(x)


def _mapa(datos: dict, clave: str, borrador: bool, errores: list[str]) -> dict:
    valor = datos.get(clave)
    if valor is None:
        if not borrador:
            errores.append(f"{clave}: falta")
        return {}
    if not isinstance(valor, dict):
        errores.append(f"{clave}: tiene que ser un mapa")
        return {}
    return valor


def _requerido(mapa: dict, clave: str, campo: str, borrador: bool, errores: list[str]) -> bool:
    if clave in mapa:
        return True
    if not borrador:
        errores.append(f"{campo}: falta")
    return False


def _roles(valor, errores: list[str]) -> None:
    campo = "usuarios.roles"
    if not isinstance(valor, list):
        errores.append(f"{campo}: tiene que ser una lista de nombres cortos ([] si no hay "
                       "usuarios distintos)")
        return
    if len(valor) > TOPE_ROLES:
        errores.append(f"{campo}: tiene {len(valor)} roles; el máximo es {TOPE_ROLES}")
    vistos = set()
    for i, rol in enumerate(valor):
        if _texto_de_una_linea(rol, f"{campo}[{i}]", TOPE_LARGO_ROL, errores):
            if rol in vistos:
                errores.append(f"{campo}[{i}]: {rol} está repetido")
            vistos.add(rol)


def _cita(cita, campo: str, repo: Path | None, errores: list[str]) -> None:
    """`ruta:línea` o `ruta`, relativa a la raíz, con `/`. Con `repo`, el archivo tiene que existir
    dentro del repositorio y la línea estar en su rango."""
    if not isinstance(cita, str) or not cita.strip() or _CONTROL.search(cita) or "\n" in cita:
        errores.append(f"{campo}: tiene que ser «ruta:línea» o «ruta»")
        return
    m = _CITA.match(cita)
    ruta, linea = m.group("ruta"), m.group("linea")
    if "\\" in ruta:
        errores.append(f"{campo}: {cita}: usa / como separador de la ruta")
        return
    partes = PurePosixPath(ruta).parts
    if (ruta.startswith("/") or re.match(r"^[A-Za-z]:", ruta) or ".." in partes
            or ".git" in partes):
        errores.append(f"{campo}: {cita}: la ruta tiene que ser relativa a la raíz del "
                       "repositorio, sin .. y fuera de .git")
        return
    # int() de miles de dígitos lanza ValueError (punto 13): se acota antes de convertir.
    if linea is not None and (len(linea) > TOPE_DIGITOS_LINEA or int(linea) < 1):
        errores.append(f"{campo}: {cita[:80]}: las líneas se cuentan desde 1, con hasta "
                       f"{TOPE_DIGITOS_LINEA} dígitos")
        return
    if repo is None:
        return
    raiz = repo.resolve()
    archivo = (raiz / ruta).resolve()
    if not archivo.is_relative_to(raiz) or not archivo.is_file():
        errores.append(f"{campo}: {cita}: el archivo no existe en el repositorio")
        return
    if linea is not None:
        contenido = archivo.read_bytes()
        lineas = contenido.count(b"\n") + (1 if contenido and not contenido.endswith(b"\n")
                                           else 0)
        if int(linea) > lineas:
            errores.append(f"{campo}: {cita}: el archivo tiene {lineas} líneas")


def _evidencia(valor, repo: Path | None, borrador: bool, errores: list[str]) -> None:
    if valor is None:
        if not borrador:
            errores.append(f"evidencia: falta; lleva una entrada por campo: {', '.join(NUCLEO)}")
        return
    if not isinstance(valor, dict):
        errores.append("evidencia: tiene que ser un mapa de campo a {fuente, archivos}")
        return
    _desconocidas(valor, NUCLEO, "evidencia", errores)
    for campo in NUCLEO:
        if campo in valor:
            _entrada_de_evidencia(valor[campo], f"evidencia.{campo}", repo, errores)
        elif not borrador:
            errores.append(f"evidencia.{campo}: falta")


def _entrada_de_evidencia(entrada, nombre: str, repo: Path | None, errores: list[str]) -> None:
    if not isinstance(entrada, dict):
        errores.append(f"{nombre}: tiene que ser un mapa {{fuente, archivos}}")
        return
    _desconocidas(entrada, ("fuente", "archivos"), nombre, errores)
    if "fuente" not in entrada:
        errores.append(f"{nombre}.fuente: falta")
    else:
        _valor(entrada["fuente"], f"{nombre}.fuente", FUENTES, errores)
    archivos = entrada.get("archivos")
    if not isinstance(archivos, list):
        errores.append(f"{nombre}.archivos: tiene que ser una lista de «ruta:línea» "
                       "([] solo con fuente: respondido)")
        return
    if not archivos and entrada.get("fuente") == "inferido":
        errores.append(f"{nombre}.archivos: un valor inferido necesita al menos un archivo "
                       "como evidencia")
    if len(archivos) > TOPE_ARCHIVOS_EVIDENCIA:
        errores.append(f"{nombre}.archivos: tiene {len(archivos)}; el máximo es "
                       f"{TOPE_ARCHIVOS_EVIDENCIA}")
        return
    for i, cita in enumerate(archivos):
        _cita(cita, f"{nombre}.archivos[{i}]", repo, errores)


def _dependencias(valor, errores: list[str]) -> None:
    campo = "dependencias_sin_cobertura"
    if not isinstance(valor, list):
        errores.append(f"{campo}: tiene que ser una lista de {{nombre, motivo}}")
        return
    if len(valor) > TOPE_DEPENDENCIAS:
        errores.append(f"{campo}: tiene {len(valor)}; el máximo es {TOPE_DEPENDENCIAS}")
        return
    for i, dep in enumerate(valor):
        if not isinstance(dep, dict):
            errores.append(f"{campo}[{i}]: tiene que ser un mapa {{nombre, motivo}}")
            continue
        _desconocidas(dep, ("nombre", "motivo"), f"{campo}[{i}]", errores)
        _texto_de_una_linea(dep.get("nombre"), f"{campo}[{i}].nombre", TOPE_NOMBRE_DEPENDENCIA,
                            errores)
        _texto_de_una_linea(dep.get("motivo"), f"{campo}[{i}].motivo", TOPE_MOTIVO_DEPENDENCIA,
                            errores)


def problemas_del_contexto(texto: str) -> list[str]:
    """Restricciones del punto 5: el contexto va tal cual en AGENTS.md, así que no puede traer
    bloques de código, el carácter `@` (Claude Code importa `@ruta` en cualquier posición de una
    línea, y el archivo importado cambiaría sin tocar el bloque; punto 13) ni comentarios HTML,
    que romperían las marcas del bloque."""
    errores = []
    lineas = texto.rstrip("\n").split("\n")
    if len(lineas) > TOPE_LINEAS_CONTEXTO:
        errores.append(f"contexto: tiene {len(lineas)} líneas; el máximo es "
                       f"{TOPE_LINEAS_CONTEXTO}")
    if len(texto) > TOPE_CARACTERES_CONTEXTO:
        errores.append(f"contexto: tiene {len(texto)} caracteres; el máximo es "
                       f"{TOPE_CARACTERES_CONTEXTO}")
    if "```" in texto or "~~~" in texto:
        errores.append("contexto: no puede llevar bloques de código (``` o ~~~)")
    if "<!--" in texto or "-->" in texto:
        errores.append("contexto: no puede llevar comentarios HTML (<!-- o -->)")
    if _CONTROL.search(texto):
        errores.append("contexto: no puede llevar caracteres de control")
    # También las arrobas de otros alfabetos (U+FF20, U+FE6B), que NFKC convierte en @ (ADR-0019,
    # punto 6).
    if "@" in unicodedata.normalize("NFKC", texto):
        errores.append("contexto: no puede llevar el carácter @ (Claude Code importa @ruta como "
                       "archivo en cualquier posición de una línea)")
    return errores


def _opcionales(datos: dict, errores: list[str]) -> None:
    if "dependencias_sin_cobertura" in datos:
        _dependencias(datos["dependencias_sin_cobertura"], errores)
    if datos.get("contexto") is not None:
        if isinstance(datos["contexto"], str):
            errores += problemas_del_contexto(datos["contexto"])
        else:
            errores.append("contexto: tiene que ser texto")


def validar(datos, *, borrador: bool = False, repo: Path | None = None) -> dict:
    """Valida el perfil y lo devuelve. `borrador` no exige el núcleo completo (punto 2: el
    borrador de la entrevista). Con `repo`, la evidencia tiene que apuntar a archivos y líneas que
    existen; el gate no lo comprueba, porque un archivo citado puede borrarse después sin que el
    perfil deje de valer."""
    if not isinstance(datos, dict):
        raise PerfilInvalido([
            "el perfil tiene que ser un mapa YAML con las claves " + ", ".join(CLAVES)])
    errores: list[str] = []
    _desconocidas(datos, CLAVES, "", errores)
    version = datos.get("version")
    if type(version) is not int or version != VERSION:
        errores.append(f"version: tiene que ser {VERSION}")

    aplicacion = _mapa(datos, "aplicacion", borrador, errores)
    _desconocidas(aplicacion, ("tipo", "exposicion"), "aplicacion", errores)
    if _requerido(aplicacion, "tipo", "aplicacion.tipo", borrador, errores):
        _valor(aplicacion["tipo"], "aplicacion.tipo", TIPOS, errores)
    if _requerido(aplicacion, "exposicion", "aplicacion.exposicion", borrador, errores):
        _valor(aplicacion["exposicion"], "aplicacion.exposicion", EXPOSICIONES, errores)

    usuarios = _mapa(datos, "usuarios", borrador, errores)
    _desconocidas(usuarios, ("autenticacion", "roles"), "usuarios", errores)
    if _requerido(usuarios, "autenticacion", "usuarios.autenticacion", borrador, errores):
        _valor(usuarios["autenticacion"], "usuarios.autenticacion", AUTENTICACIONES, errores)
    if _requerido(usuarios, "roles", "usuarios.roles", borrador, errores):
        _roles(usuarios["roles"], errores)

    for clave, validos in (("datos", DATOS), ("cumplimiento", CUMPLIMIENTO),
                           ("superficies", SUPERFICIES)):
        if _requerido(datos, clave, clave, borrador, errores):
            _lista(datos[clave], clave, validos, errores)

    _evidencia(datos.get("evidencia"), repo, borrador, errores)
    _opcionales(datos, errores)
    if errores:
        raise PerfilInvalido(errores)
    return datos


def cargar(texto: str, *, borrador: bool = False, repo: Path | None = None) -> dict:
    if len(texto.encode("utf-8")) > TOPE_BYTES:
        raise PerfilInvalido([f"el perfil pasa de {TOPE_BYTES // 1024} KiB"])
    try:
        datos = cargar_yaml(texto)
    except DocumentoInvalido as e:
        raise PerfilInvalido([str(e)]) from e
    try:
        return validar(datos, borrador=borrador, repo=repo)
    except PerfilInvalido:
        raise
    except (ValueError, TypeError, KeyError, IndexError, AttributeError, RecursionError) as e:
        # Una validación que se cae por algo que no previó también es un perfil inválido: el
        # gate lo rechaza como contenido del paso, no como una falla del entorno (punto 13).
        raise PerfilInvalido([f"el perfil no se pudo validar ({type(e).__name__}): "
                              f"{str(e)[:200]}"]) from e


def _decodificar(contenido: bytes) -> str:
    try:
        return contenido.decode("utf-8-sig")
    except UnicodeDecodeError as e:
        raise PerfilInvalido(["el perfil no está en UTF-8"]) from e


def _sin_variantes(variantes: list[str], donde: str) -> None:
    """Una variante de mayúsculas de la ruta falla cerrado (punto 13): el disco de Windows o macOS
    la lee como el perfil y git no, así que el bloque y las reglas saldrían de perfiles
    distintos."""
    if variantes:
        raise PerfilInvalido([
            f"{', '.join(variantes)} {donde} es {RUTA} con otras mayúsculas, y basalto solo lee "
            f"{RUTA}: renómbralo a {RUTA} (git mv) y deja uno solo"])


def del_arbol(repo: Path, ref: str | None) -> dict | None:
    """El perfil tal como está en el árbol o commit `ref` (None = el índice); None si no hay.
    PerfilInvalido si está pero no vale."""
    _sin_variantes(g.variantes(repo, ref, RUTA), "en git")
    contenido = g.leer_archivos(repo, ref, [RUTA]).get(RUTA)
    return None if contenido is None else cargar(_decodificar(contenido))


def _variantes_en_disco(repo: Path) -> list[str]:
    carpeta, nombre = RUTA.split("/")
    salida = []
    for d in repo.iterdir() if repo.is_dir() else []:
        if d.name.lower() == carpeta and d.is_dir():
            salida += [f"{d.name}/{f.name}" for f in d.iterdir()
                       if f.name.lower() == nombre and f.is_file()]
    return sorted(r for r in salida if r != RUTA)


def del_disco(repo: Path) -> dict | None:
    _sin_variantes(_variantes_en_disco(repo), "en el disco")
    archivo = repo / RUTA
    if not archivo.is_file():
        return None
    return cargar(_decodificar(archivo.read_bytes()))


def _campo(perfil: dict, ruta: str):
    valor = perfil
    for parte in ruta.split("."):
        valor = valor.get(parte) if isinstance(valor, dict) else None
    return valor


def _uno_o_varios(perfil: dict | None, campo: str) -> list[str]:
    """Un valor del perfil que el perfil máximo local guarda como lista de los que se vieron (la
    autenticación y el tipo)."""
    valor = _campo(perfil, campo) if perfil is not None else None
    if isinstance(valor, list):
        return [x for x in valor if isinstance(x, str)]
    return [valor] if isinstance(valor, str) else []


def _autenticaciones(perfil: dict | None) -> list[str]:
    return _uno_o_varios(perfil, "usuarios.autenticacion")


def _tipos(perfil: dict | None) -> list[str]:
    return _uno_o_varios(perfil, "aplicacion.tipo")


def reducciones(anterior: dict | None, nuevo: dict | None) -> list[str]:
    """Qué quita `nuevo` respecto de `anterior` (punto 3): un elemento de datos, cumplimiento,
    superficies o roles, un cambio de autenticación o de tipo (ADR-0010, punto 4) o una exposición
    menor. Cambiar la evidencia o el contexto no reduce nada. `anterior` puede ser el perfil
    máximo local."""
    if anterior is None:
        return []
    if nuevo is None:
        return ["se quitó el perfil"]
    salida = []
    for campo in ("datos", "cumplimiento", "superficies", "usuarios.roles"):
        quitados = [x for x in _campo(anterior, campo) or [] if x not in (_campo(nuevo, campo)
                                                                          or [])]
        if quitados:
            salida.append(f"{campo}: se quitó {', '.join(map(str, quitados))}")
    for campo, valores in (("usuarios.autenticacion", _autenticaciones),
                           ("aplicacion.tipo", _tipos)):
        antes, ahora = valores(anterior), valores(nuevo)
        perdidas = [x for x in antes if x not in ahora]
        if perdidas and len(antes) == 1:
            salida.append(f"{campo}: cambió de {antes[0]} a {', '.join(ahora) or None}")
        elif perdidas:
            salida.append(f"{campo}: se quitó {', '.join(perdidas)}")
    antes, ahora = (_campo(anterior, "aplicacion.exposicion"),
                    _campo(nuevo, "aplicacion.exposicion"))
    if (antes in EXPOSICIONES and ahora in EXPOSICIONES
            and EXPOSICIONES.index(ahora) < EXPOSICIONES.index(antes)):
        salida.append(f"aplicacion.exposicion: bajó de {antes} a {ahora}")
    return salida


def es_reduccion(anterior: dict | None, nuevo: dict | None) -> bool:
    return bool(reducciones(anterior, nuevo))


def _roles_derivados(perfil: dict) -> frozenset[str]:
    roles = {x for x in _campo(perfil, "usuarios.roles") or [] if isinstance(x, str)}
    return frozenset((["varios"] if len(roles - {ANONIMO}) >= 2 else [])
                     + ([ANONIMO] if ANONIMO in roles else []))


def activacion(perfil: dict | None) -> dict[str, frozenset[str]]:
    """Los valores del perfil que pueden activar directrices (`CONDICIONES`)."""
    if perfil is None:
        return {clave: frozenset() for clave in CONDICIONES}
    exposicion = _campo(perfil, "aplicacion.exposicion")
    return {"superficies": frozenset(perfil.get("superficies") or []),
            "datos": frozenset(perfil.get("datos") or []),
            "cumplimiento": frozenset(perfil.get("cumplimiento") or []),
            "autenticacion": frozenset(_autenticaciones(perfil)),
            "tipo": frozenset(_tipos(perfil)),
            "exposicion": frozenset([exposicion] if isinstance(exposicion, str) else []),
            "roles": _roles_derivados(perfil)}


# ----- Perfil máximo local (punto 13) -----

_LISTAS_DEL_MAXIMO = {"datos": DATOS, "cumplimiento": CUMPLIMIENTO, "superficies": SUPERFICIES,
                      "usuarios.roles": None, "usuarios.autenticacion": AUTENTICACIONES}


def maximo(*perfiles: dict | None) -> dict | None:
    """Lo que cuenta para reducir de la unión de `perfiles` (perfiles o perfiles máximos):
    datos, cumplimiento, superficies, roles, autenticaciones y tipos juntos, y la exposición
    mayor. Con la forma de un perfil, para `reducciones` y `activacion`. None si no hay
    ninguno."""
    presentes = [p for p in perfiles if p is not None]
    if not presentes:
        return None

    def juntar(campo: str) -> list[str]:
        return sorted({x for p in presentes for x in _uno_o_varios(p, campo)}
                      if campo in ("usuarios.autenticacion", "aplicacion.tipo") else
                      {x for p in presentes for x in _campo(p, campo) or []
                       if isinstance(x, str)})

    exposiciones = [x for p in presentes
                    if (x := _campo(p, "aplicacion.exposicion")) in EXPOSICIONES]
    tipos = juntar("aplicacion.tipo")
    aplicacion: dict = {"tipo": tipos} if tipos else {}
    if exposiciones:
        aplicacion["exposicion"] = max(exposiciones, key=EXPOSICIONES.index)
    return {"aplicacion": aplicacion,
            "usuarios": {"autenticacion": juntar("usuarios.autenticacion"),
                         "roles": juntar("usuarios.roles")},
            "datos": juntar("datos"), "cumplimiento": juntar("cumplimiento"),
            "superficies": juntar("superficies")}


def validar_maximo(datos) -> dict:
    """El perfil máximo leído de `.git/basalto/`: la forma que escribe `maximo`."""
    if not isinstance(datos, dict) or set(datos) != {"aplicacion", "usuarios", "datos",
                                                      "cumplimiento", "superficies"}:
        raise PerfilInvalido(["el perfil máximo local no tiene la forma que escribe basalto"])
    errores = []
    for campo, validos in _LISTAS_DEL_MAXIMO.items():
        valor = _campo(datos, campo)
        if not isinstance(valor, list) or not all(
                isinstance(x, str) and (validos is None or x in validos) for x in valor):
            errores.append(f"perfil máximo local, {campo}: no es una lista de valores conocidos")
    # Sin `tipo` es un perfil máximo de antes de la Fase E, y vale.
    aplicacion = datos.get("aplicacion")
    if not isinstance(aplicacion, dict) or set(aplicacion) - {"exposicion", "tipo"} or (
            "exposicion" in aplicacion and aplicacion["exposicion"] not in EXPOSICIONES):
        errores.append("perfil máximo local, aplicacion.exposicion: no es una exposición conocida")
    elif "tipo" in aplicacion and (not isinstance(aplicacion["tipo"], list) or not all(
            isinstance(x, str) and x in TIPOS for x in aplicacion["tipo"])):
        errores.append("perfil máximo local, aplicacion.tipo: no es una lista de tipos conocidos")
    if not isinstance(datos.get("usuarios"), dict) or set(datos["usuarios"]) != {
            "autenticacion", "roles"}:
        errores.append("perfil máximo local, usuarios: no tiene la forma que escribe basalto")
    if errores:
        raise PerfilInvalido(errores)
    return datos
