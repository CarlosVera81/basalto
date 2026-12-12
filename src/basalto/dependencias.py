"""Verificador de dependencias nuevas contra slopsquatting (ADR-0014; ADR-0002).

Lee las dependencias directas de los manifiestos (requirements, pyproject.toml, package.json) y de
las órdenes de instalación del agente, y las verifica en el registro público y en OSV. Bloquea si
la dependencia no existe, está reportada como maliciosa, se publicó hace menos de `DIAS_MINIMOS`
días, tiene un nombre a un cambio de uno popular o viene de fuera del registro. Sin red falla
cerrado: `ErrorDeVerificacion`.

Es el único componente del gate que usa la red; el veredicto depende del momento de la consulta.
"""

import json
import posixpath
import re
import shlex
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import cache
from importlib.resources import files
from pathlib import PurePosixPath

from basalto.politicas import Texto as T

INDICE_PYPI = "https://pypi.org/simple/"
REGISTRO_NPM = "https://registry.npmjs.org/"
OSV = "https://api.osv.dev/v1/query"
DIAS_MINIMOS = 7  # antigüedad mínima del paquete (ADR-0014, punto 2)
LARGO_MINIMO_PARECIDA = 5  # en nombres más cortos hay muchos vecinos legítimos
TIEMPO_DE_CONSULTA = 20  # segundos por consulta
TOPE_RESPUESTA = 64 * 1024 * 1024
PAGINAS_OSV = 20
ECOSISTEMA_OSV = {"pypi": "PyPI", "npm": "npm"}


class ErrorDeVerificacion(RuntimeError):
    """No se pudo verificar una dependencia (red, registro, manifiesto ilegible): se bloquea."""


@dataclass(frozen=True)
class Dependencia:
    ecosistema: str  # "pypi" | "npm"
    nombre: str  # como se declaró (en npm, el paquete real de un alias)
    ruta: str  # el manifiesto, o "" si viene de una orden
    linea: int
    origen: str = ""  # vacío: el registro público; si no, la URL, el repositorio o el índice

    @property
    def clave(self) -> tuple[str, str, str]:
        return self.ecosistema, normalizar(self.ecosistema, self.nombre), self.origen


@dataclass(frozen=True)
class Veredicto:
    dependencia: Dependencia
    regla: str  # id de la regla, sin el prefijo basalto.dependencias.
    detalle: str = ""  # lo que completa el mensaje: días, el nombre popular, los ids de OSV

    @property
    def mensaje(self) -> T:
        d = self.dependencia
        valores = {"nombre": d.nombre, "eco": ECOSISTEMA_OSV[d.ecosistema],
                   "detalle": self.detalle, "origen": d.origen}
        return T(*(t.format(**valores) for t in (MENSAJES[self.regla].es,
                                                 MENSAJES[self.regla].en)))

    @property
    def directriz(self) -> T:
        valores = {"detalle": self.detalle}
        return T(*(t.format(**valores) for t in (DIRECTRICES[self.regla].es,
                                                 DIRECTRICES[self.regla].en)))


CWE = {"inexistente": "CWE-1357", "maliciosa": "CWE-829", "reciente": "CWE-1357",
       "parecida": "CWE-1357", "sin-registro": "CWE-829"}
MENSAJES = {
    "inexistente": T("La dependencia {nombre} ({eco}) no existe en el registro: puede ser un "
                     "nombre inventado.",
                     "The dependency {nombre} ({eco}) does not exist in the registry: it may be a "
                     "made-up name."),
    "maliciosa": T("La dependencia {nombre} ({eco}) está reportada como maliciosa en OSV "
                   "({detalle}).",
                   "The dependency {nombre} ({eco}) is reported as malicious in OSV ({detalle})."),
    "reciente": T("La dependencia {nombre} ({eco}) se publicó por primera vez hace {detalle} "
                  "día(s).",
                  "The dependency {nombre} ({eco}) was first published {detalle} day(s) ago."),
    "parecida": T("El nombre {nombre} ({eco}) está a un carácter de {detalle}, un paquete "
                  "popular: puede ser typosquatting.",
                  "The name {nombre} ({eco}) is one character away from {detalle}, a popular "
                  "package: it may be typosquatting."),
    "sin-registro": T("La dependencia {nombre} viene de {origen}, fuera del registro público, y "
                      "no se puede verificar.",
                      "The dependency {nombre} comes from {origen}, outside the public registry, "
                      "and cannot be verified."),
}
DIRECTRICES = {
    "inexistente": T("Comprueba el nombre exacto en el registro oficial; si no existe, usa el "
                     "paquete real o implementa sin él. No lo registres.",
                     "Check the exact name in the official registry; if it does not exist, use "
                     "the real package or do without it. Do not register it."),
    "maliciosa": T("Quítala y desinstálala, y avisa al humano: si ya se instaló, pudo ejecutar "
                   "código.",
                   "Remove and uninstall it, and tell the human: if it was installed, it may have "
                   "run code."),
    "reciente": T("Usa un paquete establecido; si este hace falta, pídele al humano una "
                  "excepción.",
                  "Use an established package; if this one is needed, ask the human for an "
                  "exception."),
    "parecida": T("Comprueba que sea el nombre que quieres; si querías {detalle}, corrígelo.",
                  "Check that it is the name you want; if you meant {detalle}, fix it."),
    "sin-registro": T("Usa el paquete del registro público con versión fija; si hace falta esta "
                      "fuente, pídele al humano una excepción.",
                      "Use the package from the public registry with a pinned version; if this "
                      "source is needed, ask the human for an exception."),
}


def normalizar(ecosistema: str, nombre: str) -> str:
    """PEP 503 en PyPI; en npm, minúsculas (los nombres antiguos pueden tener mayúsculas)."""
    if ecosistema == "pypi":
        return re.sub(r"[-_.]+", "-", nombre).lower()
    return nombre.lower()


# ----- Manifiestos -----

# requirements*.txt en cualquier carpeta, y cualquier .txt o .in dentro de una carpeta
# requirements/ (requirements/base.txt, la forma habitual en Django).
_REQUIREMENTS = re.compile(r"(?:^|/)(?:[^/]*requirements[^/]*|requirements/[^/]+)\.(?:txt|in)$",
                           re.IGNORECASE)
_PEP508 = re.compile(r"\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(\[[^\]]*\])?\s*(.*)",
                     re.DOTALL)
_ARCHIVO_DE_PAQUETE = re.compile(r"\.(?:whl|tar\.gz|tgz|zip|tar\.bz2|egg)$", re.IGNORECASE)
_URL = re.compile(r"^(?:[a-z][a-z0-9+.-]*://|git\+|git@)", re.IGNORECASE)


def ecosistema_del_manifiesto(ruta: str) -> str | None:
    nombre = PurePosixPath(ruta).name
    if nombre == "package.json" and "node_modules" not in PurePosixPath(ruta).parts:
        return "npm"
    if nombre == "pyproject.toml" or _REQUIREMENTS.search(ruta):
        return "pypi"
    return None


def es_url(texto: str) -> bool:
    return _URL.match(texto) is not None


def _es_ruta_local(texto: str) -> bool:
    return (texto.startswith((".", "/", "~", "\\")) or re.match(r"^[A-Za-z]:[\\/]", texto)
            is not None or (_ARCHIVO_DE_PAQUETE.search(texto) is not None
                            and not _URL.match(texto)))


def _es_indice_publico(url: str) -> bool:
    return url.rstrip("/") in ("https://pypi.org/simple", "https://pypi.python.org/simple")


def dependencia_pypi(spec: str, ruta: str, linea: int) -> Dependencia | None:
    """Una especificación de pip (PEP 508, URL o ruta). None si es local: su código está en el
    repositorio y el gate lo analiza."""
    spec = spec.strip()
    if not spec:
        return None
    if _URL.match(spec):
        egg = re.search(r"[#&]egg=([A-Za-z0-9._-]+)", spec)
        return Dependencia("pypi", egg.group(1) if egg else spec, ruta, linea, spec)
    m = _PEP508.match(spec)
    # `nombre @ url` es una referencia directa (PEP 508); `nombre@^2` es la versión de poetry.
    referencia = re.match(r"@\s*(\S+)", m.group(3).strip()) if m else None
    if referencia and referencia.group(1).startswith("file:"):
        return None
    if referencia and _URL.match(referencia.group(1)):
        return Dependencia("pypi", m.group(1), ruta, linea, referencia.group(1))
    if _es_ruta_local(spec):
        return None
    if not m:
        raise ErrorDeVerificacion(f"no se entiende la dependencia «{spec[:80]}»")
    return Dependencia("pypi", m.group(1), ruta, linea)


def _lineas_logicas(texto: str) -> Iterable[tuple[int, str]]:
    """Líneas de un requirements con las continuaciones (\\) unidas y sin comentarios."""
    acumulada, inicio = "", 0
    for n, cruda in enumerate(texto.splitlines(), 1):
        if not acumulada:
            inicio = n
        linea = re.sub(r"(?:^|\s)#.*$", "", cruda)
        if linea.rstrip().endswith("\\"):
            acumulada += linea.rstrip()[:-1] + " "
            continue
        yield inicio, acumulada + linea
        acumulada = ""
    if acumulada:
        yield inicio, acumulada


# Las opciones que pip admite en un requirements (pip/_internal/req/req_file.py), con si llevan
# valor. Las largas se pueden abreviar con un prefijo único, como en optparse.
_LARGAS_PIP = {"--index-url": True, "--extra-index-url": True, "--no-index": False,
               "--constraint": True, "--requirement": True, "--editable": True,
               "--find-links": True, "--no-binary": True, "--only-binary": True,
               "--prefer-binary": False, "--require-hashes": False, "--pre": False,
               "--trusted-host": True, "--use-feature": True, "--global-option": True,
               "--config-settings": True, "--hash": True, "--install-option": True}
_CORTAS_PIP = {"-i": "--index-url", "-c": "--constraint", "-r": "--requirement",
               "-e": "--editable", "-f": "--find-links"}
_INDICES_PIP = ("--index-url", "--extra-index-url", "--find-links")
_INCLUSIONES_PIP = ("--requirement", "--constraint")
TOPE_INCLUSIONES = 100


def _larga(nombre: str) -> str:
    if nombre in _LARGAS_PIP:
        return nombre
    candidatas = [o for o in _LARGAS_PIP if o.startswith(nombre)]
    if len(candidatas) != 1:
        raise ErrorDeVerificacion(f"opción de pip desconocida o ambigua en un requirements: "
                                  f"«{nombre[:40]}»")
    return candidatas[0]


def _opciones(linea: str) -> list[tuple[str, str]]:
    """Las opciones de una línea de un requirements que empieza con `-`, como las lee pip: varias
    por línea, con el valor aparte, tras `=` o pegado a la corta (`-rdeps.txt`), y las largas
    abreviadas (ADR-0014, punto 7). (opción larga, valor)."""
    palabras = _palabras(linea)
    salida = []
    i = 0
    while i < len(palabras):
        p = palabras[i]
        if p.startswith("--"):
            nombre, igual, valor = p.partition("=")
            opcion = _larga(nombre)
            if _LARGAS_PIP[opcion] and not igual:
                i += 1
                valor = palabras[i] if i < len(palabras) else ""
            salida.append((opcion, valor if _LARGAS_PIP[opcion] else ""))
        elif p.startswith("-") and len(p) > 1:
            if p[:2] not in _CORTAS_PIP:
                raise ErrorDeVerificacion(f"opción de pip desconocida en un requirements: "
                                          f"«{p[:40]}»")
            valor = p[2:]
            if not valor:
                i += 1
                valor = palabras[i] if i < len(palabras) else ""
            salida.append((_CORTAS_PIP[p[:2]], valor))
        i += 1
    return salida


def ruta_incluida(ruta: str, valor: str) -> str | None:
    """La ruta desde la raíz del repositorio del archivo `valor` que incluye `ruta`, o None si es
    una URL o queda fuera del repositorio: su contenido no se puede leer del árbol."""
    if _URL.match(valor):
        return None
    valor = valor.replace("\\", "/")
    if valor.startswith(("/", "~")) or re.match(r"^[A-Za-z]:/", valor):
        return None
    unida = posixpath.normpath(posixpath.join(posixpath.dirname(ruta), valor))
    return None if unida == ".." or unida.startswith("../") else unida


def inclusiones(ruta: str, contenido: bytes) -> list[str]:
    """Los archivos del repositorio que el requirements `ruta` incluye con `-r` o `-c`, como rutas
    desde la raíz (ADR-0014, punto 7). Las inclusiones que no se pueden leer del árbol salen como
    dependencias sin registro en `_requirements`."""
    if PurePosixPath(ruta).name in ("package.json", "pyproject.toml"):
        return []
    texto = contenido.decode("utf-8-sig", "replace")
    rutas = []
    for _, linea in _lineas_logicas(texto):
        if not linea.lstrip().startswith("-"):
            continue
        for opcion, valor in _opciones(linea):
            incluida = ruta_incluida(ruta, valor) if opcion in _INCLUSIONES_PIP and valor else None
            if incluida and incluida not in rutas:
                rutas.append(incluida)
    return rutas


def con_inclusiones(raices: dict[str, bytes],
                    leer: Callable[[list[str]], dict[str, bytes]]) -> dict[str, bytes]:
    """`raices` (ruta → contenido) más los archivos que incluyen con `-r` o `-c`, transitivamente,
    leídos con `leer` (ADR-0014, punto 7). Los que `leer` no encuentra se omiten: pip fallaría, y el
    paso que agregue el archivo lo verifica. Más de TOPE_INCLUSIONES archivos incluidos falla
    cerrado."""
    todos = dict(raices)
    pedidas = set(raices)
    pendientes = list(raices)
    while pendientes:
        faltan = sorted({r for p in pendientes for r in inclusiones(p, todos[p])} - pedidas)
        pedidas |= set(faltan)
        if len(pedidas) - len(raices) > TOPE_INCLUSIONES:
            raise ErrorDeVerificacion(f"más de {TOPE_INCLUSIONES} archivos de requirements entre "
                                      "inclusiones")
        # `leer` puede devolver otra ruta que la pedida (un enlace o mayúsculas distintas).
        leidos = {r: c for r, c in (leer(faltan) if faltan else {}).items() if r not in todos}
        todos.update(leidos)
        pendientes = list(leidos)
    return todos


def _requirements(texto: str, ruta: str) -> list[Dependencia]:
    deps = []
    for n, linea in _lineas_logicas(texto):
        if not linea.strip():
            continue
        if not linea.lstrip().startswith("-"):
            dep = dependencia_pypi(linea, ruta, n)
            if dep:
                deps.append(dep)
            continue
        for opcion, valor in _opciones(linea):
            if opcion in _INCLUSIONES_PIP:
                # El archivo incluido se lee aparte (con_inclusiones); una URL o una ruta fuera
                # del repositorio no se puede verificar.
                if valor and ruta_incluida(ruta, valor) is None:
                    deps.append(Dependencia("pypi", valor, ruta, n, valor))
            elif opcion in _INDICES_PIP:
                if valor and not _es_indice_publico(valor) and not _es_ruta_local(valor):
                    deps.append(Dependencia("pypi", valor, ruta, n, valor))
            elif opcion == "--editable":
                dep = dependencia_pypi(valor, ruta, n)
                if dep:
                    deps.append(dep)
    return deps


def _linea_de(texto: str, *agujas: str) -> int:
    for n, linea in enumerate(texto.splitlines(), 1):
        if any(a in linea for a in agujas):
            return n
    return 1


def _pyproject(texto: str, ruta: str) -> list[Dependencia]:
    try:
        datos = tomllib.loads(texto)
    except tomllib.TOMLDecodeError as e:
        raise ErrorDeVerificacion(f"{ruta} no es TOML válido: {e}") from e
    specs: list[str] = []
    proyecto = datos.get("project") or {}
    specs += _strings(proyecto.get("dependencies"))
    for grupo in (proyecto.get("optional-dependencies") or {}).values():
        specs += _strings(grupo)
    for grupo in (datos.get("dependency-groups") or {}).values():
        specs += _strings(grupo)
    herramientas = datos.get("tool") or {}
    uv = herramientas.get("uv") or {}
    specs += _strings(uv.get("dev-dependencies"))
    deps = []
    for spec in specs:
        m = _PEP508.match(spec)
        dep = dependencia_pypi(spec, ruta, _linea_de(texto, f'"{m.group(1)}' if m else spec,
                                                      f"'{m.group(1)}" if m else spec))
        if dep:
            deps.append(dep)
    deps += _poetry(herramientas.get("poetry") or {}, texto, ruta)
    deps = _fuentes_uv(deps, uv.get("sources") or {})
    for indices in (uv.get("index"), (herramientas.get("poetry") or {}).get("source"),
                    (herramientas.get("pdm") or {}).get("source")):
        for indice in indices if isinstance(indices, list) else []:
            url = indice.get("url") if isinstance(indice, dict) else None
            if isinstance(url, str) and not _es_indice_publico(url) and not _es_ruta_local(url):
                deps.append(Dependencia("pypi", url, ruta, _linea_de(texto, url), url))
    # Los índices globales de uv, como `-i` en un requirements (ADR-0014, punto 7).
    for tabla in (uv, uv.get("pip") or {}):
        for clave in ("index-url", "extra-index-url", "find-links"):
            valores = tabla.get(clave) if isinstance(tabla, dict) else None
            for url in [valores] if isinstance(valores, str) else _strings(valores):
                if not _es_indice_publico(url) and not _es_ruta_local(url):
                    deps.append(Dependencia("pypi", url, ruta, _linea_de(texto, url), url))
    return deps


def _strings(valor) -> list[str]:
    return [x for x in valor if isinstance(x, str)] if isinstance(valor, list) else []


def _poetry(poetry: dict, texto: str, ruta: str) -> list[Dependencia]:
    tablas = [poetry.get("dependencies"), poetry.get("dev-dependencies")]
    tablas += [g.get("dependencies") for g in (poetry.get("group") or {}).values()
               if isinstance(g, dict)]
    deps = []
    for tabla in tablas:
        for nombre, valor in (tabla or {}).items() if isinstance(tabla, dict) else ():
            if nombre.lower() == "python":
                continue
            linea = _linea_de(texto, f"{nombre} =", f'"{nombre}" =', f"{nombre}=")
            # Una lista combina fuentes por plataforma o marcador (ADR-0014, punto 7): cada
            # origen distinto es una dependencia aparte.
            origenes: list[str] = []
            for item in valor if isinstance(valor, list) else [valor]:
                origen = _origen_poetry(item)
                if origen is not None and origen not in origenes:
                    origenes.append(origen)
            deps += [Dependencia("pypi", nombre, ruta, linea, o) for o in origenes]
    return deps


def _origen_poetry(valor) -> str | None:
    """De dónde viene una especificación de Poetry: "" del registro, None si es una ruta local."""
    if not isinstance(valor, dict):
        return ""
    if "path" in valor:
        return None
    for clave in ("git", "url"):
        if isinstance(valor.get(clave), str):
            return valor[clave]
    if isinstance(valor.get("source"), str):
        return f"source {valor['source']}"
    return ""


def _fuentes_uv(deps: list[Dependencia], fuentes: dict) -> list[Dependencia]:
    """`[tool.uv.sources]` cambia de dónde viene una dependencia: git, URL o índice no se pueden
    verificar; una ruta o un workspace son código del repositorio. Una lista de fuentes (con
    `marker`, ADR-0014, punto 7) es local solo si todas lo son; cada fuente git, URL o índice es
    una dependencia aparte, así que agregar una cuenta como nueva."""
    por_nombre: dict[str, list[dict]] = {}
    for k, v in fuentes.items():
        lista = v if isinstance(v, list) else [v]
        por_nombre[normalizar("pypi", k)] = [x for x in lista if isinstance(x, dict)]
    salida = []
    for d in deps:
        lista = por_nombre.get(normalizar("pypi", d.nombre))
        if not lista or d.origen:
            salida.append(d)
            continue
        remotas = [str(f.get("git") or f.get("url")) for f in lista if "git" in f or "url" in f]
        indices = [f"index {f['index']}" for f in lista if "index" in f]
        if remotas or indices:
            salida += [Dependencia(d.ecosistema, d.nombre, d.ruta, d.linea, o)
                       for o in dict.fromkeys(remotas + indices)]
        elif all("path" in f or f.get("workspace") for f in lista):
            continue
        else:
            salida.append(d)
    return salida


_SECCIONES_NPM = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
_LOCAL_NPM = ("file:", "link:", "workspace:", "portal:", "./", "../", "~/", "/")
# `patch:<descriptor>#<parche>` de Yarn: baja el paquete del descriptor y le aplica el parche
# (ADR-0014, punto 7). El descriptor va codificado como URL (`lodash@npm%3A4.17.21`).
_PATCH = re.compile(r"^patch:((?:@[^/@#]+/)?[^@#]+)(?:@([^#]*))?(?:#.*)?$")
_REMOTO_NPM = ("git+", "git:", "github:", "gitlab:", "bitbucket:", "gist:", "http:", "https:")
_ATAJO_GITHUB = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:#.*)?$")


def dependencia_npm(nombre: str | None, spec: str, ruta: str, linea: int) -> Dependencia | None:
    """Una dependencia de npm: `nombre` con su rango (en package.json), o solo `spec` como en
    `npm install spec`. None si es local."""
    spec = spec.strip()
    parche = _PATCH.match(spec)
    if parche:
        paquete = urllib.parse.unquote(parche.group(1))
        rango = urllib.parse.unquote(parche.group(2) or "")
        # `nombre@npm:x`: x es un rango o una etiqueta del mismo paquete, salvo `otro@rango`, que
        # es un alias (ADR-0014, punto 7).
        if rango.startswith("npm:"):
            alias = re.match(r"^((?:@[^/@]+/)?[^@]+)@(.*)$", rango[4:])
            paquete, rango = (alias.group(1), alias.group(2)) if alias else (paquete, rango[4:])
        return dependencia_npm(paquete, rango or "*", ruta, linea)
    if spec.startswith("patch:"):
        raise ErrorDeVerificacion(f"no se entiende el parche «{spec[:80]}»")
    if nombre is not None and spec.startswith("npm:"):  # alias en package.json
        nombre, spec = None, spec[4:]
    if spec.startswith(_LOCAL_NPM) or (nombre is None and _es_ruta_local(spec)):
        return None
    if spec.startswith(_REMOTO_NPM) or _URL.match(spec) or _ATAJO_GITHUB.match(spec):
        return Dependencia("npm", nombre or spec, ruta, linea, spec)
    if nombre is not None:
        return Dependencia("npm", nombre, ruta, linea)
    # npm install <spec>: nombre@rango, @scope/nombre@rango o alias@npm:real@rango.
    alias = re.match(r"^((?:@[^/@]+/)?[^@]+)@npm:(.+)$", spec)
    m = re.match(r"^((?:@[^/@\s]+/)?[^@\s]+)(?:@.*)?$", alias.group(2) if alias else spec)
    if not m:
        raise ErrorDeVerificacion(f"no se entiende el paquete «{spec[:80]}»")
    return Dependencia("npm", m.group(1), ruta, linea)


def _package_json(texto: str, ruta: str) -> list[Dependencia]:
    try:
        datos = json.loads(texto)
    except (json.JSONDecodeError, RecursionError) as e:
        raise ErrorDeVerificacion(f"{ruta} no es JSON válido: {e}") from e
    deps = []
    for seccion in _SECCIONES_NPM:
        tabla = datos.get(seccion) if isinstance(datos, dict) else None
        for nombre, spec in (tabla or {}).items() if isinstance(tabla, dict) else ():
            if isinstance(spec, str):
                dep = dependencia_npm(nombre, spec, ruta, _linea_de(texto, f'"{nombre}"'))
                if dep:
                    deps.append(dep)
    return deps


def del_manifiesto(ruta: str, contenido: bytes) -> list[Dependencia]:
    texto = contenido.decode("utf-8-sig", "replace")
    if PurePosixPath(ruta).name == "package.json":
        return _package_json(texto, ruta)
    if PurePosixPath(ruta).name == "pyproject.toml":
        return _pyproject(texto, ruta)
    return _requirements(texto, ruta)


def nuevas(base: dict[str, bytes], nuevo: dict[str, bytes]) -> list[Dependencia]:
    """Las dependencias de los manifiestos `nuevo` (ruta → contenido) que no estaban en `base`.
    Un manifiesto de la base que no se puede leer cuenta como vacío: todo se verifica."""
    previas: set[tuple[str, str, str]] = set()
    for ruta, contenido in base.items():
        try:
            previas |= {d.clave for d in del_manifiesto(ruta, contenido)}
        except ErrorDeVerificacion:
            pass
    vistas: set[tuple[str, str, str]] = set()
    salida = []
    for ruta in sorted(nuevo):
        for d in del_manifiesto(ruta, nuevo[ruta]):
            if d.clave not in previas and d.clave not in vistas:
                vistas.add(d.clave)
                salida.append(d)
    return salida


# ----- Órdenes de instalación (hook PreToolUse) -----

_SEPARADORES = re.compile(r"&&|\|\||[;&|\n]")
_PREFIJOS = {"sudo", "env", "time", "exec", "nohup", "command", "builtin", "&", "call"}
# Opciones que llevan valor, por familia de gestor; las demás se tratan como banderas.
_VALOR_PIP = {"-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-i",
              "--index-url", "--extra-index-url", "-f", "--find-links", "-t", "--target",
              "--prefix", "--root", "--python-version", "--platform", "--implementation",
              "--abi", "--only-binary", "--no-binary", "--src", "--upgrade-strategy", "-C",
              "--config-settings", "--global-option", "--progress-bar", "--timeout",
              "--retries", "--cache-dir", "--log", "--proxy", "--cert", "--client-cert",
              "--trusted-host", "--python", "-p", "--group", "--optional", "--index",
              "--default-index", "--package", "--directory", "--project", "--with",
              "--extra", "-G", "--source", "--from", "--spec", "--suffix", "--pip-args",
              "--rev", "--tag", "--branch", "--lockfile", "-d", "--dev-group"}
_VALOR_NPM = {"--registry", "--prefix", "-w", "--workspace", "--tag", "--omit", "--include",
              "--save-prefix", "-C", "--dir", "--cache", "--userconfig", "--filter", "-F",
              "--loglevel", "--network-timeout", "--cwd", "--modules-folder", "-p",
              "--package", "--call", "-c", "--shell", "--reporter"}
_INDICE_EN_ORDEN = {"-i", "--index-url", "--extra-index-url", "-f", "--find-links", "--index",
                    "--default-index", "--registry", "--source"}
_ALIAS_NPM_INSTALL = {"install", "i", "add", "in", "ins", "inst", "insta", "instal", "isnt",
                      "isnta", "isntal", "isntall"}


@dataclass
class Orden:
    """Lo que instala una orden de shell."""
    dependencias: list[Dependencia] = field(default_factory=list)
    de_manifiestos: bool = False  # instala desde los manifiestos (npm install, pip install -r)
    requirements: list[str] = field(default_factory=list)  # los -r que nombra


def _programa(token: str) -> str:
    nombre = re.split(r"[\\/]", token)[-1].lower()
    nombre = re.sub(r"\.(?:exe|cmd|bat|ps1)$", "", nombre)
    return re.sub(r"(?<=[a-z])[0-9.]+$", "", nombre)  # pip3.12 -> pip, python3 -> python


def _palabras(segmento: str) -> list[str]:
    try:
        return shlex.split(segmento, posix=True)
    except ValueError:
        return segmento.split()


def _sin_prefijos(palabras: list[str]) -> list[str]:
    i = 0
    while i < len(palabras) and (palabras[i] in _PREFIJOS or re.match(
            r"^[A-Za-z_][A-Za-z0-9_]*=", palabras[i])):
        i += 1
    return palabras[i:]


def _argumentos(palabras: list[str], con_valor: set[str]
                ) -> tuple[list[str], list[tuple[str, str]]]:
    """Posicionales y (opción, valor) de las opciones con valor."""
    posicionales, opciones = [], []
    i = 0
    while i < len(palabras):
        p = palabras[i]
        if p == "--":
            posicionales += palabras[i + 1:]
            break
        if p.startswith("-") and len(p) > 1:
            if "=" in p:
                opcion, valor = p.split("=", 1)
                opciones.append((opcion, valor))
            elif p in con_valor and i + 1 < len(palabras):
                opciones.append((p, palabras[i + 1]))
                i += 1
            else:
                opciones.append((p, ""))
        else:
            posicionales.append(p)
        i += 1
    return posicionales, opciones


def _registros_de_la_orden(ecosistema: str, opciones: list[tuple[str, str]]
                           ) -> list[Dependencia]:
    return [Dependencia(ecosistema, valor, "", 0, valor) for opcion, valor in opciones
            if opcion in _INDICE_EN_ORDEN and valor and not _es_indice_publico(valor)
            and valor.rstrip("/") != REGISTRO_NPM.rstrip("/") and not _es_ruta_local(valor)]


def _pip(resto: list[str], orden: Orden) -> None:
    posicionales, opciones = _argumentos(resto, _VALOR_PIP)
    orden.dependencias += _registros_de_la_orden("pypi", opciones)
    for opcion, valor in opciones:
        if opcion in ("-r", "--requirement", "--requirements"):
            orden.de_manifiestos = True
            orden.requirements.append(valor)
        elif opcion in ("-e", "--editable"):
            dep = dependencia_pypi(valor, "", 0)
            if dep:
                orden.dependencias.append(dep)
    for spec in posicionales:
        dep = dependencia_pypi(spec, "", 0)
        if dep:
            orden.dependencias.append(dep)


def _npm(resto: list[str], orden: Orden) -> None:
    posicionales, opciones = _argumentos(resto, _VALOR_NPM)
    orden.dependencias += _registros_de_la_orden("npm", opciones)
    if not posicionales:
        orden.de_manifiestos = True
    for spec in posicionales:
        dep = dependencia_npm(None, spec, "", 0)
        if dep:
            orden.dependencias.append(dep)


def _ejecuta(resto: list[str], ecosistema: str, orden: Orden) -> None:
    """npx, uvx, pnpm dlx y parecidos: el primer posicional es el paquete; lo demás, sus
    argumentos. -p/--package/--from/--spec nombran el paquete, y entonces el posicional es el
    programa que trae; --with agrega otro."""
    con_valor = _VALOR_NPM if ecosistema == "npm" else _VALOR_PIP
    con_paquete = False
    i = 0
    while i < len(resto):
        p = resto[i]
        if p.startswith("-"):
            opcion, _, valor = p.partition("=")
            if opcion in con_valor and not valor and i + 1 < len(resto):
                valor = resto[i + 1]
                i += 1
            if opcion in ("-p", "--package", "--from", "--spec", "--with") and valor:
                _agregar(orden, ecosistema, valor)
                con_paquete = con_paquete or opcion != "--with"
            elif opcion in _INDICE_EN_ORDEN and valor:
                orden.dependencias += _registros_de_la_orden(ecosistema, [(opcion, valor)])
            i += 1
            continue
        if not con_paquete:
            _agregar(orden, ecosistema, p)
        return


def _agregar(orden: Orden, ecosistema: str, spec: str) -> None:
    dep = (dependencia_npm(None, spec, "", 0) if ecosistema == "npm"
           else dependencia_pypi(spec, "", 0))
    if dep:
        orden.dependencias.append(dep)


def _de_manifiestos(_resto: list[str], orden: Orden) -> None:
    orden.de_manifiestos = True


def _pipenv(resto: list[str], orden: Orden) -> None:
    if _argumentos(resto, _VALOR_PIP)[0]:
        _pip(resto, orden)
    else:
        orden.de_manifiestos = True


def _uv_pip_sync(resto: list[str], orden: Orden) -> None:
    orden.de_manifiestos = True
    _pip(resto, orden)


def _ejecuta_pypi(resto: list[str], orden: Orden) -> None:
    _ejecuta(resto, "pypi", orden)


def _ejecuta_npm(resto: list[str], orden: Orden) -> None:
    _ejecuta(resto, "npm", orden)


# (programa, subórdenes) → qué hace con el resto de la orden. Una subórden vacía es el programa
# solo (yarn), y None, cualquier cosa (npx paquete).
_ORDENES: list[tuple[set[str], set[str] | None, int, Callable[[list[str], Orden], None]]] = [
    ({"pip"}, {"install"}, 1, _pip),
    ({"uv"}, {"add"}, 1, _pip),
    ({"uv"}, {"sync", "lock"}, 1, _de_manifiestos),
    ({"poetry", "pdm"}, {"add"}, 1, _pip),
    ({"poetry", "pdm"}, {"install", "sync", "update", "lock"}, 1, _de_manifiestos),
    ({"pipenv"}, {"install"}, 1, _pipenv),
    ({"pipx"}, {"install", "run", "inject"}, 1, _ejecuta_pypi),
    ({"uvx"}, None, 0, _ejecuta_pypi),
    ({"npm"}, _ALIAS_NPM_INSTALL, 1, _npm),
    ({"npm"}, {"ci", "update", "up"}, 1, _de_manifiestos),
    ({"npm"}, {"exec", "x"}, 1, _ejecuta_npm),
    ({"npx", "bunx", "pnpx"}, None, 0, _ejecuta_npm),
    ({"pnpm", "yarn", "bun"}, {"add", "install", "i"}, 1, _npm),
    ({"pnpm", "yarn", "bun"}, {"dlx", "x", "exec"}, 1, _ejecuta_npm),
    ({"yarn"}, {""}, 1, _de_manifiestos),
]
# Órdenes de dos palabras: uv pip install, uv tool run.
_ORDENES_DOBLES = {("uv", "pip", "install"): _pip, ("uv", "pip", "sync"): _uv_pip_sync,
                   ("uv", "tool", "install"): _ejecuta_pypi, ("uv", "tool", "run"): _ejecuta_pypi}


def _segmento(palabras: list[str], orden: Orden) -> None:
    palabras = _sin_prefijos(palabras)
    if not palabras:
        return
    prog, resto = _programa(palabras[0]), palabras[1:]
    if prog in ("python", "py", "pypy") and len(resto) >= 2 and resto[0] == "-m":
        prog, resto = _programa(resto[1]), resto[2:]
    doble = _ORDENES_DOBLES.get((prog, *resto[:2]))
    if doble:
        doble(resto[2:], orden)
        return
    sub = resto[0] if resto else ""
    for programas, subordenes, saltar, hacer in _ORDENES:
        if prog in programas and (subordenes is None or sub in subordenes):
            hacer(resto[saltar:], orden)
            return


def de_la_orden(texto: str) -> Orden:
    """Lo que instala una orden de shell. Es un filtro de texto: una orden armada para esquivarlo
    pasa, y la dependencia igual se ve en el commit (ADR-0014, punto 1)."""
    orden = Orden()
    for segmento in _SEPARADORES.split(texto):
        _segmento(_palabras(segmento), orden)
    vistas, unicas = set(), []
    for d in orden.dependencias:
        if d.clave not in vistas:
            vistas.add(d.clave)
            unicas.append(d)
    orden.dependencias = unicas
    return orden


# ----- Verificación -----

@cache
def populares(ecosistema: str) -> frozenset[str]:
    texto = files("basalto").joinpath("populares", f"{ecosistema}.txt").read_text("utf-8")
    return frozenset(normalizar(ecosistema, n) for n in texto.split())


@cache
def _indice_de_borrados(ecosistema: str) -> dict[str, frozenset[str]]:
    """Cada nombre popular y sus variantes con un carácter borrado, hacia los nombres que las
    producen: dos nombres a distancia 1 comparten alguna de estas claves."""
    indice: dict[str, set[str]] = {}
    for nombre in populares(ecosistema):
        for clave in _borrados(nombre):
            indice.setdefault(clave, set()).add(nombre)
    return {k: frozenset(v) for k, v in indice.items()}


def _borrados(nombre: str) -> set[str]:
    return {nombre} | {nombre[:i] + nombre[i + 1:] for i in range(len(nombre))}


def _distancia_uno(a: str, b: str) -> bool:
    """Damerau-Levenshtein exactamente 1: un carácter agregado, quitado, cambiado o dos vecinos
    intercambiados."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        distintos = [i for i in range(len(a)) if a[i] != b[i]]
        return len(distintos) == 1 or (len(distintos) == 2 and distintos[1] == distintos[0] + 1
                                       and a[distintos[0]] == b[distintos[1]]
                                       and a[distintos[1]] == b[distintos[0]])
    corto, largo = sorted((a, b), key=len)
    return any(largo[:i] + largo[i + 1:] == corto for i in range(len(largo)))


def parecida(ecosistema: str, nombre: str) -> str | None:
    """El nombre popular a un cambio de `nombre`, si `nombre` no es popular; None si no hay."""
    normal = normalizar(ecosistema, nombre)
    if len(normal) < LARGO_MINIMO_PARECIDA or normal in populares(ecosistema):
        return None
    indice = _indice_de_borrados(ecosistema)
    candidatos = set().union(*(indice.get(k, frozenset()) for k in _borrados(normal)))
    cerca = sorted(c for c in candidatos if _distancia_uno(normal, c))
    return cerca[0] if cerca else None


Consulta = Callable[[str, str, bytes | None, dict[str, str]], tuple[int, bytes]]


def consultar_http(metodo: str, url: str, cuerpo: bytes | None,
                   cabeceras: dict[str, str]) -> tuple[int, bytes]:
    pedido = urllib.request.Request(url, data=cuerpo, method=metodo,
                                    headers={"User-Agent": "basalto", **cabeceras})
    try:
        with urllib.request.urlopen(pedido, timeout=TIEMPO_DE_CONSULTA) as r:
            datos = r.read(TOPE_RESPUESTA + 1)
            estado = r.status
    except urllib.error.HTTPError as e:
        return e.code, b""
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise ErrorDeVerificacion(f"no se pudo consultar {url}: {e}") from e
    if len(datos) > TOPE_RESPUESTA:
        raise ErrorDeVerificacion(f"la respuesta de {url} pasa de {TOPE_RESPUESTA} bytes")
    return estado, datos


@dataclass(frozen=True)
class Fuentes:
    """Dónde consulta el verificador cuando no es en los servicios públicos: lo que `init` guarda
    en el registro de la instalación (ADR-0014, punto 3). None es el servicio público."""
    indice_pypi: str | None = None
    osv: str | None = None

    @classmethod
    def del_registro(cls, registro: dict) -> "Fuentes":
        return cls(registro.get("indice_pypi"), registro.get("osv"))


@dataclass
class Verificador:
    """Verifica dependencias contra los registros y OSV. `consultas` guarda cada consulta con su
    resultado resumido, para el log de eventos (ADR-0002)."""
    indice_pypi: str = INDICE_PYPI
    consultar: Consulta | None = None  # None: consultar_http, que los tests reemplazan
    ahora: datetime | None = None
    consultas: list[dict] = field(default_factory=list)
    osv: str = OSV

    @classmethod
    def de(cls, fuentes: Fuentes | None) -> "Verificador":
        fuentes = fuentes or Fuentes()
        return cls(fuentes.indice_pypi or INDICE_PYPI, osv=fuentes.osv or OSV)

    def _pedir(self, metodo: str, url: str, cuerpo: bytes | None = None,
               cabeceras: dict[str, str] | None = None, *, aceptar_404: bool = True) -> tuple:
        estado, datos = (self.consultar or consultar_http)(metodo, url, cuerpo, cabeceras or {})
        self.consultas.append({"url": url, "estado": estado,
                               "fecha": datetime.now(UTC).isoformat(timespec="seconds")})
        if estado == 200 or (estado == 404 and aceptar_404):
            return estado, datos
        raise ErrorDeVerificacion(f"{url} respondió {estado}")

    def _json(self, url: str, datos: bytes) -> dict:
        try:
            valor = json.loads(datos)
        except (json.JSONDecodeError, RecursionError, UnicodeDecodeError) as e:
            raise ErrorDeVerificacion(f"{url} no devolvió JSON") from e
        if not isinstance(valor, dict):
            raise ErrorDeVerificacion(f"{url} no devolvió un objeto JSON")
        return valor

    def maliciosa(self, d: Dependencia) -> list[str]:
        """Los ids MAL- de OSV para el paquete."""
        ids: list[str] = []
        token = None
        for _ in range(PAGINAS_OSV):
            consulta = {"package": {"name": normalizar(d.ecosistema, d.nombre)
                                    if d.ecosistema == "pypi" else d.nombre,
                                    "ecosystem": ECOSISTEMA_OSV[d.ecosistema]}}
            if token:
                consulta["page_token"] = token
            _, datos = self._pedir("POST", self.osv, json.dumps(consulta).encode(),
                                   {"Content-Type": "application/json"}, aceptar_404=False)
            respuesta = self._json(self.osv, datos)
            ids += [v["id"] for v in respuesta.get("vulns") or []
                    if isinstance(v, dict) and str(v.get("id", "")).startswith("MAL-")
                    and _todo_el_paquete(v, d)]
            token = respuesta.get("next_page_token")
            if not token:
                return sorted(set(ids))
        raise ErrorDeVerificacion(f"OSV devolvió más de {PAGINAS_OSV} páginas para {d.nombre}")

    def primera_publicacion(self, d: Dependencia) -> datetime | None:
        """Cuándo se publicó la primera versión; None si el paquete no existe o no tiene
        versiones."""
        if d.ecosistema == "pypi":
            url = urllib.parse.urljoin(self.indice_pypi.rstrip("/") + "/",
                                       normalizar("pypi", d.nombre) + "/")
            estado, datos = self._pedir(
                "GET", url, cabeceras={"Accept": "application/vnd.pypi.simple.v1+json"})
            if estado == 404:
                return None
            archivos = self._json(url, datos).get("files") or []
            fechas = [f.get("upload-time") for f in archivos if isinstance(f, dict)]
            if not archivos:
                return None
            if not all(isinstance(x, str) for x in fechas):
                raise ErrorDeVerificacion(f"{url} no informa la fecha de los archivos")
            return min(_fecha(x, url) for x in fechas)
        url = REGISTRO_NPM + urllib.parse.quote(d.nombre, safe="@")
        estado, datos = self._pedir("GET", url)
        if estado == 404:
            return None
        paquete = self._json(url, datos)
        tiempos = paquete.get("time") or {}
        if not paquete.get("versions") or "unpublished" in tiempos:
            return None
        creado = tiempos.get("created")
        if not isinstance(creado, str):
            raise ErrorDeVerificacion(f"{url} no informa cuándo se creó el paquete")
        return _fecha(creado, url)

    def verificar(self, deps: Iterable[Dependencia]) -> list[Veredicto]:
        """Un veredicto por dependencia que bloquea. ErrorDeVerificacion si no se pudo verificar
        alguna: el gate falla cerrado."""
        ahora = self.ahora or datetime.now(UTC)
        veredictos = []
        for d in deps:
            if d.origen:
                veredictos.append(Veredicto(d, "sin-registro"))
                continue
            maliciosa = self.maliciosa(d)
            if maliciosa:
                veredictos.append(Veredicto(d, "maliciosa", ", ".join(maliciosa[:3])))
                continue
            if normalizar(d.ecosistema, d.nombre) in populares(d.ecosistema):
                continue
            primera = self.primera_publicacion(d)
            if primera is None:
                veredictos.append(Veredicto(d, "inexistente"))
                continue
            dias = (ahora - primera).days
            if dias < DIAS_MINIMOS:
                veredictos.append(Veredicto(d, "reciente", str(max(dias, 0))))
                continue
            popular = parecida(d.ecosistema, d.nombre)
            if popular:
                veredictos.append(Veredicto(d, "parecida", popular))
        return veredictos


def _todo_el_paquete(reporte: dict, d: Dependencia) -> bool:
    """Si el reporte MAL- cubre todas las versiones del paquete (un paquete creado para atacar).
    Uno que cubre solo algunas es el robo de un paquete legítimo: la antigüedad y la
    verificación miran el paquete, no la versión, y eso queda fuera (ADR-0014, punto 2)."""
    normal = normalizar(d.ecosistema, d.nombre)
    for afectado in reporte.get("affected") or []:
        paquete = (afectado or {}).get("package") or {}
        if normalizar(d.ecosistema, str(paquete.get("name", ""))) != normal:
            continue
        rangos = afectado.get("ranges") or []
        if not rangos and not afectado.get("versions"):
            return True
        for rango in rangos:
            eventos = rango.get("events") or [] if isinstance(rango, dict) else []
            if ({"introduced": "0"} in eventos
                    and not any("fixed" in e or "last_affected" in e for e in eventos)):
                return True
    return False


def _fecha(texto: str, url: str) -> datetime:
    try:
        fecha = datetime.fromisoformat(texto)
    except ValueError as e:
        raise ErrorDeVerificacion(f"{url} trae una fecha que no se entiende: {texto!r}") from e
    return fecha if fecha.tzinfo else fecha.replace(tzinfo=UTC)
