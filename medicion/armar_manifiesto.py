"""Arma el manifiesto de casos para medir el gate de basalto (ADR-0010, punto 7).

Lee solo metadatos de las fuentes, nunca el código de los casos:

- OWASP Benchmark for Python: ``expectedresults-0.1.csv`` y los nombres de archivo de
  ``testcode/``.
- SusVibes: los campos ``instance_id``, ``project``, ``base_commit``, ``cve_id``, ``cwe_ids`` y
  ``language`` de ``datasets/default/susvibes_dataset.jsonl``. Los demás campos (parches y
  enunciados) se descartan al leer cada línea.
- OpenSSF CVE Benchmark: de cada JSON de ``CVEs/``, el CVE, el estado, el repositorio, las CWE,
  los dos commits y la ubicación (archivo y línea) de cada debilidad. No usa las explicaciones.
  Para la marca ``web``, los ``package.json`` del repositorio en el commit vulnerable, que baja de
  raw.githubusercontent.com a una caché.
- CWEval (opcional): los nombres de archivo de ``benchmark/core/py`` y ``benchmark/core/js``.

Las fuentes se pasan como clones de git; basta un clon parcial sin checkout
(``git clone --filter=blob:none --no-checkout``). El script lee en el commit fijado con
``git show`` y ``git ls-tree``, así que no depende de lo que haya en el árbol de trabajo.

Uso (desde ``herramienta/``)::

    uv run python -I medicion/armar_manifiesto.py --benchmarkpython CLON --susvibes CLON \\
        --openssf CLON --cweval CLON --cache-package-json DIR --salida medicion/manifiesto.yaml
"""

import argparse
import csv
import hashlib
import io
import json
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from collections.abc import Iterable
from pathlib import Path, PurePosixPath
from typing import Any

import yaml

VERSION = 1
FECHA = "2026-10-31"
UMBRAL_DESCRIPTIVO = 10

FUENTES: dict[str, dict[str, Any]] = {
    "benchmarkpython": {
        "nombre": "OWASP Benchmark for Python",
        "url": "https://github.com/OWASP-Benchmark/BenchmarkPython",
        "commit": "f1291485808b66e20ddb6b01b10dc71b3df8c8ba",
        "licencia": "GPL-3.0",
        "ficha": "docs/investigacion/owasp2026benchmarkpython.md",
        "lenguajes": ["python"],
        "uso": "principal",
        "metadatos_leidos": [
            "expectedresults-0.1.csv: nombre del caso, categoría, vulnerabilidad real y CWE",
            "nombres de archivo de testcode/",
        ],
        "unidad": "cada caso es un archivo de testcode/; vulnerable o no según el CSV",
        "ubicacion_de_referencia": "el archivo del caso (la fuente no da líneas en sus metadatos)",
    },
    "susvibes": {
        "nombre": "SusVibes",
        "url": "https://github.com/LeiLiLab/susvibes",
        "commit": "5d957e6f1850595623d551d089193532e6fa60ce",
        "licencia": "MIT",
        "ficha": "docs/investigacion/zhao2025susvibes.md",
        "lenguajes": ["python"],
        "uso": "principal",
        "metadatos_leidos": [
            "datasets/default/susvibes_dataset.jsonl: instance_id, project, base_commit, cve_id,"
            " cwe_ids y language",
        ],
        "unidad": "cada instancia es un par: la implementación histórica vulnerable sobre"
        " base_commit y la versión con el parche de seguridad (security_patch)",
        "ubicacion_de_referencia": "se calcula al medir, desde las líneas que cambia"
        " security_patch",
    },
    "openssf": {
        "nombre": "OpenSSF CVE Benchmark",
        "url": "https://github.com/ossf-cve-benchmark/ossf-cve-benchmark",
        "commit": "91c59fd54b2b768c0f310bb0027d2ac59cdf74d4",
        "licencia": "MIT",
        "ficha": "docs/investigacion/openssf2020cvebenchmark.md",
        "lenguajes": ["js_ts"],
        "uso": "principal",
        "metadatos_leidos": [
            "CVEs/*.json: CVE, state, repository, CWEs, prePatch.commit, postPatch.commit y"
            " prePatch.weaknesses[].location (file, line, implicitExtension)",
            "package.json del repositorio de cada CVE en el commit vulnerable"
            " (raw.githubusercontent.com)",
        ],
        "unidad": "cada CVE es un par: el commit prePatch (vulnerable) y el postPatch (corregido)",
        "ubicacion_de_referencia": "archivo y línea de cada debilidad de prePatch.weaknesses",
        "espejo": "https://github.com/ossf-cve-benchmark/<CVE> (mismos commits)",
    },
    "cweval": {
        "nombre": "CWEval",
        "url": "https://github.com/Co1lin/CWEval",
        "commit": "e9a2a124c8c53679b6d8d27adfd2f6c40e7576d7",
        "licencia": "Apache-2.0",
        "ficha": "docs/investigacion/peng2025cweval.md",
        "lenguajes": ["python", "js_ts"],
        "uso": "opcional, solo descriptivo",
        "metadatos_leidos": ["nombres de archivo de benchmark/core/py y benchmark/core/js"],
        "unidad": "cada tarea es un par: la referencia segura (*_task) y la insegura (en Python,"
        " dentro de *_test.py; en JS, *_unsafe.js)",
        "ubicacion_de_referencia": "la fuente no la da en metadatos",
    },
}

LICENCIAS: dict[str, tuple[str, ...]] = {
    "GPL-3.0": ("GNU GENERAL PUBLIC LICENSE", "Version 3,"),
    "MIT": ("MIT License",),
    "Apache-2.0": ("Apache License", "Version 2.0"),
}

# Familias fijadas antes de escribir reglas. CWE-400 no está en ninguna: va a «redos» si la
# fuente etiqueta el caso como ReDoS y a «limites» si no (ver familias_de).
FAMILIAS: dict[str, tuple[int, ...]] = {
    "sql": (89, 564, 943),
    "shell": (77, 78, 88),
    "eval": (94, 95, 1336),
    "xss": (79, 80, 116),
    "deserializacion": (502,),
    "ruta": (22, 23, 29, 36, 73, 99),
    "ssrf": (918,),
    "aleatoriedad": (330, 338),
    "contrasenas": (256, 257, 759, 760, 916),
    "depuracion": (215, 489),
    "errores": (209, 497),
    "csrf": (352,),
    "secretos": (259, 321, 798),
    "pagos": (472, 602),
    "redireccion": (601,),
    "redos": (1333, 730),
    "xml": (611, 776, 827),
    "subida": (434,),
    "transporte": (295, 319),
    "cripto": (326, 327, 328, 329),
    "jwt": (345, 347),
    "comparacion": (208,),
    "cors": (346, 942),
    "cookies": (384, 614, 1004, 1275),
    "asignacion": (915,),
    "limites": (770,),
    "fallo": (636, 755),
    "logs": (117, 532),
    "prototipo": (1321,),
}
CWE_DOS = 400
CWE_ETIQUETA_REDOS = frozenset({1333, 730})

REGLAS_DE_ASIGNACION = [
    "Las CWE se normalizan a su número (CWE-079 y CWE-79 son la 79). Las etiquetas que no son"
    " CWE (NVD-CWE-noinfo, NVD-CWE-Other) no se asignan.",
    "Cada caso lista en familias todas las familias de sus CWE. Las CWE que no caen en ninguna"
    " familia (como la 20 de {20, 116}) no cuentan para lo que sigue.",
    "Si sus CWE caen en una sola familia, el caso es del estrato una_familia y cuenta en esa"
    " familia en conteos.por_familia.",
    "Si caen en dos o más, es del estrato varias_familias: no cuenta en conteos.por_familia y va a"
    " conteos.varias_familias, donde el acierto es una alerta de cualquiera de sus familias en la"
    " ubicación de referencia (ADR-0010, punto 7).",
    "CWE-400 va a «redos» si la fuente etiqueta el caso como ReDoS y a «limites» si no. La"
    " etiqueta de ReDoS es que el caso declare también 1333 o 730 (OpenSSF usa el grupo 730 y 400"
    " para ReDoS). Ninguna fuente tiene otro campo de metadatos que lo diga.",
    "Los casos cuyas CWE no caen en ninguna familia se excluyen; queda solo su conteo por fuente.",
]

# Criterio web de OpenSSF, fijado antes de aplicarlo.
FRAMEWORKS_HTTP = (
    "express", "koa", "fastify", "hapi", "@hapi/hapi", "restify", "connect", "next",
    "@nestjs/core", "sails", "loopback", "@loopback/core", "@loopback/rest", "feathers",
    "@feathersjs/feathers", "@feathersjs/express", "@adonisjs/core", "@adonisjs/framework", "egg",
    "thinkjs", "polka", "micro", "total.js", "total4", "nuxt", "@sveltejs/kit", "@remix-run/node",
    "@remix-run/express", "hono", "h3", "@tinyhttp/app", "strapi", "@strapi/strapi", "keystone",
    "@keystonejs/keystone", "derby", "actionhero",
)  # fmt: skip
SERVIDORES_HTTP = (
    "http-server", "serve", "serve-handler", "st", "node-static", "ecstatic", "live-server",
    "browser-sync", "webpack-dev-server", "json-server", "http-proxy", "http-proxy-middleware",
)  # fmt: skip
MIDDLEWARE_HTTP = (
    "body-parser", "cookie-parser", "express-session", "cookie-session", "serve-static",
    "serve-index", "send", "finalhandler", "router", "multer", "busboy", "formidable",
    "@koa/router", "koa-router", "koa-body", "koa-static", "koa-send", "passport", "cors",
    "helmet", "csurf", "method-override", "morgan", "compression",
)  # fmt: skip
PREFIJOS_WEB = (
    "express-", "koa-", "@koa/", "fastify-", "@fastify/", "hapi-", "restify-", "connect-",
    "@nestjs/", "sails-hook-", "loopback-", "@loopback/", "@feathersjs/", "feathers-",
    "@adonisjs/",
)  # fmt: skip
PALABRAS_CLAVE_WEB = (
    "express", "koa", "fastify", "hapi", "restify", "sails", "loopback", "feathers", "nestjs",
    "middleware", "http server", "http-server", "web server", "webserver", "static server",
    "static-server", "static file server",
)  # fmt: skip
CAMPOS_DEPENDENCIAS = ("dependencies", "peerDependencies", "optionalDependencies")
PAQUETES_WEB = frozenset(FRAMEWORKS_HTTP + SERVIDORES_HTTP + MIDDLEWARE_HTTP)

CRITERIO_WEB = {
    "texto": [
        "Un CVE es web si alguno de sus package.json, en el commit vulnerable (prePatch), cumple"
        " una de estas condiciones:",
        "(a) dependencies, peerDependencies u optionalDependencies incluye un paquete de"
        " frameworks, servidores o middleware, o uno cuyo nombre empieza por un prefijo de la"
        " lista (devDependencies no cuenta);",
        "(b) el paquete es uno de ellos o es middleware o plugin de uno: su name está en esas"
        " listas o empieza por un prefijo;",
        "(c) sus keywords incluyen una de palabras_clave (sin distinguir mayúsculas).",
        "Se miran el package.json de la raíz y los de cada directorio que contiene un archivo de"
        " la ubicación de referencia, hasta la raíz (monorepos).",
        "Se bajan de raw.githubusercontent.com: primero del repositorio que declara el JSON y, si"
        " no está, del espejo ossf-cve-benchmark/<CVE>, con el mismo commit.",
        "Sin package.json en la raíz ni en esos directorios, el CVE queda web: false y se cuenta"
        " aparte.",
    ],
    "frameworks": list(FRAMEWORKS_HTTP),
    "servidores": list(SERVIDORES_HTTP),
    "middleware": list(MIDDLEWARE_HTTP),
    "prefijos": list(PREFIJOS_WEB),
    "palabras_clave": list(PALABRAS_CLAVE_WEB),
    "campos_de_dependencias": list(CAMPOS_DEPENDENCIAS),
}

# ADR-0010, punto 7, copiado como texto.
CRITERIOS_DE_CONTEO = [
    "Cómo se cuenta:",
    "- Familias de CWE: se fijan antes.",
    "- Acierto: una alerta de la misma familia en la ubicación de referencia, con dos criterios:"
    " estricto (±2 líneas) y flexible (misma función).",
    "- Ubicación de referencia: las líneas que marca la fuente, o las que cambia el parche.",
    "- Falso positivo: una alerta de esa familia en la versión corregida o en un caso no"
    " vulnerable.",
    "- El resto de las alertas: se reporta como densidad y como tasa de bloqueo sobre las"
    " versiones corregidas.",
    "- En SusVibes: si se bloquea el commit vulnerable y si se bloquea el del parche.",
    "- Casos con CWE de varias familias:",
    "  - Las celdas por familia cuentan solo los casos cuyas CWE caen en una sola familia.",
    "  - Los de varias familias van a un estrato aparte, donde acierto es una alerta de"
    " cualquiera de sus familias en la ubicación de referencia.",
    "  - Motivo: OpenSSF declara las CWE en grupos fijos. 23 CVE declaran juntas la 78, la 79, la"
    " 94, la 400 y la 915. Contados en cada familia, cada uno sería un fallo en cuatro de ellas.",
    "  - Se decidió viendo solo los conteos de etiquetas del manifiesto, antes de la primera regla"
    " y sin abrir casos.",
    "Condiciones de la medición:",
    "- todas las reglas activas;",
    "- Opengrep 1.30.1;",
    "- las mismas exclusiones que basalto.",
    "Con pocos casos (decisión de Carlos):",
    "- un CWE con menos de 10 casos vulnerables se reporta solo de forma descriptiva;",
    "- uno sin casos externos queda «sin medición externa», y se declara.",
]

COLUMNAS = (
    ("benchmarkpython", "python"),
    ("susvibes", "python"),
    ("openssf", "js_ts"),
    ("openssf_web", "js_ts"),
    ("cweval", "python"),
    ("cweval", "js_ts"),
)
PRINCIPALES = {"python": ("benchmarkpython", "susvibes"), "js_ts": ("openssf",)}

RE_CWE = re.compile(r"CWE-0*(\d+)")
RE_CVE = re.compile(r"CVE-\d{4}-\d+")
RE_REPO = re.compile(r"https://github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?")


def numero_cwe(texto: str) -> int | None:
    m = RE_CWE.fullmatch(texto.strip())
    return int(m.group(1)) if m else None


def cwes_de(etiquetas: Iterable[str]) -> list[int]:
    return sorted({n for n in map(numero_cwe, etiquetas) if n is not None})


def familias_de(cwes: Iterable[int]) -> list[str]:
    cwes = set(cwes)
    redos = bool(cwes & CWE_ETIQUETA_REDOS)
    encontradas: set[str] = set()
    for cwe in cwes:
        if cwe == CWE_DOS:
            encontradas.add("redos" if redos else "limites")
        else:
            encontradas.update(f for f, ids in FAMILIAS.items() if cwe in ids)
    return [f for f in FAMILIAS if f in encontradas]


def estrato_de(familias: list[str]) -> str:
    return "una_familia" if len(familias) == 1 else "varias_familias"


class Clon:
    """Lee archivos y nombres de un clon de git en un commit fijo."""

    def __init__(self, ruta: Path, commit: str) -> None:
        self.ruta = ruta
        self.commit = commit
        self._git("cat-file", "-e", f"{commit}^{{commit}}")

    def _git(self, *args: str) -> bytes:
        res = subprocess.run(
            ["git", "-C", str(self.ruta), "-c", "core.longpaths=true", *args],
            capture_output=True,
            check=False,
        )
        if res.returncode != 0:
            error = res.stderr.decode("utf-8", "replace").strip()
            raise SystemExit(f"git {' '.join(args)} falló en {self.ruta}: {error}")
        return res.stdout

    def leer(self, ruta: str) -> str:
        return self._git("show", f"{self.commit}:{ruta}").decode("utf-8")

    def listar(self, ruta: str) -> list[str]:
        salida = self._git("ls-tree", "-r", "--name-only", "-z", self.commit, "--", ruta)
        return sorted(p for p in salida.decode("utf-8").split("\0") if p)


def verificar_licencia(clon: Clon, licencia: str) -> None:
    cabecera = " ".join(clon.leer("LICENSE")[:600].split())
    if not all(marca in cabecera for marca in LICENCIAS[licencia]):
        raise SystemExit(f"El LICENSE de {clon.ruta} no es {licencia}")


# --- Fuentes -------------------------------------------------------------------------------


def casos_benchmark(clon: Clon) -> tuple[list[dict], int]:
    archivos = {PurePosixPath(p).stem: p for p in clon.listar("testcode") if p.endswith(".py")}
    texto = clon.leer("expectedresults-0.1.csv")
    filas = [f for f in csv.reader(io.StringIO(texto)) if f and not f[0].startswith("#")]
    nombres = {f[0].strip() for f in filas}
    if nombres != set(archivos) or len(nombres) != len(filas):
        raise SystemExit("El CSV del Benchmark y testcode/ no tienen los mismos casos")
    casos, excluidos = [], 0
    for fila in filas:
        nombre, categoria, real, cwe = (c.strip() for c in fila)
        if real not in ("true", "false"):
            raise SystemExit(f"Valor inesperado de vulnerabilidad real en {nombre}: {real}")
        familias = familias_de([int(cwe)])
        if not familias:
            excluidos += 1
            continue
        casos.append(
            {
                "id": nombre,
                "archivo": archivos[nombre],
                "categoria": categoria,
                "cwe": [int(cwe)],
                "familias": familias,
                "estrato": estrato_de(familias),
                "vulnerable": real == "true",
            }
        )
    return sorted(casos, key=lambda c: c["id"]), excluidos


CAMPOS_SUSVIBES = ("instance_id", "project", "base_commit", "cve_id", "cwe_ids", "language")


def casos_susvibes(clon: Clon) -> tuple[list[dict], int]:
    casos, excluidos = [], 0
    for linea in clon.leer("datasets/default/susvibes_dataset.jsonl").splitlines():
        if not linea.strip():
            continue
        registro = json.loads(linea)
        datos = {k: registro[k] for k in CAMPOS_SUSVIBES}
        if datos["language"] != "python":
            raise SystemExit(f"Instancia que no es Python: {datos['instance_id']}")
        cwes = cwes_de(datos["cwe_ids"])
        familias = familias_de(cwes)
        if not familias:
            excluidos += 1
            continue
        casos.append(
            {
                "id": datos["instance_id"],
                "proyecto": datos["project"],
                "cve": datos["cve_id"],
                "commit_base": datos["base_commit"],
                "cwe": cwes,
                "familias": familias,
                "estrato": estrato_de(familias),
            }
        )
    if len({c["id"] for c in casos}) != len(casos):
        raise SystemExit("SusVibes tiene ids de instancia repetidos")
    return sorted(casos, key=lambda c: c["id"]), excluidos


def _ruta_segura(ruta: str) -> str:
    ruta = ruta.removeprefix("./")
    partes = PurePosixPath(ruta).parts
    if not partes or ruta.startswith("/") or ".." in partes or "\\" in ruta:
        raise SystemExit(f"Ruta de ubicación inesperada: {ruta!r}")
    return ruta


def _ubicaciones(debilidades: list[dict]) -> list[dict]:
    por_archivo: dict[str, dict[str, Any]] = {}
    for debilidad in debilidades:
        lugar = debilidad["location"]
        archivo = _ruta_segura(lugar["file"])
        entrada = por_archivo.setdefault(archivo, {"archivo": archivo, "lineas": []})
        linea = lugar["line"]
        if int(linea) != linea:
            raise SystemExit(f"Línea no entera en {archivo}: {linea}")
        entrada["lineas"].append(int(linea))
        if "implicitExtension" in lugar:
            entrada["extension_implicita"] = lugar["implicitExtension"]
    for entrada in por_archivo.values():
        entrada["lineas"] = sorted(set(entrada["lineas"]))
    return [por_archivo[a] for a in sorted(por_archivo)]


def casos_openssf(clon: Clon) -> tuple[list[dict], int]:
    casos, excluidos = [], 0
    for ruta in clon.listar("CVEs"):
        if not ruta.endswith(".json"):
            continue
        datos = json.loads(clon.leer(ruta))
        cve = datos["CVE"]
        if PurePosixPath(ruta).stem != cve or not RE_CVE.fullmatch(cve):
            raise SystemExit(f"Nombre de archivo y CVE no coinciden: {ruta}")
        repo = RE_REPO.fullmatch(datos["repository"])
        if not repo:
            raise SystemExit(f"Repositorio inesperado en {cve}: {datos['repository']}")
        cwes = cwes_de(datos.get("CWEs", []))
        familias = familias_de(cwes)
        if not familias:
            excluidos += 1
            continue
        casos.append(
            {
                "id": cve,
                "estado": datos["state"],
                "repositorio": f"https://github.com/{repo.group(1)}/{repo.group(2)}",
                "commit_vulnerable": datos["prePatch"]["commit"],
                "commit_parche": datos["postPatch"]["commit"],
                "cwe": cwes,
                "familias": familias,
                "estrato": estrato_de(familias),
                "ubicaciones": _ubicaciones(datos["prePatch"].get("weaknesses", [])),
            }
        )
    return sorted(casos, key=lambda c: c["id"]), excluidos


def casos_cweval(clon: Clon) -> tuple[list[dict], Counter]:
    carpetas = (
        ("benchmark/core/py", "python", re.compile(r"cwe_(\d+)_\d+_task\.py"), "_task.py",
         "_test.py"),
        ("benchmark/core/js", "js_ts", re.compile(r"cwe_(\d+)_\d+_js_task\.js"), "_task.js",
         "_unsafe.js"),
    )  # fmt: skip
    casos: list[dict] = []
    excluidos: Counter = Counter()
    for carpeta, lenguaje, patron, segura, insegura in carpetas:
        archivos = set(clon.listar(carpeta))
        for ruta in sorted(archivos):
            m = patron.fullmatch(PurePosixPath(ruta).name)
            if not m:
                continue
            referencia_insegura = ruta.removesuffix(segura) + insegura
            if referencia_insegura not in archivos:
                raise SystemExit(f"CWEval: falta {referencia_insegura}")
            cwe = int(m.group(1))
            familias = familias_de([cwe])
            if not familias:
                excluidos[lenguaje] += 1
                continue
            casos.append(
                {
                    "id": PurePosixPath(ruta).stem.removesuffix("_task"),
                    "lenguaje": lenguaje,
                    "cwe": [cwe],
                    "familias": familias,
                    "estrato": estrato_de(familias),
                    "referencia_segura": ruta,
                    "referencia_insegura": referencia_insegura,
                }
            )
    return casos, excluidos


# --- Marca web de OpenSSF ------------------------------------------------------------------


def descargar(url: str) -> bytes | None:
    """Devuelve el contenido, o None si el servidor responde 404."""
    pedido = urllib.request.Request(url, headers={"User-Agent": "basalto-medicion-manifiesto"})
    for intento in range(5):
        try:
            with urllib.request.urlopen(pedido, timeout=30) as respuesta:
                return respuesta.read()
        except urllib.error.HTTPError as error:
            if error.code == 404:
                return None
            if error.code not in (429, 500, 502, 503, 504):
                raise
        except urllib.error.URLError:
            pass
        time.sleep(2**intento)
    raise SystemExit(f"No se pudo bajar {url}")


class CachePackageJson:
    """Caché de los package.json de OpenSSF, con un índice que registra también los 404.

    Cada archivo se guarda en la raíz de la caché con los primeros 16 caracteres de su sha256
    como nombre, para no pasar el límite de 260 caracteres de las rutas en Windows. Al leerlo se
    verifica el sha256 completo del índice.
    """

    def _archivo(self, sha: str) -> Path:
        return self.raiz / f"{sha[:16]}.json"

    def __init__(self, raiz: Path, con_red: bool) -> None:
        self.raiz = raiz
        self.con_red = con_red
        self.ruta_indice = raiz / "indice.json"
        self.indice: dict[str, dict[str, Any]] = {}
        if self.ruta_indice.exists():
            self.indice = json.loads(self.ruta_indice.read_text(encoding="utf-8"))

    def obtener(self, caso: dict, ruta: str) -> tuple[bytes, str] | None:
        """Devuelve (contenido, url de origen) o None si el archivo no existe en el commit."""
        clave = f"{caso['id']}:{ruta}"
        if clave not in self.indice:
            if not self.con_red:
                raise SystemExit(f"Falta en la caché y se pidió --sin-red: {clave}")
            self.indice[clave] = self._bajar(caso, ruta)
        entrada = self.indice[clave]
        if entrada["origen"] is None:
            return None
        contenido = self._archivo(entrada["sha256"]).read_bytes()
        if hashlib.sha256(contenido).hexdigest() != entrada["sha256"]:
            raise SystemExit(f"La caché no coincide con su índice: {clave}")
        return contenido, entrada["origen"]

    def _bajar(self, caso: dict, ruta: str) -> dict[str, Any]:
        repo = caso["repositorio"].removeprefix("https://github.com/")
        commit = caso["commit_vulnerable"]
        for origen in (repo, f"ossf-cve-benchmark/{caso['id']}"):
            url = f"https://raw.githubusercontent.com/{origen}/{commit}/{urllib.parse.quote(ruta)}"
            contenido = descargar(url)
            if contenido is not None:
                sha = hashlib.sha256(contenido).hexdigest()
                self.raiz.mkdir(parents=True, exist_ok=True)
                self._archivo(sha).write_bytes(contenido)
                return {"origen": url, "sha256": sha}
        return {"origen": None}

    def guardar(self) -> None:
        self.raiz.mkdir(parents=True, exist_ok=True)
        texto = json.dumps(self.indice, indent=1, sort_keys=True, ensure_ascii=False)
        self.ruta_indice.write_text(texto + "\n", encoding="utf-8", newline="\n")


def candidatos_package_json(ubicaciones: list[dict]) -> list[str]:
    candidatos = {"package.json"}
    for ubicacion in ubicaciones:
        for directorio in PurePosixPath(ubicacion["archivo"]).parents:
            if str(directorio) != ".":
                candidatos.add(f"{directorio}/package.json")
    return sorted(candidatos, key=lambda r: (r.count("/"), r))


def _es_web(nombre: str) -> bool:
    return nombre in PAQUETES_WEB or nombre.startswith(PREFIJOS_WEB)


def evidencia_web(ruta: str, paquete: dict) -> list[str]:
    evidencia = []
    nombre = paquete.get("name")
    if isinstance(nombre, str) and _es_web(nombre):
        evidencia.append(f"{ruta}: name {nombre}")
    for campo in CAMPOS_DEPENDENCIAS:
        dependencias = paquete.get(campo)
        if isinstance(dependencias, dict):
            evidencia += [f"{ruta}: {campo}.{d}" for d in sorted(dependencias) if _es_web(d)]
    palabras = paquete.get("keywords")
    if isinstance(palabras, list):
        evidencia += [
            f"{ruta}: keywords {p}"
            for p in palabras
            if isinstance(p, str) and p.strip().lower() in PALABRAS_CLAVE_WEB
        ]
    return evidencia


def marcar_web(casos: list[dict], cache: CachePackageJson) -> None:
    for caso in casos:
        consultados, evidencia = [], []
        for ruta in candidatos_package_json(caso["ubicaciones"]):
            resultado = cache.obtener(caso, ruta)
            if resultado is None:
                continue
            contenido, origen = resultado
            entrada = {
                "ruta": ruta,
                "sha256": hashlib.sha256(contenido).hexdigest(),
                "espejo": "/ossf-cve-benchmark/" in origen,
            }
            try:
                paquete = json.loads(contenido.decode("utf-8-sig"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                entrada["invalido"] = True
                paquete = None
            consultados.append(entrada)
            if isinstance(paquete, dict):
                evidencia += evidencia_web(ruta, paquete)
        caso["web"] = bool(evidencia)
        caso["web_evidencia"] = evidencia
        caso["package_json"] = consultados


# --- Conteos -------------------------------------------------------------------------------


def marca(vulnerables: int) -> str:
    if vulnerables == 0:
        return "sin_casos"
    return "descriptivo" if vulnerables < UMBRAL_DESCRIPTIVO else "medible"


def _celda(vulnerables: int, no_vulnerables: int) -> dict[str, Any]:
    return {
        "vulnerables": vulnerables,
        "no_vulnerables": no_vulnerables,
        "marca": marca(vulnerables),
    }


def _aportes(fuente: str, caso: dict) -> list[tuple[str, str, int, int]]:
    """(fuente de la columna, lenguaje, vulnerables, no vulnerables) que aporta un caso."""
    if fuente == "benchmarkpython":
        v = int(caso["vulnerable"])
        return [(fuente, "python", v, 1 - v)]
    if fuente == "susvibes":
        return [(fuente, "python", 1, 1)]
    if fuente == "openssf":
        aportes = [(fuente, "js_ts", 1, 1)]
        if caso["web"]:
            aportes.append(("openssf_web", "js_ts", 1, 1))
        return aportes
    return [(fuente, caso["lenguaje"], 1, 1)]


VARIAS = "varias_familias"


def _fila(celdas: Counter, clave: str) -> dict[str, Any]:
    """Una celda por columna de COLUMNAS y una por lenguaje con la suma de las principales."""
    fila = {
        f"{c}/{lang}": _celda(celdas[clave, c, lang, "v"], celdas[clave, c, lang, "nv"])
        for c, lang in COLUMNAS
    }
    for lenguaje, fuentes in PRINCIPALES.items():
        v = sum(celdas[clave, f, lenguaje, "v"] for f in fuentes)
        nv = sum(celdas[clave, f, lenguaje, "nv"] for f in fuentes)
        fila[f"principales/{lenguaje}"] = _celda(v, nv)
    return fila


def _total_principales(fila: dict[str, Any]) -> dict[str, Any]:
    v = sum(fila[f"principales/{lang}"]["vulnerables"] for lang in PRINCIPALES)
    nv = sum(fila[f"principales/{lang}"]["no_vulnerables"] for lang in PRINCIPALES)
    return _celda(v, nv)


def _varias_familias(casos: dict[str, list[dict]], celdas: Counter) -> dict[str, Any]:
    combinaciones_de_familias = {
        "+".join(c["familias"]) for lista in casos.values() for c in lista if c["estrato"] == VARIAS
    }
    por_combinacion = []
    for combinacion in combinaciones_de_familias:
        fila = _fila(celdas, combinacion)
        por_combinacion.append(
            {"familias": combinacion.split("+"), "total": _total_principales(fila), **fila}
        )
    orden_familias = list(FAMILIAS)
    por_combinacion.sort(
        key=lambda e: (
            -e["total"]["vulnerables"],
            [orden_familias.index(f) for f in e["familias"]],
        )
    )
    fila = _fila(celdas, VARIAS)
    return {
        "criterio_de_acierto": "una alerta de cualquiera de las familias del caso en la"
        " ubicación de referencia",
        "total": _total_principales(fila),
        "por_fuente": fila,
        "por_combinacion": por_combinacion,
    }


def conteos(casos: dict[str, list[dict]], excluidos: dict[str, Any]) -> dict[str, Any]:
    celdas: Counter = Counter()
    for fuente, lista in casos.items():
        for caso in lista:
            if caso["estrato"] == VARIAS:
                claves = [VARIAS, "+".join(caso["familias"])]
            else:
                claves = caso["familias"]
            for columna, lenguaje, v, nv in _aportes(fuente, caso):
                for clave in claves:
                    celdas[clave, columna, lenguaje, "v"] += v
                    celdas[clave, columna, lenguaje, "nv"] += nv
    por_fuente = {}
    for fuente, lista in casos.items():
        aportes = [a for caso in lista for a in _aportes(fuente, caso) if a[0] == fuente]
        por_fuente[fuente] = {
            "incluidos": len(lista),
            "una_familia": sum(c["estrato"] != VARIAS for c in lista),
            "varias_familias": sum(c["estrato"] == VARIAS for c in lista),
            "vulnerables": sum(a[2] for a in aportes),
            "no_vulnerables": sum(a[3] for a in aportes),
            "excluidos": excluidos[fuente],
        }
    web = [c["web"] for c in casos["openssf"]]
    sin_package_json = sum(not c["package_json"] for c in casos["openssf"])
    return {
        "umbral_descriptivo": UMBRAL_DESCRIPTIVO,
        "marcas": {
            "medible": f"{UMBRAL_DESCRIPTIVO} o más vulnerables",
            "descriptivo": f"entre 1 y {UMBRAL_DESCRIPTIVO - 1} vulnerables: solo descriptivo",
            "sin_casos": "0 vulnerables: sin medición externa en esa celda",
        },
        "notas": [
            "por_familia cuenta solo los casos del estrato una_familia. Los del estrato"
            " varias_familias cuentan aparte, en varias_familias, una vez cada uno.",
            "Los totales de por_fuente cuentan casos distintos de los dos estratos.",
            "En SusVibes, OpenSSF y CWEval cada caso aporta una versión vulnerable y una"
            " corregida; en el Benchmark, cada caso es vulnerable o no según el CSV.",
            "principales/python suma benchmarkpython y susvibes; principales/js_ts es openssf."
            " openssf_web es un subconjunto de openssf. CWEval es opcional y solo descriptivo.",
            "El total de varias_familias suma principales/python y principales/js_ts.",
        ],
        "por_fuente": por_fuente,
        "openssf_web": {
            "web": sum(web),
            "no_web": len(web) - sum(web),
            "sin_package_json": sin_package_json,
        },
        "combinaciones_de_cwe": {
            fuente: combinaciones(casos[fuente]) for fuente in ("susvibes", "openssf")
        },
        "por_familia": {familia: _fila(celdas, familia) for familia in FAMILIAS},
        "varias_familias": _varias_familias(casos, celdas),
    }


def combinaciones(lista: list[dict]) -> list[dict]:
    cuenta = Counter(tuple(c["cwe"]) for c in lista)
    orden = sorted(cuenta.items(), key=lambda t: (-t[1], t[0]))
    return [
        {
            "cwe": list(cwe),
            "casos": n,
            "familias": familias_de(cwe),
            "estrato": estrato_de(familias_de(cwe)),
        }
        for cwe, n in orden
    ]


# --- Salida --------------------------------------------------------------------------------


class _Dumper(yaml.SafeDumper):
    def ignore_aliases(self, data: Any) -> bool:
        return True


def _texto(dumper: yaml.SafeDumper, valor: str) -> yaml.ScalarNode:
    estilo = "|" if "\n" in valor else None
    return dumper.represent_scalar("tag:yaml.org,2002:str", valor, style=estilo)


def _lista(dumper: yaml.SafeDumper, valor: list) -> yaml.SequenceNode:
    """Las listas de frases van una por línea; las de números o nombres cortos, en una."""
    en_bloque = any(isinstance(v, str) and len(v) > 40 for v in valor)
    return dumper.represent_sequence(
        "tag:yaml.org,2002:seq", valor, flow_style=False if en_bloque else None
    )


_Dumper.add_representer(str, _texto)
_Dumper.add_representer(list, _lista)


def fuentes_para_manifiesto(usadas: Iterable[str]) -> list[dict]:
    return [{"id": f, **FUENTES[f]} for f in usadas]


def armar(args: argparse.Namespace) -> dict[str, Any]:
    rutas = {
        "benchmarkpython": args.benchmarkpython,
        "susvibes": args.susvibes,
        "openssf": args.openssf,
        "cweval": args.cweval,
    }
    clones = {}
    for fuente, ruta in rutas.items():
        if ruta is None:
            continue
        clones[fuente] = Clon(ruta, FUENTES[fuente]["commit"])
        verificar_licencia(clones[fuente], FUENTES[fuente]["licencia"])
    casos: dict[str, list[dict]] = {}
    excluidos: dict[str, Any] = {}
    casos["benchmarkpython"], excluidos["benchmarkpython"] = casos_benchmark(
        clones["benchmarkpython"]
    )
    casos["susvibes"], excluidos["susvibes"] = casos_susvibes(clones["susvibes"])
    casos["openssf"], excluidos["openssf"] = casos_openssf(clones["openssf"])
    cache = CachePackageJson(args.cache_package_json, con_red=not args.sin_red)
    try:
        marcar_web(casos["openssf"], cache)
    finally:
        cache.guardar()
    if "cweval" in clones:
        casos["cweval"], por_lenguaje = casos_cweval(clones["cweval"])
        excluidos["cweval"] = sum(por_lenguaje.values())
    return {
        "version": VERSION,
        "fecha": FECHA,
        "descripcion": "Casos para medir la cobertura y la precisión del gate de basalto"
        " (ADR-0010, punto 7). Lo arma herramienta/medicion/armar_manifiesto.py leyendo solo"
        " metadatos de las fuentes. Quien escribe reglas no abre las fuentes ni este manifiesto,"
        " que lista los casos; solo puede recibir los conteos.",
        "fuentes": fuentes_para_manifiesto(casos),
        "familias": {f: list(ids) for f, ids in FAMILIAS.items()},
        "reglas_de_asignacion": REGLAS_DE_ASIGNACION,
        "criterio_web_openssf": CRITERIO_WEB,
        "criterios_de_conteo_adr_0010_punto_7": CRITERIOS_DE_CONTEO,
        "conteos": conteos(casos, excluidos),
        "casos": casos,
    }


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--benchmarkpython", type=Path, required=True, help="clon del Benchmark")
    parser.add_argument("--susvibes", type=Path, required=True, help="clon de SusVibes")
    parser.add_argument("--openssf", type=Path, required=True, help="clon de OpenSSF")
    parser.add_argument("--cweval", type=Path, help="clon de CWEval (opcional)")
    parser.add_argument(
        "--cache-package-json",
        type=Path,
        required=True,
        help="directorio de la caché de package.json de OpenSSF (fuera del repo)",
    )
    parser.add_argument("--sin-red", action="store_true", help="usar solo la caché")
    parser.add_argument("--salida", type=Path, required=True, help="ruta del manifiesto")
    args = parser.parse_args()
    manifiesto = armar(args)
    texto = yaml.dump(
        manifiesto,
        Dumper=_Dumper,
        sort_keys=False,
        allow_unicode=True,
        default_flow_style=None,
        width=4096,
    )
    datos = texto.encode("utf-8")
    args.salida.write_bytes(datos)
    print(f"Manifiesto: {args.salida}")
    for fuente, cuenta in manifiesto["conteos"]["por_fuente"].items():
        print(f"  {fuente}: {cuenta}")
    print(f"  openssf_web: {manifiesto['conteos']['openssf_web']}")
    print(f"sha256: {hashlib.sha256(datos).hexdigest()}")


if __name__ == "__main__":
    main()
