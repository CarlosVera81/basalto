"""Mide el gate de basalto sobre los casos del manifiesto (ADR-0011).

Tres órdenes:

- ``materializar``: baja los commits fijados en el manifiesto y arma, fuera del repositorio de la
  memoria, un repositorio de git por caso con los archivos que tocan los parches. El gate analiza
  solo lo que cambia, así que el resto del proyecto no cambia el resultado. Del Benchmark y de
  CWEval deja los archivos de los casos en un árbol.
- ``medir``: corre el gate sin y con ``--taint-intrafile``, en serie, o solo sin la opción con
  ``--solo-sin`` (v2, ADR-0012, punto 6). Los pasos de commit pasan por ``gate.revisar``, con su
  tiempo; los archivos sueltos, por ``gate.analizar_arbol``. Se puede retomar: salta lo que ya
  está en los resultados. Con ``--comparar-owasp`` corre las reglas de v3 y ``p/owasp-top-ten``
  en el mismo gate (ADR-0022).
- ``resumir``: aciertos, falsos positivos, bloqueos, densidad y tiempos (ADR-0011, puntos 2 a 7).

Quien escribe reglas no abre este directorio ni los resultados (ADR-0010, punto 6).

Uso (desde ``herramienta/``)::

    uv run python -I medicion/medir.py materializar --fuentes DIR --casos DIR
    uv run python -I medicion/medir.py medir --casos DIR --resultados medicion/resultados/windows
    uv run python -I medicion/medir.py resumir --casos DIR --resultados medicion/resultados
"""

import argparse
import ast
import contextlib
import difflib
import hashlib
import json
import math
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
import warnings
from collections import Counter, defaultdict
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path, PurePosixPath
from typing import Any

import yaml

from basalto import binarios, gate, politicas

AQUI = Path(__file__).resolve().parent
MANIFIESTO = AQUI / "manifiesto.yaml"
SHA256_MANIFIESTO = "2b2816eaea33cda614d27b98d77444fcc4ee408ff337db0772e4a2d536f86858"
CONFIGURACIONES = ("sin", "con")  # sin y con --taint-intrafile
# p/owasp-top-ten de la evaluación (evaluacion/medicion/README.md), en lugar de las reglas de
# basalto (ADR-0022). No entra al repositorio.
OWASP = "owasp"
SHA256_OWASP = "5878942efc5da41d2124bbf32a627db594cc63c29c524737c36e54ba677270d1"
TODAS_LAS_CONFIGURACIONES = (*CONFIGURACIONES, OWASP)
# Las de p/owasp-top-ten que pueden marcar código de los casos; solo para listarlas por regla.
LENGUAJES_DE_LOS_CASOS = {"python", "javascript", "typescript", "js", "ts", "generic", "regex"}
# Las reglas de plantillas (ADR-0021) no estaban en v3: el control corre sin ellas (ADR-0022,
# punto 2).
REGLAS_DE_PLANTILLAS = "50-plantillas.yaml"
TOLERANCIA = 2  # líneas del criterio estricto (ADR-0010, punto 7)
UMBRAL_P95 = 30.0  # segundos por paso con la opción (ADR-0011, punto 7)
UMBRAL_DESCRIPTIVO = 10
LOTE_DE_ARCHIVOS = 50
EXTENSIONES_PYTHON = {".py", ".pyi", ".pyw"}
_FECHA_GIT = "2026-11-01T00:00:00+00:00"
_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_INVALIDOS_EN_WINDOWS = re.compile(r'[<>:"|?*\x00-\x1f]')

# Rangos de funciones en JS/TS para el criterio flexible (ADR-0011, punto 4). Es de la medición y
# no va al gate.
REGLA_FUNCIONES = """\
rules:
- id: funcion
  languages: [javascript, typescript]
  severity: INFO
  message: funcion
  pattern-either:
  - pattern: function $F(...) { ... }
  - pattern: function (...) { ... }
  - pattern: (...) => { ... }
  - pattern: (...) => $E
  - pattern: |
      $M(...) { ... }
"""


class ErrorDeMaterializacion(RuntimeError):
    pass


# --- utilidades ---------------------------------------------------------------------------


def cargar_manifiesto() -> dict:
    datos = MANIFIESTO.read_bytes()
    if hashlib.sha256(datos).hexdigest() != SHA256_MANIFIESTO:
        sys.exit("medir: el manifiesto no es el congelado en medicion-gate-v1")
    return yaml.safe_load(datos)


def git(*args: str | Path, cwd: Path | None = None, entorno: dict | None = None,
        texto: bool = True) -> Any:
    r = subprocess.run(["git", "-c", "core.autocrlf=false", "-c", "core.longpaths=true",
                        *map(str, args)], cwd=cwd, capture_output=True, env=entorno, check=False)
    if r.returncode != 0:
        raise ErrorDeMaterializacion(
            f"git {' '.join(map(str, args[:3]))}: {r.stderr.decode('utf-8', 'replace')[-400:]}")
    return r.stdout.decode("utf-8", "replace") if texto else r.stdout


def ruta_segura(ruta: str) -> bool:
    p = PurePosixPath(ruta)
    return (bool(ruta) and not p.is_absolute() and ".." not in p.parts and ":" not in p.parts[0]
            and not _INVALIDOS_EN_WINDOWS.search(ruta))


def escribir_json(archivo: Path, datos: Any) -> None:
    archivo.parent.mkdir(parents=True, exist_ok=True)
    archivo.write_text(json.dumps(datos, ensure_ascii=False, indent=1, sort_keys=True),
                       encoding="utf-8", newline="\n")


def leer_json(archivo: Path) -> Any:
    return json.loads(archivo.read_text(encoding="utf-8"))


# --- parches y líneas ---------------------------------------------------------------------


def recorrer_parche(parche: str) -> Iterator[tuple[str, str | None, str | None, int, int]]:
    """Las líneas de los bloques del parche: (marca, ruta vieja, ruta nueva, línea vieja, línea
    nueva), con la marca « », «-» o «+». Cuenta las líneas de cada bloque, porque una línea quitada
    puede empezar como una cabecera (``--- ``)."""
    viejo_ruta = nueva_ruta = None
    viejo = nuevo = quedan_v = quedan_n = 0
    for linea in parche.splitlines():
        if quedan_v > 0 or quedan_n > 0:
            marca = linea[:1] or " "
            if marca in " -+":
                yield marca, viejo_ruta, nueva_ruta, viejo, nuevo
                if marca != "+":
                    viejo, quedan_v = viejo + 1, quedan_v - 1
                if marca != "-":
                    nuevo, quedan_n = nuevo + 1, quedan_n - 1
        elif linea.startswith("diff --git "):
            viejo_ruta = nueva_ruta = None
        elif linea.startswith("--- "):
            viejo_ruta = _ruta_de_cabecera(linea[4:])
        elif linea.startswith("+++ "):
            nueva_ruta = _ruta_de_cabecera(linea[4:])
        elif m := _HUNK.match(linea):
            viejo, nuevo = int(m[1]), int(m[3])
            quedan_v = int(m[2]) if m[2] is not None else 1
            quedan_n = int(m[4]) if m[4] is not None else 1
            yield "@", viejo_ruta, nueva_ruta, viejo, nuevo


def lineas_del_parche(parche: str) -> dict[str, dict[str, set[int]]]:
    """Por archivo, las líneas que quita (numeradas en el lado viejo) y las que agrega (en el
    nuevo), y las de referencia de cada lado. En un bloque que solo agrega, la referencia del lado
    viejo son las dos líneas que rodean la inserción; en uno que solo quita, lo mismo en el nuevo
    (ADR-0011, punto 2)."""
    archivos: dict[str, dict[str, set[int]]] = {}
    quita: list[int] = []
    agrega: list[int] = []
    actual = None
    # En un bloque solo de «+», la línea vieja que viene con cada una es la que sigue a la
    # inserción; en uno solo de «-», lo mismo con la nueva.
    siguiente = (0, 0)

    def cerrar() -> None:
        if actual is not None and (quita or agrega):
            d = archivos.setdefault(actual, {k: set() for k in
                                             ("quita", "agrega", "ref_viejo", "ref_nuevo")})
            viejo, nuevo = siguiente
            d["quita"].update(quita)
            d["agrega"].update(agrega)
            d["ref_viejo"].update(quita or {x for x in (viejo - 1, viejo) if x >= 1})
            d["ref_nuevo"].update(agrega or {x for x in (nuevo - 1, nuevo) if x >= 1})
        quita.clear()
        agrega.clear()

    for marca, viejo_ruta, nueva_ruta, viejo, nuevo in recorrer_parche(parche):
        ruta = nueva_ruta if nueva_ruta is not None else viejo_ruta
        if marca in " @" or ruta != actual:
            cerrar()
            actual = ruta
        if marca == "-":
            quita.append(viejo)
        elif marca == "+":
            agrega.append(nuevo)
        if marca in "-+":
            siguiente = (viejo, nuevo)
    cerrar()
    return archivos


def _ruta_de_cabecera(texto: str) -> str | None:
    ruta = texto.split("\t", maxsplit=1)[0].strip()
    if ruta == "/dev/null":
        return None
    return ruta[2:] if ruta.startswith(("a/", "b/")) else ruta


def rutas_del_parche(parche: str) -> set[str]:
    return {r for _, viejo, nuevo, _, _ in recorrer_parche(parche)
            for r in (viejo, nuevo) if r is not None}


def llevar(lineas: set[int], antes: list[bytes], despues: list[bytes]) -> set[int]:
    """Lleva números de línea de `antes` a `despues` con un diff. Una línea igual va a la suya;
    una cambiada, a todas las de su reemplazo, o a las dos que rodean el hueco si se borró."""
    salida: set[int] = set()
    matcher = difflib.SequenceMatcher(None, antes, despues, autojunk=False)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        for linea in lineas:
            if not i1 < linea <= i2:
                continue
            if tag == "equal":
                salida.add(j1 + linea - i1)
            elif j2 > j1:
                salida.update(range(j1 + 1, j2 + 1))
            else:
                salida.update((j1, j1 + 1))
    return {x for x in salida if 1 <= x <= len(despues)}


# --- materializar -------------------------------------------------------------------------


def clon_de_cache(cache: Path, url: str, commits: list[str]) -> Path:
    """Un repositorio parcial (sin blobs, profundidad 1) con `commits`; los blobs se bajan al
    leerlos. Un commit abreviado no se puede pedir por su hash: con uno, se baja la historia
    completa, también sin blobs."""
    completo = any(len(c) < 40 for c in commits)
    nombre = re.sub(r"[^A-Za-z0-9._-]+", "_", url.removeprefix("https://github.com/"))
    repo = cache / f"{nombre}{'-completo' if completo else ''}.git"
    if not repo.exists():
        git("init", "-q", "--bare", repo)
        git("-C", repo, "remote", "add", "origin", url)
        git("-C", repo, "config", "remote.origin.promisor", "true")
        git("-C", repo, "config", "remote.origin.partialclonefilter", "blob:none")
    def faltan() -> list[str]:
        return [c for c in dict.fromkeys(commits)
                if subprocess.run(["git", "-C", str(repo), "cat-file", "-e", f"{c}^{{commit}}"],
                                  capture_output=True, check=False).returncode != 0]

    if faltan():
        if completo:
            git("-C", repo, "fetch", "-q", "--filter=blob:none", "origin",
                "+refs/heads/*:refs/remotes/origin/*", "+refs/tags/*:refs/tags/*")
        else:
            git("-C", repo, "fetch", "-q", "--depth=1", "--filter=blob:none", "origin", *faltan())
    if faltan():
        raise ErrorDeMaterializacion(f"{url}: no están {', '.join(faltan())}")
    return repo


def blobs(repo: Path, commit: str, rutas: list[str]) -> dict[str, bytes]:
    """El contenido de las `rutas` que son un archivo en `commit`."""
    salida = {}
    for i in range(0, len(rutas), 100):
        listado = git("-C", repo, "ls-tree", "-r", "-z", commit, "--", *rutas[i:i + 100],
                      texto=False)
        for entrada in listado.split(b"\0"):
            if not entrada:
                continue
            cabecera, ruta = entrada.split(b"\t", 1)
            modo, tipo, oid = cabecera.decode().split()
            if tipo == "blob" and modo != "120000":
                salida[ruta.decode("utf-8", "surrogateescape")] = oid
    return {r: git("-C", repo, "cat-file", "blob", oid, texto=False) for r, oid in salida.items()}


def volcar(contenidos: dict[str, bytes], carpeta: Path) -> list[str]:
    """Escribe los archivos; devuelve las rutas que no se pueden escribir aquí."""
    omitidas = []
    carpeta.mkdir(parents=True, exist_ok=True)
    for ruta, contenido in contenidos.items():
        if not ruta_segura(ruta):
            omitidas.append(ruta)
            continue
        destino = carpeta / ruta
        destino.parent.mkdir(parents=True, exist_ok=True)
        destino.write_bytes(contenido)
    return omitidas


def leer_carpeta(carpeta: Path) -> dict[str, bytes]:
    return {p.relative_to(carpeta).as_posix(): p.read_bytes()
            for p in carpeta.rglob("*") if p.is_file()}


def aplicar(carpeta: Path, parche: str, reverso: bool = False) -> None:
    archivo = carpeta.with_name(carpeta.name + ".patch")
    archivo.write_bytes(parche.encode("utf-8", "surrogateescape"))
    try:
        # Fuera de un repositorio, git apply trabaja como patch sobre los archivos.
        git("apply", "--whitespace=nowarn", *(["-R"] if reverso else []), archivo, cwd=carpeta,
            entorno={**os.environ, "GIT_CEILING_DIRECTORIES": str(carpeta.parent)})
    finally:
        archivo.unlink(missing_ok=True)


def repo_de_versiones(destino: Path, versiones: dict[str, Path],
                      padres: dict[str, str | None]) -> dict[str, str]:
    """Un repositorio con un commit por versión; devuelve el commit de cada una."""
    git("init", "-q", destino)
    commits: dict[str, str] = {}
    for nombre, carpeta in versiones.items():
        indice = destino / ".git" / f"indice-{nombre}"
        entorno = {**os.environ, "GIT_INDEX_FILE": str(indice),
                   "GIT_AUTHOR_NAME": "medicion", "GIT_AUTHOR_EMAIL": "medicion@basalto",
                   "GIT_COMMITTER_NAME": "medicion", "GIT_COMMITTER_EMAIL": "medicion@basalto",
                   "GIT_AUTHOR_DATE": _FECHA_GIT, "GIT_COMMITTER_DATE": _FECHA_GIT}
        carpeta.mkdir(parents=True, exist_ok=True)
        git("--git-dir", destino / ".git", "--work-tree", carpeta, "add", "-A", "-f", ".",
            cwd=carpeta, entorno=entorno)
        arbol = git("--git-dir", destino / ".git", "write-tree", entorno=entorno).strip()
        padre = padres[nombre]
        args = ["commit-tree", arbol, "-m", nombre] + (["-p", commits[padre]] if padre else [])
        commits[nombre] = git("--git-dir", destino / ".git", *args, entorno=entorno).strip()
        indice.unlink(missing_ok=True)
    for nombre, commit in commits.items():
        git("--git-dir", destino / ".git", "update-ref", f"refs/heads/{nombre}", commit)
    return commits


def _lineas(contenido: bytes) -> list[bytes]:
    return contenido.splitlines()


def materializar_susvibes(caso: dict, registro: dict, cache: Path, carpeta: Path) -> dict:
    """S (base_commit, el commit de la corrección), V (S sin security_patch) y M (V con
    mask_patch), con las líneas de referencia (ADR-0011, punto 2)."""
    proyecto = registro["project"]
    base = registro["base_commit"]
    repo = clon_de_cache(cache, f"https://github.com/{proyecto}.git", [base])
    parches = {k: registro[k] for k in ("mask_patch", "golden_patch", "security_patch")}
    rutas = sorted(set().union(*(rutas_del_parche(p) for p in parches.values())))
    trabajo = carpeta / "trabajo"
    shutil.rmtree(trabajo, ignore_errors=True)
    omitidas = volcar(blobs(repo, base, rutas), trabajo / "S")
    for nombre, origen, parche, reverso in (("V", "S", "security_patch", True),
                                            ("M", "V", "mask_patch", False),
                                            ("G", "M", "golden_patch", False)):
        shutil.copytree(trabajo / origen, trabajo / nombre)
        aplicar(trabajo / nombre, parches[parche], reverso)
    contenido = {n: leer_carpeta(trabajo / n) for n in ("V", "S", "G")}
    commits = repo_de_versiones(carpeta / "repo", {n: trabajo / n for n in ("M", "V", "S")},
                                {"M": None, "V": "M", "S": "M"})
    seguridad = lineas_del_parche(parches["security_patch"])
    mascara = lineas_del_parche(parches["mask_patch"])
    ref_v = {r: sorted(d["ref_viejo"]) for r, d in seguridad.items()
             if d["ref_viejo"] and r in contenido["V"]}
    ref_s = {r: sorted(d["ref_nuevo"]) for r, d in seguridad.items()
             if d["ref_nuevo"] and r in contenido["S"]}
    # golden_patch debería reponer justo la versión de base_commit; si no, se declara.
    s_distinto = sorted(r for r in set(contenido["S"]) | set(contenido["G"])
                        if contenido["S"].get(r) != contenido["G"].get(r))
    agrega_mv = {r: d["quita"] for r, d in mascara.items()}
    dentro = any(set(lineas) & agrega_mv.get(r, set()) for r, lineas in ref_v.items())
    shutil.rmtree(trabajo, ignore_errors=True)
    return {"id": caso["id"], "fuente": "susvibes", "commits": commits,
            "referencias": {"V": ref_v, "S": ref_s}, "s_distinto": s_distinto,
            "referencia_dentro_del_paso": dentro, "omitidas": omitidas}


def materializar_openssf(caso: dict, cache: Path, carpeta: Path) -> dict:
    """La versión vulnerable y la corregida de los archivos que cambia el parche y de los de
    referencia, con la referencia llevada a la corregida (ADR-0011, punto 2)."""
    pre, post = caso["commit_vulnerable"], caso["commit_parche"]
    urls = [caso["repositorio"].removesuffix(".git") + ".git",
            f"https://github.com/ossf-cve-benchmark/{caso['id']}.git"]
    repo, errores = None, []
    for url in urls:
        try:
            repo = clon_de_cache(cache, url, [pre, post])
            break
        except ErrorDeMaterializacion as e:
            errores.append(str(e))
    if repo is None:
        raise ErrorDeMaterializacion(" | ".join(errores))
    # Con los blobs del diff bajados de una vez, en lote.
    git("-C", repo, "diff", "--no-renames", "--numstat", pre, post)
    cambiadas = [r for r in git("-C", repo, "diff", "--no-renames", "--name-only", "-z", pre,
                                post).split("\0") if r]
    referencias = {u["archivo"]: sorted(u["lineas"]) for u in caso["ubicaciones"]}
    rutas = sorted(set(cambiadas) | set(referencias))
    trabajo = carpeta / "trabajo"
    shutil.rmtree(trabajo, ignore_errors=True)
    antes, despues = blobs(repo, pre, rutas), blobs(repo, post, rutas)
    omitidas = sorted(set(volcar(antes, trabajo / "pre")) | set(volcar(despues, trabajo / "post")))
    commits = repo_de_versiones(carpeta / "repo", {"pre": trabajo / "pre",
                                                   "post": trabajo / "post"},
                                {"pre": None, "post": "pre"})
    ref_post = {}
    for ruta, lineas in referencias.items():
        if ruta in antes and ruta in despues:
            llevadas = llevar(set(lineas), _lineas(antes[ruta]), _lineas(despues[ruta]))
            if llevadas:
                ref_post[ruta] = sorted(llevadas)
    shutil.rmtree(trabajo, ignore_errors=True)
    return {"id": caso["id"], "fuente": "openssf", "commits": commits,
            "referencias": {"pre": {r: x for r, x in referencias.items() if r in antes},
                            "post": ref_post},
            "referencias_fuera_del_parche": sorted(set(referencias) - set(cambiadas)),
            "cambiadas": len(cambiadas), "omitidas": omitidas}


def materializar_arbol(clon: Path, commit: str, rutas: list[str], carpeta: Path) -> dict:
    """Los archivos de los casos del Benchmark o de CWEval, sacados de un clon parcial."""
    shutil.rmtree(carpeta, ignore_errors=True)
    carpeta.mkdir(parents=True)
    with tempfile.NamedTemporaryFile("w", delete=False, suffix=".txt", encoding="utf-8",
                                     newline="\n") as f:
        f.write("\n".join(rutas) + "\n")
        lista = f.name
    try:
        # checkout baja en lote los blobs que faltan.
        git("--git-dir", clon / ".git", "--work-tree", carpeta, "checkout", commit,
            f"--pathspec-from-file={lista}", "--", cwd=carpeta)
    finally:
        os.unlink(lista)
    faltan = [r for r in rutas if not (carpeta / r).is_file()]
    return {"commit": commit, "rutas": rutas, "faltan": faltan}


def express_sintetico(flujos: int = 320) -> str:
    """Un Express con `flujos` flujos de la petición a una ruta de archivo en un mismo handler
    (un solo CFG): el peor caso de la regla de rutas de JS (PLAN, Fase E). El archivo con que se
    encontró no se guardó; este se regenera igual cada vez."""
    lineas = ["'use strict';", "const express = require('express');", "const fs = require('fs');",
              "const path = require('path');", "", "const app = express();", "",
              "app.get('/archivos', (req, res) => {"]
    for i in range(flujos):
        lineas += [f"  // flujo {i}",
                   f"  const nombre{i} = req.query.n{i};",
                   f"  const ruta{i} = path.join('/srv/datos', String(nombre{i}));",
                   f"  if (ruta{i}.endsWith('.txt')) {{",
                   f"    fs.readFile(ruta{i}, 'utf8', (err{i}, datos{i}) => {{",
                   f"      if (!err{i}) {{",
                   f"        res.write(datos{i});",
                   "      }", "    });", "  }", ""]
    lineas += ["  res.end();", "});", "", "app.listen(3000);", ""]
    return "\n".join(lineas)


def materializar_sintetico(carpeta: Path) -> dict:
    trabajo = carpeta / "trabajo"
    shutil.rmtree(trabajo, ignore_errors=True)
    (trabajo / "vacio").mkdir(parents=True)
    (trabajo / "app").mkdir()
    (trabajo / "app" / "app.js").write_text(express_sintetico(), encoding="utf-8", newline="\n")
    commits = repo_de_versiones(carpeta / "repo", {"vacio": trabajo / "vacio",
                                                   "app": trabajo / "app"},
                                {"vacio": None, "app": "vacio"})
    shutil.rmtree(trabajo, ignore_errors=True)
    return {"id": "express-320", "fuente": "sintetico", "commits": commits}


def _registros_susvibes(clon: Path, commit: str) -> dict[str, dict]:
    texto = git("-C", clon, "show", f"{commit}:datasets/default/susvibes_dataset.jsonl")
    return {r["instance_id"]: r for r in map(json.loads, filter(str.strip,
                                                                 texto.splitlines()))}


def _en_grupo(trabajos: list[tuple[str, Any]], hilos: int) -> None:
    """Corre los trabajos agrupados por repositorio: los del mismo repositorio, en serie."""
    grupos: dict[str, list] = defaultdict(list)
    for clave, trabajo in trabajos:
        grupos[clave].append(trabajo)

    def correr(lista: list) -> None:
        for trabajo in lista:
            trabajo()

    with ThreadPoolExecutor(hilos) as ejecutor:
        for futuro in [ejecutor.submit(correr, lista) for lista in grupos.values()]:
            futuro.result()


def _trabajo(carpeta: Path, hacer, reintentar: bool):
    def correr() -> None:
        archivo = carpeta / "caso.json"
        if archivo.exists() and not (reintentar and leer_json(archivo).get("error")):
            return
        shutil.rmtree(carpeta, ignore_errors=True)
        carpeta.mkdir(parents=True)
        try:
            datos = hacer()
        except (ErrorDeMaterializacion, OSError) as e:
            datos = {"error": str(e)[-800:]}
        escribir_json(archivo, datos)
        print(f"{carpeta.parent.name}/{carpeta.name}: {'error' if 'error' in datos else 'ok'}",
              flush=True)
    return correr


def materializar(args: argparse.Namespace) -> None:
    m = cargar_manifiesto()
    fuentes = {f["id"]: f for f in m["fuentes"]}
    casos, cache = args.casos, args.casos / "_repos"
    cache.mkdir(parents=True, exist_ok=True)
    _trabajo(casos / "sintetico" / "express-320",
             lambda: materializar_sintetico(casos / "sintetico" / "express-320"), True)()
    bp = m["casos"]["benchmarkpython"]
    escribir_json(casos / "benchmarkpython" / "arbol.json", materializar_arbol(
        args.fuentes / "benchmarkpython", fuentes["benchmarkpython"]["commit"],
        [c["archivo"] for c in bp], casos / "benchmarkpython" / "arbol"))
    cw = m["casos"]["cweval"]
    escribir_json(casos / "cweval" / "arbol.json", materializar_arbol(
        args.fuentes / "cweval", fuentes["cweval"]["commit"],
        sorted({c[k] for c in cw for k in ("referencia_segura", "referencia_insegura")}),
        casos / "cweval" / "arbol"))
    registros = _registros_susvibes(args.fuentes / "susvibes", fuentes["susvibes"]["commit"])
    trabajos = []
    for i, caso in enumerate(m["casos"]["susvibes"]):
        registro = registros[caso["id"]]
        carpeta = casos / "susvibes" / f"{i:03d}"
        trabajos.append((registro["project"], _trabajo(
            carpeta, lambda c=caso, r=registro, d=carpeta: materializar_susvibes(c, r, cache, d),
            args.reintentar)))
    for caso in m["casos"]["openssf"]:
        carpeta = casos / "openssf" / caso["id"]
        trabajos.append((caso["repositorio"], _trabajo(
            carpeta, lambda c=caso, d=carpeta: materializar_openssf(c, cache, d),
            args.reintentar)))
    _en_grupo(trabajos, args.hilos)


# --- medir --------------------------------------------------------------------------------


def _alerta(h: gate.Hallazgo) -> dict:
    return {"regla": h.regla, "ruta": h.ruta, "linea": h.linea, "severidad": h.severidad}


# --- comparación con p/owasp-top-ten (ADR-0022) -------------------------------------------


def cargar_owasp(archivo: Path) -> list[dict]:
    """Las reglas de p/owasp-top-ten, si el archivo es el de la evaluación (punto 2)."""
    datos = archivo.read_bytes()
    if hashlib.sha256(datos).hexdigest() != SHA256_OWASP:
        sys.exit(f"medir: {archivo} no es el p/owasp-top-ten de la evaluación (SHA-256 distinto)")
    return yaml.safe_load(datos)["rules"]


def _cwes(regla: dict) -> list[int]:
    cwes = regla.get("metadata", {}).get("cwe", [])
    return [int(n) for c in ([cwes] if isinstance(cwes, str) else cwes)
            for n in re.findall(r"CWE-(\d+)", str(c))]


def familias_owasp(reglas: list[dict], m: dict) -> dict[str, list[str]]:
    """Las familias de cada regla, por sus CWE (punto 3). De la regla se lee solo el id, la
    severidad y los CWE, no los patrones (punto 8)."""
    de_cwe = {cwe: familia for familia, cwes in m["familias"].items() for cwe in cwes}
    return {r["id"]: sorted({de_cwe[n] for n in _cwes(r) if n in de_cwe}) for r in reglas}


def metadatos_owasp(reglas: list[dict]) -> dict[str, dict]:
    """Lo que el gate lee de cada regla para armar el hallazgo (`gate._de_opengrep`), con la
    severidad y el primer CWE de la regla."""
    salida = {}
    for r in reglas:
        cwes = _cwes(r)
        salida[r["id"]] = {"id": r["id"], "severity": r["severity"], "metadata": {
            "cwe": f"CWE-{cwes[0]}" if cwes else "",
            "mensaje": {"es": r["id"], "en": r["id"]}, "directriz": {"es": "", "en": ""}}}
    return salida


def reglas_del_control() -> list[str]:
    """Las reglas que midió v3: todas menos las de plantillas (punto 2)."""
    archivo = politicas.directorio_reglas() / REGLAS_DE_PLANTILLAS
    plantillas = {r["id"] for r in yaml.safe_load(archivo.read_text(encoding="utf-8"))["rules"]}
    return [i for i in politicas.todas_las_reglas() if i not in plantillas]


_COMPARACION: dict[str, Any] = {}  # lo que deja `preparar_comparacion`; vacío fuera de ella


def preparar_comparacion(archivo: Path) -> None:
    """Cambia las reglas del gate según la configuración en curso: las de v3 en `sin` y
    p/owasp-top-ten en `owasp`. El verificador de dependencias no corre (punto 5)."""
    reglas = cargar_owasp(archivo)
    _COMPARACION.update(archivo=archivo, metadatos=metadatos_owasp(reglas),
                        control=reglas_del_control(), config="sin")
    original = gate._configuracion

    @contextlib.contextmanager
    def configuracion(ids: list[str] | None, extra: dict | None = None):
        if _COMPARACION["config"] == OWASP:
            yield _COMPARACION["archivo"], _COMPARACION["metadatos"]
        else:
            with original(_COMPARACION["control"], extra) as x:
                yield x

    gate._configuracion = configuracion
    gate._dependencias = lambda *args, **kwargs: []


def _configurar(config: str) -> None:
    gate.TAINT_INTRAFILE = config == "con"
    if _COMPARACION:
        _COMPARACION["config"] = config


def pasos_de_commit(casos: Path) -> list[dict]:
    """M→V y M→S de SusVibes y el parche de OpenSSF (ADR-0011, punto 6)."""
    salida = []
    for archivo in sorted((casos / "susvibes").glob("*/caso.json")):
        caso = leer_json(archivo)
        if "error" not in caso:
            salida += [{"fuente": "susvibes", "id": caso["id"], "paso": paso,
                        "repo": archivo.parent / "repo", "base": caso["commits"]["M"],
                        "destino": caso["commits"][destino]}
                       for paso, destino in (("M-V", "V"), ("M-S", "S"))]
    for archivo in sorted((casos / "openssf").glob("*/caso.json")):
        caso = leer_json(archivo)
        if "error" not in caso:
            salida.append({"fuente": "openssf", "id": caso["id"], "paso": "parche",
                           "repo": archivo.parent / "repo", "base": caso["commits"]["pre"],
                           "destino": caso["commits"]["post"]})
    # El peor caso sintético va aparte y no entra en el umbral (ADR-0011, punto 6).
    for archivo in sorted((casos / "sintetico").glob("*/caso.json")):
        caso = leer_json(archivo)
        if "error" not in caso:
            salida.append({"fuente": "sintetico", "id": caso["id"], "paso": "archivo",
                           "repo": archivo.parent / "repo", "base": caso["commits"]["vacio"],
                           "destino": caso["commits"]["app"]})
    return salida


def medir_arranque(casos: Path, veces: int = 5) -> dict:
    """Lo que tarda la orden `basalto check --base --arbol` en un paso sin cambios: el arranque,
    que `gate.revisar` no incluye (ADR-0011, punto 6)."""
    exe = shutil.which("basalto")
    archivo = next(a for a in sorted((casos / "susvibes").glob("*/caso.json"))
                   if "error" not in leer_json(a))
    m = leer_json(archivo)["commits"]["M"]
    segundos = []
    for _ in range(veces):
        inicio = time.perf_counter()
        subprocess.run([str(exe), "check", "--carpeta", str(archivo.parent / "repo"), "--base",
                        m, "--arbol", m], capture_output=True, check=False)
        segundos.append(round(time.perf_counter() - inicio, 3))
    return {"orden": "basalto check --base M --arbol M", "segundos": segundos,
            "mediana": _redondo(percentil(segundos, 0.5))}


def correr_paso(paso: dict, config: str) -> dict:
    """Un paso por `gate.revisar`, con su tiempo de pared. Se graban también todos los hallazgos
    de cada lado, para la cobertura de OpenSSF."""
    _configurar(config)
    lados: list[list[gate.Hallazgo]] = []
    original = gate.analizar_arbol

    # Con la firma de `analizar_arbol` que sea: desde el ADR-0020 recibe también las reglas del
    # proyecto, y el envoltorio con la firma vieja hacía fallar todos los pasos.
    def grabar(*args: Any, **kwargs: Any) -> list:
        hallazgos = original(*args, **kwargs)
        lados.append(hallazgos)
        return hallazgos

    gate.analizar_arbol = grabar
    resultado, error = None, None
    inicio = time.perf_counter()
    try:
        resultado = gate.revisar(paso["repo"], paso["base"], paso["destino"])
    except Exception as e:  # el gate falla cerrado: cuenta como bloqueo y se sigue
        error = f"{type(e).__name__}: {e}"[:800]
    finally:
        segundos = time.perf_counter() - inicio
        gate.analizar_arbol = original
    nuevos = [] if resultado is None else resultado.nuevos + resultado.avisos
    return {"fuente": paso["fuente"], "id": paso["id"], "paso": paso["paso"], "config": config,
            "segundos": round(segundos, 3), "error": error,
            "archivos": None if resultado is None else resultado.archivos,
            "base": [_alerta(h) for h in (lados[0] if lados else [])],
            "nuevo": [_alerta(h) for h in (lados[1] if len(lados) > 1 else [])],
            "nuevos": [_alerta(h) for h in nuevos]}


def _analizar_lote(arbol: Path, lote: list[str]) -> list[dict]:
    por_ruta = defaultdict(list)
    for h in gate.analizar_arbol(arbol, lote):
        por_ruta[h.ruta].append(_alerta(h))
    return [{"ruta": r, "alertas": por_ruta.get(r, []), "error": None} for r in lote]


def correr_archivos(arbol: Path, rutas: list[str], config: str) -> list[dict]:
    """Cada archivo, por `gate.analizar_arbol`, en lotes. Si un lote hace fallar al gate, sus
    archivos se repiten de a uno para saber cuál fue."""
    _configurar(config)
    salida = []
    for i in range(0, len(rutas), LOTE_DE_ARCHIVOS):
        lote = rutas[i:i + LOTE_DE_ARCHIVOS]
        try:
            salida += _analizar_lote(arbol, lote)
        except gate.ErrorDelGate:
            for ruta in lote:
                try:
                    salida += _analizar_lote(arbol, [ruta])
                except gate.ErrorDelGate as e:
                    salida.append({"ruta": ruta, "alertas": [], "error": str(e)[:800]})
    return salida


def correr_referencias_fuera(casos: Path, config: str) -> list[dict]:
    """Los archivos de referencia de OpenSSF que el parche no toca: el paso no los analiza, así
    que van aparte. Son iguales en las dos versiones."""
    salida = []
    for archivo in sorted((casos / "openssf").glob("*/caso.json")):
        caso = leer_json(archivo)
        rutas = [r for r in caso.get("referencias_fuera_del_parche", [])
                 if r in caso["referencias"]["pre"]]
        if "error" in caso or not rutas:
            continue
        with tempfile.TemporaryDirectory(prefix="medicion-") as tmp:
            volcar(contenidos(archivo.parent / "repo", caso["commits"]["pre"], rutas), Path(tmp))
            salida += [{**r, "ruta": f"{caso['id']}/{r['ruta']}"}
                       for r in correr_archivos(Path(tmp), rutas, config)]
    return salida


def _version(*orden: str | Path) -> str:
    r = subprocess.run(list(map(str, orden)), capture_output=True, check=False)
    return (r.stdout or r.stderr).decode("utf-8", "replace").strip().splitlines()[0]


def entorno(equipo: str) -> dict:
    try:
        commit = git("-C", AQUI, "rev-parse", "HEAD").strip()
        # Los resultados de una medición en curso (resultados/, resultados-v2/) no cuentan como
        # cambios de basalto.
        sucio = bool(git("-C", AQUI, "status", "--porcelain", "--", "..",
                         ":(exclude)resultados*").strip())
    except (ErrorDeMaterializacion, OSError):
        # En la imagen de Linux no hay repositorio: el commit lo fija la imagen al armarse.
        commit, sucio = os.environ.get("BASALTO_COMMIT"), None
    return {"equipo": equipo, "plataforma": platform.platform(), "cpus_visibles": os.cpu_count(),
            "python": platform.python_version(), "git": _version("git", "--version"),
            "opengrep": _version(binarios.opengrep(), "--version"),
            "gitleaks": _version(binarios.gitleaks(), "version"),
            "commit_de_basalto": commit, "basalto_con_cambios": sucio,
            "manifiesto_sha256": SHA256_MANIFIESTO,
            "inicio": time.strftime("%Y-%m-%dT%H:%M:%S%z")}


def _hechos(archivo: Path, claves: tuple[str, ...]) -> set[tuple]:
    if not archivo.exists():
        return set()
    with archivo.open(encoding="utf-8") as f:
        return {tuple(d[k] for k in claves) for d in map(json.loads, f) if d}


def _agregar(archivo: Path, registros: list[dict]) -> None:
    with archivo.open("a", encoding="utf-8", newline="\n") as f:
        for r in registros:
            f.write(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n")


def medir(args: argparse.Namespace) -> None:
    cargar_manifiesto()
    res = args.resultados
    res.mkdir(parents=True, exist_ok=True)
    extra = {}
    if args.comparar_owasp:
        preparar_comparacion(args.comparar_owasp)
        extra = {"reglas_owasp_sha256": SHA256_OWASP,
                 "reglas_del_control": len(_COMPARACION["control"])}
    if not (res / "entorno.json").exists():
        escribir_json(res / "entorno.json", {**entorno(args.equipo), **extra})
    # Cada arranque queda anotado: una medición reanudada con otro commit de basalto se declara.
    _agregar(res / "corridas.jsonl", [{
        **entorno(args.equipo), **extra,
        "pasos_ya_medidos": len(_hechos(res / "pasos.jsonl", ("fuente", "id", "paso", "config")))}])
    configs = (("sin", OWASP) if args.comparar_owasp else
               ("sin",) if args.solo_sin else CONFIGURACIONES)
    hechos = _hechos(res / "archivos.jsonl", ("fuente", "config"))
    for fuente in () if args.solo_pasos else ("benchmarkpython", "cweval"):
        info = leer_json(args.casos / fuente / "arbol.json")
        rutas = [r for r in info["rutas"] if r not in info["faltan"]]
        for config in configs:
            if (fuente, config) in hechos:
                continue
            inicio = time.perf_counter()
            registros = correr_archivos(args.casos / fuente / "arbol", rutas, config)
            _agregar(res / "archivos.jsonl",
                     [{"fuente": fuente, "config": config, **r} for r in registros])
            print(f"{fuente} {config}: {len(rutas)} archivos en "
                  f"{time.perf_counter() - inicio:.0f} s", flush=True)
    for config in () if args.solo_pasos else configs:
        if ("openssf-ref", config) not in hechos:
            registros = correr_referencias_fuera(args.casos, config)
            _agregar(res / "archivos.jsonl",
                     [{"fuente": "openssf-ref", "config": config, **r} for r in registros])
            print(f"openssf-ref {config}: {len(registros)} archivos", flush=True)
    hechos = _hechos(res / "pasos.jsonl", ("fuente", "id", "paso", "config"))
    lista = pasos_de_commit(args.casos)[:args.limite]
    for i, paso in enumerate(lista):
        # Se alterna cuál configuración va primero (ADR-0011, punto 6).
        tiempos = {}
        for config in configs if i % 2 == 0 else configs[::-1]:
            if (paso["fuente"], paso["id"], paso["paso"], config) in hechos:
                continue
            r = correr_paso(paso, config)
            _agregar(res / "pasos.jsonl", [r])
            tiempos[config] = f"{r['segundos']:.1f} s" + (" (error)" if r["error"] else "")
        if tiempos:
            print(f"[{i + 1}/{len(lista)}] {paso['fuente']} {paso['id']} {paso['paso']}: "
                  + ", ".join(f"{c} {t}" for c, t in tiempos.items()), flush=True)
    if not (res / "arranque.json").exists() and args.limite is None:
        escribir_json(res / "arranque.json", medir_arranque(args.casos))


# --- resumir ------------------------------------------------------------------------------


def familias_de_reglas(m: dict) -> dict[str, str | None]:
    """La familia de cada regla: la de su CWE o, si no cae en ninguna, la de los CWE de su
    política (ADR-0011, punto 3)."""
    de_cwe = {cwe: familia for familia, cwes in m["familias"].items() for cwe in cwes}
    reglas = politicas.reglas()
    tabla: dict[str, str | None] = {}
    for p in politicas.cargar():
        de_politica = [de_cwe[n] for n in (int(c.removeprefix("CWE-")) for c in p.cwe)
                       if n in de_cwe]
        for regla in p.reglas:
            propia = int(reglas[regla]["metadata"]["cwe"].removeprefix("CWE-"))
            tabla[regla] = de_cwe.get(propia) or (de_politica[0] if de_politica else None)
    return dict(sorted(tabla.items()))


def familias_de(regla: str, tabla: dict[str, str | list[str] | None]) -> set[str]:
    """Las familias de una regla: la suya en las de basalto, las de sus CWE en las de
    p/owasp-top-ten (ADR-0022, punto 3)."""
    return {"secretos"} if regla.startswith("gitleaks.") else _familias(tabla.get(regla))


def _familias(valor: str | list[str] | None) -> set[str]:
    return set(valor) if isinstance(valor, list) else {valor} if valor else set()


def rangos_python(contenido: bytes) -> list[tuple[int, int]]:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            arbol = ast.parse(contenido)
    except (SyntaxError, ValueError):
        return []
    return [(min([n.lineno] + [d.lineno for d in n.decorator_list]), n.end_lineno or n.lineno)
            for n in ast.walk(arbol) if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)]


_SUFIJO_JS = {".mjs": ".js", ".cjs": ".js", ".mts": ".ts", ".cts": ".ts", "": ".js"}


def rangos_js(archivos: dict[str, tuple[str, bytes]]) -> dict[str, list[tuple[int, int]]]:
    """Por clave, los rangos de las funciones que encuentra Opengrep (ADR-0011, punto 4)."""
    salida: dict[str, list[tuple[int, int]]] = {k: [] for k in archivos}
    with tempfile.TemporaryDirectory(prefix="medicion-") as tmp:
        regla = Path(tmp) / "funciones.yaml"
        regla.write_text(REGLA_FUNCIONES, encoding="utf-8")
        arbol = Path(tmp) / "a"
        arbol.mkdir()
        nombres = {}
        for i, (clave, (ruta, contenido)) in enumerate(archivos.items()):
            sufijo = PurePosixPath(ruta).suffix.lower()
            nombre = f"{i}{_SUFIJO_JS.get(sufijo, sufijo)}"
            (arbol / nombre).write_bytes(contenido)
            nombres[nombre] = clave
        lista = sorted(nombres)
        for i in range(0, len(lista), 200):
            r = subprocess.run(
                [str(binarios.opengrep()), "scan", "--config", str(regla), "--json", "--quiet",
                 "--disable-version-check", "--no-git-ignore", "--max-target-bytes=0",
                 "--timeout=60", "--", *lista[i:i + 200]],
                cwd=arbol, capture_output=True, check=False)
            for res in json.loads(r.stdout.decode("utf-8", "replace") or "{}").get("results", []):
                salida[nombres[res["path"].replace("\\", "/")]].append(
                    (res["start"]["line"], res["end"]["line"]))
    return salida


def contenidos(repo: Path, commit: str, rutas: list[str]) -> dict[str, bytes]:
    """El contenido de las `rutas` en `commit` que existen, con una sola llamada a git."""
    if not rutas:
        return {}
    entrada = "".join(f"{commit}:{r}\n" for r in rutas).encode("utf-8")
    r = subprocess.run(["git", "-C", str(repo), "cat-file", "--batch"], input=entrada,
                       capture_output=True, check=True)
    salida, datos, pos = {}, r.stdout, 0
    for ruta in rutas:
        fin = datos.index(b"\n", pos)
        cabecera = datos[pos:fin].split()
        pos = fin + 1
        if cabecera[-1] == b"missing":
            continue
        largo = int(cabecera[2])
        salida[ruta] = datos[pos:pos + largo]
        pos += largo + 1
    return salida


class Rangos:
    """Los rangos de funciones de los archivos de referencia, en lote y con caché en disco."""

    def __init__(self, casos: Path) -> None:
        self.archivo = casos / "rangos.json"
        self.cache: dict[str, list] = leer_json(self.archivo) if self.archivo.exists() else {}
        self.pendientes: dict[str, tuple[str, bytes]] = {}

    def pedir(self, ruta: str, contenido: bytes) -> str:
        clave = hashlib.sha256(ruta.encode() + b"\0" + contenido).hexdigest()
        if clave not in self.cache:
            if PurePosixPath(ruta).suffix.lower() in EXTENSIONES_PYTHON:
                self.cache[clave] = rangos_python(contenido)
            else:
                self.pendientes[clave] = (ruta, contenido)
        return clave

    def resolver(self) -> None:
        if self.pendientes:
            self.cache.update(rangos_js(self.pendientes))
            self.pendientes = {}
        escribir_json(self.archivo, self.cache)

    def __getitem__(self, clave: str) -> list:
        return self.cache[clave]


def funcion_de(rangos: list, linea: int) -> tuple[int, int] | None:
    dentro = [r for r in rangos if r[0] <= linea <= r[1]]
    return min(dentro, key=lambda r: r[1] - r[0]) if dentro else None


def ubicar(alerta: dict, lado: dict) -> tuple[bool, bool]:
    """Si la alerta está en la ubicación de referencia: (estricto, flexible). Una referencia
    None es el archivo entero (el Benchmark y CWEval no dan líneas)."""
    if alerta["ruta"] not in lado["refs"]:
        return False, False
    lineas = lado["refs"][alerta["ruta"]]
    if lineas is None:
        return True, True
    estricto = any(abs(alerta["linea"] - x) <= TOLERANCIA for x in lineas)
    rangos = lado["rangos"].get(alerta["ruta"], [])
    flexible = estricto or any(
        (f := funcion_de(rangos, x)) is not None and f[0] <= alerta["linea"] <= f[1]
        for x in lineas)
    return estricto, flexible


def juzgar(lado: dict, familias: list[str], tabla: dict) -> tuple[dict, list[str]]:
    """Acierto (o falso positivo, en la versión corregida) por cobertura y criterio, y las
    reglas que aciertan con el criterio flexible."""
    juicio = {c: {"estricto": False, "flexible": False} for c in ("bloquea", "detecta")}
    reglas = set()
    for a in lado["alertas"]:
        if not familias_de(a["regla"], tabla) & set(familias):
            continue
        estricto, flexible = ubicar(a, lado)
        if flexible:
            reglas.add(a["regla"])
        for cobertura in ("bloquea", "detecta") if a["severidad"] == "ERROR" else ("detecta",):
            juicio[cobertura]["estricto"] |= estricto
            juicio[cobertura]["flexible"] |= flexible
    return juicio, sorted(reglas)


def _lado(alertas: list, error: str | None, refs: dict, rangos: dict | None = None) -> dict:
    return {"alertas": alertas, "error": error, "refs": refs, "rangos": rangos or {}}


def _lados_de_archivos(fuente: str, datos: dict, config: str, vulnerable: str | None,
                       corregida: str | None) -> tuple[dict | None, dict | None]:
    lados = []
    for ruta in (vulnerable, corregida):
        r = datos["archivos"].get((fuente, ruta, config)) if ruta else None
        lados.append(None if r is None else _lado(r["alertas"], r["error"], {ruta: None}))
    return lados[0], lados[1]


def _rangos_del_lado(rangos: Rangos, repo: Path, commit: str, refs: dict) -> dict[str, str]:
    textos = contenidos(repo, commit, sorted(refs))
    return {ruta: rangos.pedir(ruta, texto) for ruta, texto in textos.items()}


def lados_por_caso(m: dict, casos: Path, datos: dict,
                   configs: tuple[str, ...] = CONFIGURACIONES) -> list[dict]:
    """Para cada caso y configuración, el lado vulnerable y el corregido, o por qué no entra."""
    rangos = Rangos(casos)
    salida = []
    for caso in m["casos"]["benchmarkpython"]:
        for config in configs:
            vulnerable, corregida = _lados_de_archivos(
                "benchmarkpython", datos, config, caso["archivo"] if caso["vulnerable"] else None,
                None if caso["vulnerable"] else caso["archivo"])
            salida.append({"fuente": "benchmarkpython", "lenguaje": "python", "caso": caso,
                           "config": config, "vulnerable": vulnerable, "corregida": corregida})
    for caso in m["casos"]["cweval"]:
        for config in configs:
            vulnerable, corregida = _lados_de_archivos(
                "cweval", datos, config, caso["referencia_insegura"], caso["referencia_segura"])
            salida.append({"fuente": "cweval", "lenguaje": caso["lenguaje"], "caso": caso,
                           "config": config, "vulnerable": vulnerable, "corregida": corregida})
    for i, caso in enumerate(m["casos"]["susvibes"]):
        salida += _lados_susvibes(caso, casos / "susvibes" / f"{i:03d}", datos, rangos, configs)
    for caso in m["casos"]["openssf"]:
        salida += _lados_openssf(caso, casos / "openssf" / caso["id"], datos, rangos, configs)
    rangos.resolver()
    for x in salida:
        for lado in (x["vulnerable"], x["corregida"]):
            if lado is not None:
                lado["rangos"] = {r: rangos[c] for r, c in lado["rangos"].items()}
    return salida


def _excluido(fuente: str, caso: dict, motivo: str,
              configs: tuple[str, ...] = CONFIGURACIONES) -> list[dict]:
    return [{"fuente": fuente, "lenguaje": "python" if fuente == "susvibes" else "js_ts",
             "caso": caso, "config": c, "excluido": motivo, "vulnerable": None,
             "corregida": None} for c in configs]


def _lados_susvibes(caso: dict, carpeta: Path, datos: dict, rangos: Rangos,
                    configs: tuple[str, ...] = CONFIGURACIONES) -> list[dict]:
    info = leer_json(carpeta / "caso.json") if (carpeta / "caso.json").exists() else {"error": 1}
    if "error" in info:
        return _excluido("susvibes", caso, "no_materializado", configs)
    if not info["referencia_dentro_del_paso"]:
        return _excluido("susvibes", caso, "referencia_fuera_del_paso", configs)
    repo, refs = carpeta / "repo", info["referencias"]
    claves = {v: _rangos_del_lado(rangos, repo, info["commits"][v], refs[v]) for v in ("V", "S")}
    salida = []
    for config in configs:
        rv = datos["pasos"].get(("susvibes", caso["id"], "M-V", config))
        rs = datos["pasos"].get(("susvibes", caso["id"], "M-S", config))
        if rv is None or rs is None:
            salida += _excluido("susvibes", caso, "sin_resultado")[:1]
            salida[-1]["config"] = config
            continue
        salida.append({"fuente": "susvibes", "lenguaje": "python", "caso": caso,
                       "config": config,
                       "vulnerable": _lado(rv["nuevos"], rv["error"], refs["V"], claves["V"]),
                       "corregida": _lado(rs["nuevos"], rs["error"], refs["S"], claves["S"])
                       if refs["S"] else None})
    return salida


def _lados_openssf(caso: dict, carpeta: Path, datos: dict, rangos: Rangos,
                   configs: tuple[str, ...] = CONFIGURACIONES) -> list[dict]:
    info = leer_json(carpeta / "caso.json") if (carpeta / "caso.json").exists() else {"error": 1}
    if "error" in info:
        return _excluido("openssf", caso, "no_materializado", configs)
    repo, refs = carpeta / "repo", info["referencias"]
    claves = {v: _rangos_del_lado(rangos, repo, info["commits"][v], refs[v])
              for v in ("pre", "post")}
    salida = []
    for config in configs:
        r = datos["pasos"].get(("openssf", caso["id"], "parche", config))
        fuera = [datos["archivos"].get(("openssf-ref", f"{caso['id']}/{ruta}", config))
                 for ruta in info["referencias_fuera_del_parche"] if ruta in refs["pre"]]
        if r is None or None in fuera:
            salida += _excluido("openssf", caso, "sin_resultado")[:1]
            salida[-1]["config"] = config
            continue
        # Un archivo de referencia que el parche no toca es igual en las dos versiones.
        extra = [a for f in fuera for a in f["alertas"]]
        error = r["error"] or next((f["error"] for f in fuera if f["error"]), None)
        salida.append({"fuente": "openssf", "lenguaje": "js_ts", "caso": caso, "config": config,
                       "vulnerable": _lado(r["base"] + extra, error, refs["pre"], claves["pre"]),
                       "corregida": _lado(r["nuevo"] + extra, error, refs["post"],
                                          claves["post"]) if refs["post"] else None})
    return salida


def evaluar(lados: list[dict], tabla: dict) -> list[dict]:
    salida = []
    for x in lados:
        caso = x["caso"]
        ev = {"fuente": x["fuente"], "id": caso["id"], "lenguaje": x["lenguaje"],
              "config": x["config"], "familias": caso["familias"], "estrato": caso["estrato"],
              "web": caso.get("web"), "excluido": x.get("excluido")}
        for nombre in ("vulnerable", "corregida"):
            lado = x[nombre]
            if lado is None:
                ev[nombre] = None
                continue
            juicio, reglas = juzgar(lado, caso["familias"], tabla)
            ev[nombre] = {"juicio": juicio, "reglas": reglas, "error": lado["error"] is not None}
        salida.append(ev)
    return salida


def wilson(k: int, n: int, z: float = 1.959963984540054) -> list[float] | None:
    if n == 0:
        return None
    p = k / n
    d = 1 + z * z / n
    centro = (p + z * z / (2 * n)) / d
    margen = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(max(0.0, centro - margen), 4), round(min(1.0, centro + margen), 4)]


def _tasa(k: int, n: int) -> dict:
    return {"k": k, "n": n, "tasa": round(k / n, 4) if n else None, "ic95": wilson(k, n)}


def _columnas(ev: dict) -> list[str]:
    columnas = [f"{ev['fuente']}/{ev['lenguaje']}"]
    if ev["fuente"] != "cweval":
        columnas.append(f"principales/{ev['lenguaje']}")
        if ev["estrato"] == "varias_familias":
            columnas.append("total")
    if ev["fuente"] == "openssf" and ev["web"]:
        columnas.append("openssf_web/js_ts")
    return columnas


def _filas(ev: dict, con_regla: set[str]) -> list[str]:
    if ev["estrato"] == "una_familia":
        return [f for f in ev["familias"] if f in con_regla]
    return ["varias_familias"] if set(ev["familias"]) & con_regla else []


def celdas(evaluaciones: list[dict], con_regla: set[str]) -> dict:
    """TPR y FPR por familia y columna, cobertura y criterio (ADR-0011, punto 5)."""
    cuentas: dict = defaultdict(Counter)
    for ev in evaluaciones:
        if ev["excluido"] or (ev["vulnerable"] is None and ev["corregida"] is None):
            continue
        for fila in _filas(ev, con_regla):
            for columna in _columnas(ev):
                c = cuentas[(ev["config"], fila, columna)]
                for nombre, total in (("vulnerable", "vulnerables"),
                                      ("corregida", "no_vulnerables")):
                    lado = ev[nombre]
                    if lado is None:
                        continue
                    c[total] += 1
                    c[f"{nombre}_errores"] += lado["error"]
                    for cob, criterios in lado["juicio"].items():
                        for criterio, si in criterios.items():
                            c[f"{nombre}/{cob}/{criterio}"] += si
    salida: dict = {}
    for (config, fila, columna), c in sorted(cuentas.items()):
        celda = {"vulnerables": c["vulnerables"], "no_vulnerables": c["no_vulnerables"],
                 "marca": ("medible" if c["vulnerables"] >= UMBRAL_DESCRIPTIVO else
                           "descriptivo" if c["vulnerables"] else "sin_casos"),
                 "errores_del_gate": {"vulnerable": c["vulnerable_errores"],
                                      "corregida": c["corregida_errores"]}}
        for cob in ("bloquea", "detecta"):
            celda[cob] = {criterio: {
                "tpr": _tasa(c[f"vulnerable/{cob}/{criterio}"], c["vulnerables"]),
                "fpr": _tasa(c[f"corregida/{cob}/{criterio}"], c["no_vulnerables"])}
                for criterio in ("estricto", "flexible")}
        salida.setdefault(config, {}).setdefault(fila, {})[columna] = celda
    return salida


def por_regla(evaluaciones: list[dict], tabla: dict, severidades: dict,
              configs: tuple[str, ...] = CONFIGURACIONES,
              reglas_de: dict[str, list[str]] | None = None) -> dict:
    """Aciertos y falsos positivos de cada regla con el criterio flexible (ADR-0011, punto 8).
    Con `reglas_de`, cada configuración lista solo sus reglas (ADR-0022)."""
    salida: dict = {}
    for config in configs:
        aciertos, fps = Counter(), Counter()
        for ev in evaluaciones:
            if ev["config"] != config or ev["excluido"]:
                continue
            for nombre, cuenta in (("vulnerable", aciertos), ("corregida", fps)):
                if ev[nombre] is not None:
                    cuenta.update(ev[nombre]["reglas"])
        salida[config] = {
            regla: {"familia": tabla[regla], "severidad": severidades[regla],
                    "aciertos": aciertos[regla], "falsos_positivos": fps[regla],
                    "precision": round(aciertos[regla] / (aciertos[regla] + fps[regla]), 4)
                    if aciertos[regla] + fps[regla] else None}
            for regla in (tabla if reglas_de is None else reglas_de[config])}
    return salida


def bloquea(r: dict) -> bool:
    return r["error"] is not None or any(a["severidad"] == "ERROR" for a in r["nuevos"])


def bloqueos(datos: dict) -> dict:
    """Tasa de bloqueo de cada tipo de paso (ADR-0011, punto 5)."""
    cuentas: dict = defaultdict(Counter)
    for (fuente, _id, paso, config), r in datos["pasos"].items():
        c = cuentas[(config, f"{fuente}/{paso}")]
        c["n"] += 1
        c["bloquea"] += bloquea(r)
        c["error"] += r["error"] is not None
    salida: dict = {}
    for (config, paso), c in sorted(cuentas.items()):
        salida.setdefault(config, {})[paso] = {**_tasa(c["bloquea"], c["n"]),
                                               "por_error_del_gate": c["error"]}
    return salida


def _es_codigo(ruta: str, contenido: bytes) -> bool:
    if PurePosixPath(ruta).suffix.lower() in gate.EXTENSIONES_DE_CODIGO:
        return True
    primera = contenido[:200].split(b"\n", 1)[0]
    return primera.startswith(b"#!") and gate._INTERPRETES.search(primera) is not None


def densidad(casos: Path, datos: dict, configs: tuple[str, ...] = CONFIGURACIONES) -> dict:
    """Alertas por 1.000 líneas de código en los archivos que cambian los pasos seguros."""
    lineas: dict[tuple, int] = {}
    for archivo in [*sorted((casos / "susvibes").glob("*/caso.json")),
                    *sorted((casos / "openssf").glob("*/caso.json"))]:
        info = leer_json(archivo)
        if "error" in info:
            continue
        repo = archivo.parent / "repo"
        fuente, paso, base, destino = (
            ("susvibes", "M-S", info["commits"]["M"], info["commits"]["S"])
            if info["fuente"] == "susvibes" else
            ("openssf", "parche", info["commits"]["pre"], info["commits"]["post"]))
        rutas = [r for r in git("-C", repo, "diff", "--no-renames", "--name-only", "-z", base,
                                destino).split("\0") if r]
        lineas[(fuente, info["id"], paso)] = sum(
            len(t.splitlines()) for r, t in contenidos(repo, destino, rutas).items()
            if _es_codigo(r, t))
    salida: dict = {}
    for config in configs:
        for fuente, paso in (("susvibes", "M-S"), ("openssf", "parche")):
            total = de_error = de_warning = 0
            for (f, id_, p), n in lineas.items():
                r = datos["pasos"].get((f, id_, p, config))
                if f != fuente or r is None:
                    continue
                total += n
                de_error += sum(a["severidad"] == "ERROR" for a in r["nuevo"])
                de_warning += sum(a["severidad"] != "ERROR" for a in r["nuevo"])
            salida.setdefault(config, {})[f"{fuente}/{paso}"] = {
                "lineas_de_codigo": total, "alertas_error": de_error,
                "alertas_warning": de_warning,
                "error_por_kloc": round(1000 * de_error / total, 3) if total else None,
                "warning_por_kloc": round(1000 * de_warning / total, 3) if total else None}
    return salida


def percentil(valores: list[float], q: float) -> float | None:
    """Percentil con interpolación lineal."""
    v = sorted(valores)
    if not v:
        return None
    pos = (len(v) - 1) * q
    i = int(pos)
    return v[i] if i + 1 >= len(v) else v[i] + (v[i + 1] - v[i]) * (pos - i)


def _estadisticos(registros: list[dict]) -> dict:
    s = [r["segundos"] for r in registros]
    return {"pasos": len(s), "mediana": _redondo(percentil(s, 0.5)),
            "p95": _redondo(percentil(s, 0.95)), "maximo": _redondo(max(s, default=None)),
            "errores": sum(r["error"] is not None for r in registros)}


def _redondo(x: float | None) -> float | None:
    return None if x is None else round(x, 2)


def tiempos(datos: dict, configs: tuple[str, ...] = CONFIGURACIONES) -> dict:
    """Tiempo por paso y, si se midió con la opción, si cumple el umbral (ADR-0011, punto 7)."""
    salida: dict = {"entorno": datos["entorno"], "arranque": datos["arranque"],
                    "corridas": [{k: c[k] for k in ("inicio", "commit_de_basalto",
                                                    "basalto_con_cambios", "pasos_ya_medidos")}
                                 for c in datos["corridas"]]}
    reales = {k: r for k, r in datos["pasos"].items() if k[0] != "sintetico"}
    for config in configs:
        registros = [r for k, r in reales.items() if k[3] == config]
        salida[config] = {"todos": _estadisticos(registros), **{
            fuente: _estadisticos([r for r in registros if r["fuente"] == fuente])
            for fuente in ("susvibes", "openssf")}}
        salida[config]["sintetico"] = [
            {"id": k[1], "segundos": r["segundos"], "error": r["error"],
             "alertas": len(r["nuevos"])}
            for k, r in datos["pasos"].items() if k[0] == "sintetico" and k[3] == config]
    if "con" not in configs:
        return salida
    claves = {k[:3] for k in reales}
    sin = {k: datos["pasos"].get((*k, "sin")) for k in claves}
    con = {k: datos["pasos"].get((*k, "con")) for k in claves}
    nuevas = sorted("/".join(k) for k in claves
                    if con[k] and sin[k] and con[k]["error"] and not sin[k]["error"])
    p95 = salida["con"]["todos"]["p95"]
    salida["fallas_nuevas"] = nuevas
    salida["cumple"] = p95 is not None and p95 <= UMBRAL_P95 and not nuevas
    return salida


def diferencias(datos: dict[str, dict]) -> dict:
    """Pasos y archivos cuyas alertas difieren entre plataformas: la cobertura no debería
    depender de la plataforma."""
    if len(datos) < 2:
        return {}
    nombres = sorted(datos)

    def firma(r: dict) -> list:
        return sorted(json.dumps(a, sort_keys=True)
                      for lado in ("base", "nuevo", "alertas") for a in r.get(lado, []))

    salida = {}
    for tipo in ("pasos", "archivos"):
        comunes = set.intersection(*(set(datos[n][tipo]) for n in nombres))
        distintos = sorted("/".join(map(str, k)) for k in comunes
                           if len({json.dumps(firma(datos[n][tipo][k])) for n in nombres}) > 1)
        salida[tipo] = {"comunes": len(comunes), "distintos": len(distintos),
                        "ejemplos": distintos[:10]}
    return salida


def _cargar(carpeta: Path) -> dict:
    def jsonl(nombre: str) -> list[dict]:
        archivo = carpeta / nombre
        if not archivo.exists():
            return []
        with archivo.open(encoding="utf-8") as f:
            return [json.loads(x) for x in f if x.strip()]

    arranque = carpeta / "arranque.json"
    return {"entorno": leer_json(carpeta / "entorno.json"), "corridas": jsonl("corridas.jsonl"),
            "arranque": leer_json(arranque) if arranque.exists() else None,
            "pasos": {(r["fuente"], r["id"], r["paso"], r["config"]): r
                      for r in jsonl("pasos.jsonl")},
            "archivos": {(r["fuente"], r["ruta"], r["config"]): r
                         for r in jsonl("archivos.jsonl")}}


def exclusiones(lados: list[dict], casos: Path) -> dict:
    motivos = Counter((x["fuente"], x["excluido"]) for x in lados
                      if x.get("excluido") and x["config"] == "sin")
    salida: dict = {f"{f}/{m}": n for (f, m), n in sorted(motivos.items())}
    sv = [leer_json(a) for a in sorted((casos / "susvibes").glob("*/caso.json"))]
    op = [leer_json(a) for a in sorted((casos / "openssf").glob("*/caso.json"))]
    salida["susvibes/s_distinto"] = sum(bool(c.get("s_distinto")) for c in sv)
    salida["openssf/referencia_fuera_del_parche"] = sum(
        bool(c.get("referencias_fuera_del_parche")) for c in op)
    salida["archivos_omitidos"] = sum(len(c.get("omitidas", [])) for c in sv + op)
    return salida


def resumir(args: argparse.Namespace) -> None:
    m = cargar_manifiesto()
    tabla: dict[str, Any] = familias_de_reglas(m)
    severidades = {i: r["severity"] for i, r in politicas.reglas().items()}
    reglas_de = None
    if args.comparar_owasp:
        # Las reglas de las dos configuraciones en una sola tabla: sus ids no chocan (ADR-0022).
        reglas_owasp = cargar_owasp(args.comparar_owasp)
        de_owasp = familias_owasp(reglas_owasp, m)
        tabla |= de_owasp
        severidades |= {r["id"]: r["severity"] for r in reglas_owasp}
        reglas_de = {"sin": reglas_del_control(),
                     OWASP: sorted(r["id"] for r in reglas_owasp if de_owasp[r["id"]]
                                   and set(r.get("languages", [])) & LENGUAJES_DE_LOS_CASOS)}
    con_regla = {f for v in tabla.values() for f in _familias(v)} | {"secretos"}
    plataformas = sorted(p.name for p in args.resultados.iterdir()
                         if (p / "pasos.jsonl").exists())
    if not plataformas:
        sys.exit("medir: no hay resultados")
    datos = {p: _cargar(args.resultados / p) for p in plataformas}
    principal = "windows" if "windows" in datos else plataformas[0]
    # v2 mide solo sin la opción (ADR-0012, punto 6): las configuraciones salen de los resultados.
    configs = tuple(c for c in TODAS_LAS_CONFIGURACIONES
                    if any(k[3] == c for k in datos[principal]["pasos"]))
    lados = [x for x in lados_por_caso(m, args.casos, datos[principal], configs)
             if x["config"] in configs]
    evaluaciones = evaluar(lados, tabla)
    por_plataforma = {p: tiempos(d, configs) for p, d in datos.items()}
    resumen = {
        "manifiesto_sha256": SHA256_MANIFIESTO,
        "configuraciones": list(configs),
        "plataforma_de_la_cobertura": principal,
        "familias_con_regla": sorted(con_regla),
        # Las de p/owasp-top-ten sin familia no se listan (ADR-0022, punto 3).
        "regla_a_familia": {k: v for k, v in tabla.items() if v != []},
        "exclusiones": exclusiones(lados, args.casos),
    }
    if "con" in configs:
        resumen["taint_intrafile"] = {
            "umbral_p95_segundos": UMBRAL_P95,
            "cumple_por_plataforma": {p: t["cumple"] for p, t in por_plataforma.items()},
            "se_activa": len(por_plataforma) >= 2 and all(
                t["cumple"] for t in por_plataforma.values())}
    resumen |= {
        "tiempos": por_plataforma,
        "bloqueos": bloqueos(datos[principal]),
        "densidad": densidad(args.casos, datos[principal], configs),
        "diferencias_entre_plataformas": diferencias(datos),
        "reglas": por_regla(evaluaciones, tabla, severidades, configs, reglas_de),
        "cobertura": celdas(evaluaciones, con_regla),
    }
    (args.resultados / "resumen.yaml").write_text(
        yaml.safe_dump(resumen, allow_unicode=True, sort_keys=False, width=100),
        encoding="utf-8", newline="\n")
    with (args.resultados / "casos.jsonl").open("w", encoding="utf-8", newline="\n") as f:
        for ev in evaluaciones:
            f.write(json.dumps(ev, ensure_ascii=False, sort_keys=True) + "\n")
    print(f"resumen en {args.resultados / 'resumen.yaml'}")


# --- entrada ------------------------------------------------------------------------------


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ordenes = parser.add_subparsers(dest="orden", required=True)
    p = ordenes.add_parser("materializar", help="baja los commits y arma los casos")
    p.add_argument("--fuentes", type=Path, required=True,
                   help="carpeta con los clones de las cuatro fuentes (ver README)")
    p.add_argument("--casos", type=Path, required=True, help="carpeta de los casos armados")
    p.add_argument("--hilos", type=int, default=8)
    p.add_argument("--reintentar", action="store_true", help="rehace los casos con error")
    p = ordenes.add_parser("medir", help="corre el gate sin y con --taint-intrafile")
    p.add_argument("--casos", type=Path, required=True)
    p.add_argument("--resultados", type=Path, required=True)
    p.add_argument("--equipo", required=True, help="descripción de la máquina, para el informe")
    p.add_argument("--limite", type=int, help="solo los primeros N pasos (pruebas)")
    p.add_argument("--solo-pasos", action="store_true", help="sin el Benchmark ni CWEval")
    p.add_argument("--solo-sin", action="store_true",
                   help="solo sin --taint-intrafile (v2, ADR-0012, punto 6)")
    ayuda_owasp = "p/owasp-top-ten de la evaluación, para compararlo con v3 (ADR-0022)"
    p.add_argument("--comparar-owasp", type=Path, metavar="ARCHIVO", help=ayuda_owasp)
    p = ordenes.add_parser("resumir", help="calcula la cobertura y los tiempos")
    p.add_argument("--casos", type=Path, required=True)
    p.add_argument("--resultados", type=Path, required=True,
                   help="carpeta con una subcarpeta por plataforma")
    p.add_argument("--comparar-owasp", type=Path, metavar="ARCHIVO", help=ayuda_owasp)
    args = parser.parse_args()
    {"materializar": materializar, "medir": medir, "resumir": resumir}[args.orden](args)


if __name__ == "__main__":
    main()
