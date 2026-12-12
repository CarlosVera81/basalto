"""Medición del verificador de dependencias nuevas (ADR-0014, punto 6), con los umbrales ya
fijados.

- ``corpus``: las dependencias directas de los manifiestos de la raíz (`requirements*.txt`,
  `requirements/*.txt`, `pyproject.toml`, `package.json`) de los proyectos de SusVibes (commit
  base) y de OpenSSF (commit vulnerable). Son dependencias legítimas, que un proyecto real
  declaró. Se leen de los clones parciales que dejó ``medir.py materializar``; los blobs se bajan
  al leerlos.
- ``verificar``: corre el verificador sobre cada dependencia única del corpus, contra los
  registros y OSV de hoy. Lo que bloquee es un falso positivo, salvo que el paquete se haya
  retirado o reportado después; se registra con la fecha. Se puede retomar.
- ``parecidas``: qué parte de los nombres de ossf/malicious-packages marca la señal de nombre
  parecido, sin red. No lee los reportes: cuenta también los de algunas versiones.
- ``resumir``: escribe `resumen.yaml`.

Uso, desde `herramienta/`::

    uv run python -I medicion/medir_dependencias.py corpus --repos <casos>/_repos
    uv run python -I medicion/medir_dependencias.py verificar
    uv run python -I medicion/medir_dependencias.py parecidas --malicious <clon>  # sin blobs
    uv run python -I medicion/medir_dependencias.py resumir
"""

import argparse
import json
import re
import subprocess
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath

import yaml

from basalto import dependencias as d

AQUI = Path(__file__).parent
MANIFIESTO = AQUI / "manifiesto.yaml"
RESULTADOS = AQUI / "resultados-dependencias"
HILOS = 6


def git(repo: Path, *args: str) -> bytes:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, check=True).stdout


def clon(repos: Path, url: str) -> Path:
    """El clon parcial que dejó `medir.py` para `url` (misma regla de nombres)."""
    nombre = re.sub(r"[^A-Za-z0-9._-]+", "_", url.removeprefix("https://github.com/"))
    return repos / f"{nombre}.git"


def es_manifiesto_de_la_raiz(ruta: str) -> bool:
    partes = PurePosixPath(ruta).parts
    if len(partes) == 1:
        return d.ecosistema_del_manifiesto(ruta) is not None
    return (len(partes) == 2 and partes[0] == "requirements" and ruta.endswith(".txt"))


def proyectos() -> list[tuple[str, str, str]]:
    """(fuente, url, commit) únicos, en orden."""
    casos = yaml.safe_load(MANIFIESTO.read_text(encoding="utf-8"))["casos"]
    lista = [("susvibes", f"https://github.com/{c['proyecto']}.git", c["commit_base"])
             for c in casos["susvibes"]]
    lista += [("openssf", c["repositorio"].removesuffix(".git") + ".git",
               c["commit_vulnerable"]) for c in casos["openssf"]]
    return list(dict.fromkeys(lista))


def corpus(args: argparse.Namespace) -> None:
    RESULTADOS.mkdir(exist_ok=True)
    filas, problemas = [], []
    for fuente, url, commit in proyectos():
        repo = clon(args.repos, url)
        try:
            rutas = [r for r in git(repo, "ls-tree", "-r", "--name-only", commit).decode(
                "utf-8", "replace").splitlines() if es_manifiesto_de_la_raiz(r)]
            for ruta in rutas:
                contenido = git(repo, "show", f"{commit}:{ruta}")
                try:
                    deps = d.del_manifiesto(ruta, contenido)
                except d.ErrorDeVerificacion as e:
                    problemas.append({"url": url, "commit": commit, "ruta": ruta,
                                      "error": str(e)[:300]})
                    continue
                filas += [{"fuente": fuente, "proyecto": url, "commit": commit, "ruta": ruta,
                           "ecosistema": x.ecosistema, "nombre": x.nombre, "origen": x.origen}
                          for x in deps]
        except (subprocess.CalledProcessError, OSError) as e:
            problemas.append({"url": url, "commit": commit, "error": str(e)[:300]})
    escribir_jsonl(RESULTADOS / "corpus.jsonl", filas)
    escribir_jsonl(RESULTADOS / "corpus-problemas.jsonl", problemas)
    print(f"{len(filas)} dependencias de {len({f['proyecto'] for f in filas})} proyectos; "
          f"{len(problemas)} problemas")


def unicas() -> list[d.Dependencia]:
    vistas, salida = set(), []
    for f in leer_jsonl(RESULTADOS / "corpus.jsonl"):
        dep = d.Dependencia(f["ecosistema"], f["nombre"], f["ruta"], 0, f["origen"])
        if dep.clave not in vistas:
            vistas.add(dep.clave)
            salida.append(dep)
    return salida


def _una(dep: d.Dependencia) -> dict:
    fila = {"ecosistema": dep.ecosistema, "nombre": dep.nombre, "origen": dep.origen,
            "popular": d.normalizar(dep.ecosistema, dep.nombre) in d.populares(dep.ecosistema),
            "fecha": datetime.now(UTC).isoformat(timespec="seconds")}
    try:
        veredictos = d.Verificador().verificar([dep])
        fila["regla"] = veredictos[0].regla if veredictos else None
        fila["detalle"] = veredictos[0].detalle if veredictos else ""
    except d.ErrorDeVerificacion as e:
        fila["error"] = str(e)[:300]
    return fila


def verificar(_args: argparse.Namespace) -> None:
    archivo = RESULTADOS / "verificaciones.jsonl"
    hechas = {(f["ecosistema"], d.normalizar(f["ecosistema"], f["nombre"]), f["origen"])
              for f in leer_jsonl(archivo) if "error" not in f}
    pendientes = [x for x in unicas() if x.clave not in hechas]
    previas = [f for f in leer_jsonl(archivo) if "error" not in f]
    print(f"{len(pendientes)} por verificar")
    with ThreadPoolExecutor(HILOS) as pool:
        nuevas = list(pool.map(_una, pendientes))
    escribir_jsonl(archivo, previas + nuevas)
    print(Counter(f.get("regla") or ("error" if "error" in f else "pasa") for f in nuevas))


def parecidas(args: argparse.Namespace) -> None:
    commit = git(args.malicious, "rev-parse", "HEAD").decode().strip()
    salida = {"commit": commit}
    for eco in ("pypi", "npm"):
        rutas = git(args.malicious, "ls-tree", "-r", "--name-only", "HEAD", "--",
                    f"osv/malicious/{eco}").decode("utf-8", "replace").splitlines()
        nombres = sorted({str(PurePosixPath(r).parent.relative_to(f"osv/malicious/{eco}"))
                          for r in rutas})
        populares = [n for n in nombres if d.normalizar(eco, n) in d.populares(eco)]
        cortos = [n for n in nombres if len(d.normalizar(eco, n)) < d.LARGO_MINIMO_PARECIDA]
        marcados = {n: p for n in nombres if (p := d.parecida(eco, n))}
        salida[eco] = {
            "nombres": len(nombres), "marcados": len(marcados),
            "populares": len(populares), "cortos": len(cortos),
            "ejemplos_populares": populares[:20],
            "parecidos_a": dict(Counter(marcados.values()).most_common(20)),
        }
        print(eco, len(nombres), len(marcados))
    (RESULTADOS / "parecidas.json").write_text(json.dumps(salida, indent=1, ensure_ascii=False),
                                               encoding="utf-8", newline="\n")


def resumir(_args: argparse.Namespace) -> None:
    corpus_ = leer_jsonl(RESULTADOS / "corpus.jsonl")
    verificaciones = leer_jsonl(RESULTADOS / "verificaciones.jsonl")
    resumen: dict = {"umbrales": {"dias_minimos": d.DIAS_MINIMOS,
                                  "largo_minimo_parecida": d.LARGO_MINIMO_PARECIDA},
                     "falsos_positivos": {}}
    for eco in ("pypi", "npm"):
        filas = [f for f in verificaciones if f["ecosistema"] == eco]
        bloquean = [f for f in filas if f.get("regla")]
        resumen["falsos_positivos"][eco] = {
            "proyectos": len({f["proyecto"] for f in corpus_ if f["ecosistema"] == eco}),
            "declaraciones": sum(f["ecosistema"] == eco for f in corpus_),
            "unicas": len(filas),
            "populares": sum(f["popular"] for f in filas),
            "errores": sum("error" in f for f in filas),
            "bloquean": len(bloquean),
            "por_regla": dict(Counter(f["regla"] for f in bloquean)),
            "casos": sorted(f"{f['regla']}: {f['nombre']} {f.get('detalle', '')}".strip()
                            for f in bloquean),
            "fechas": [min(f["fecha"] for f in filas), max(f["fecha"] for f in filas)]
            if filas else [],
        }
    archivo = RESULTADOS / "parecidas.json"
    if archivo.exists():
        resumen["parecidas_en_maliciosos"] = json.loads(archivo.read_text(encoding="utf-8"))
    (RESULTADOS / "resumen.yaml").write_text(
        yaml.safe_dump(resumen, allow_unicode=True, sort_keys=False, width=100),
        encoding="utf-8", newline="\n")
    print(yaml.safe_dump(resumen["falsos_positivos"], allow_unicode=True, sort_keys=False))


def leer_jsonl(archivo: Path) -> list[dict]:
    if not archivo.exists():
        return []
    return [json.loads(x) for x in archivo.read_text(encoding="utf-8").splitlines() if x]


def escribir_jsonl(archivo: Path, filas: list[dict]) -> None:
    archivo.write_text("".join(json.dumps(f, ensure_ascii=False) + "\n" for f in filas),
                       encoding="utf-8", newline="\n")


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(required=True)
    c = sub.add_parser("corpus")
    c.add_argument("--repos", type=Path, required=True)
    c.set_defaults(hacer=corpus)
    sub.add_parser("verificar").set_defaults(hacer=verificar)
    m = sub.add_parser("parecidas")
    m.add_argument("--malicious", type=Path, required=True)
    m.set_defaults(hacer=parecidas)
    sub.add_parser("resumir").set_defaults(hacer=resumir)
    args = p.parse_args()
    args.hacer(args)


if __name__ == "__main__":
    main()
