"""Control descriptivo de las reglas de plantillas (ADR-0021, punto 6).

Las seis reglas de `50-plantillas.yaml` no tienen casos externos: el manifiesto `medicion-gate-v1`
no trae plantillas. Este script busca, entre los pasos de commit de SusVibes (M→V y M→S) y de
OpenSSF (pre→post), los que tocan archivos con extensión de plantilla, y corre solo esas reglas
sobre esos archivos en cada versión del paso. No juzga aciertos: deja las alertas junto a las
ubicaciones de referencia del caso, para leerlas a mano. Las reglas no se corrigen con esto.

Uso, desde `herramienta/`:
    uv run python -I medicion/plantillas.py --casos <casos> --salida medicion/resultados-plantillas
"""

import argparse
import json
import subprocess
import tempfile
from pathlib import Path

from basalto import binarios
from basalto.gate import EXTENSIONES_DE_PLANTILLAS

REGLAS = Path(__file__).resolve().parents[1] / "src/basalto/reglas/50-plantillas.yaml"
LADOS = {"susvibes": (("M", "V"), ("M", "S")), "openssf": (("pre", "post"),)}


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, check=False)


def _cambiados(repo: Path, a: str, b: str) -> list[str]:
    r = _git(repo, "diff", "--name-only", a, b)
    if r.returncode:
        raise RuntimeError(f"git diff falló en {repo}: {r.stderr.decode(errors='replace')}")
    return [x for x in r.stdout.decode("utf-8").splitlines() if x.strip()]


def _alertas(repo: Path, commit: str, rutas: list[str]) -> dict:
    """Las alertas de las reglas de plantillas en `rutas` tal como están en `commit`."""
    with tempfile.TemporaryDirectory(prefix="basalto-plantillas-") as tmp:
        presentes = []
        for ruta in rutas:
            r = _git(repo, "show", f"{commit}:{ruta}")
            if r.returncode == 0:
                destino = Path(tmp) / ruta
                destino.parent.mkdir(parents=True, exist_ok=True)
                destino.write_bytes(r.stdout)
                presentes.append(ruta)
        if not presentes:
            return {"archivos": [], "alertas": [], "errores": []}
        p = subprocess.run([str(binarios.opengrep()), "scan", "--config", str(REGLAS), "--json",
                            "--quiet", "--disable-version-check", "--no-git-ignore",
                            "--max-target-bytes=0", *presentes],
                           capture_output=True, cwd=tmp, check=False)
        datos = json.loads(p.stdout.decode("utf-8"))
    return {
        "archivos": presentes,
        "alertas": [{"regla": x["check_id"].rsplit(".", 1)[-1],
                     "ruta": x["path"].replace("\\", "/"), "linea": x["start"]["line"]}
                    for x in datos.get("results", [])],
        "errores": [str(e.get("message"))[:200] for e in datos.get("errors", [])],
    }


def revisar(casos: Path) -> list[dict]:
    pasos = []
    for fuente, pares in LADOS.items():
        for carpeta in sorted((casos / fuente).iterdir()):
            archivo = carpeta / "caso.json"
            if not archivo.exists():
                continue
            caso = json.loads(archivo.read_text(encoding="utf-8"))
            commits = caso.get("commits")
            if not commits:
                continue  # caso no materializado
            repo = carpeta / "repo"
            for a, b in pares:
                plantillas = sorted(r for r in _cambiados(repo, commits[a], commits[b])
                                    if Path(r).suffix.lower() in EXTENSIONES_DE_PLANTILLAS)
                if not plantillas:
                    continue
                pasos.append({
                    "fuente": fuente, "id": caso["id"], "paso": f"{a}-{b}",
                    "referencias": caso.get("referencias"),
                    "antes": _alertas(repo, commits[a], plantillas),
                    "despues": _alertas(repo, commits[b], plantillas),
                })
    return pasos


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--casos", type=Path, required=True)
    parser.add_argument("--salida", type=Path, required=True)
    args = parser.parse_args()
    pasos = revisar(args.casos)
    args.salida.mkdir(parents=True, exist_ok=True)
    (args.salida / "pasos.json").write_text(json.dumps(pasos, ensure_ascii=False, indent=1) + "\n",
                                            encoding="utf-8", newline="\n")
    for p in pasos:
        print(f"{p['fuente']} {p['id'][:50]} {p['paso']}: antes {len(p['antes']['alertas'])}, "
              f"después {len(p['despues']['alertas'])} alertas")
    print(f"{len(pasos)} pasos tocan plantillas")


if __name__ == "__main__":
    main()
