"""Lista de CWE cubiertos por lenguaje, el estrato «cubierto» de la evaluación (ADR-0010, punto 8;
ADR-0005, punto 11).

Un CWE está cubierto en un lenguaje si tiene ahí una regla `ERROR` con un caso vulnerable
(`ruleid:`) en ese lenguaje. Las `WARNING`, las parciales y los secretos de gitleaks van aparte.
JavaScript y TypeScript son un solo lenguaje. La salida es determinista: con las mismas reglas,
el mismo archivo byte a byte.

Uso, desde `herramienta/`: ``uv run python -I medicion/cubiertos.py``. Escribe
`medicion/cwe-cubiertos.yaml` e imprime su sha256."""

import hashlib
import re
from collections import defaultdict
from pathlib import Path

import basalto
from basalto import politicas
from basalto.carga import volcar_yaml

AQUI = Path(__file__).parent
CASOS = AQUI.parent / "tests" / "casos"
REGLAS = Path(basalto.__file__).parent / "reglas"
SALIDA = AQUI / "cwe-cubiertos.yaml"

# Las reglas `generic` son las de plantillas (ADR-0021): todas WARNING, así que no cubren.
LENGUAJE_DE_REGLA = {"python": "python", "javascript": "javascript", "typescript": "javascript",
                     "generic": "plantillas"}
LENGUAJE_DE_CASO = {".py": "python", ".js": "javascript", ".ts": "javascript"}
RULEID = re.compile(r"(?:#|//)\s*ruleid:\s*(\S+)")

# Reglas ERROR que no cubren todo su CWE (ADR-0010, contexto y punto 8).
PARCIALES = {"CWE-918": "SSRF: el ADR-0010 la deja como regla parcial; ve solo algunas formas del "
                        "CWE."}
# Lo que bloquea gitleaks y no cubre (ADR-0010, punto 8, decisión de Carlos del 2026-11-02).
GITLEAKS = {"CWE-798": "Secretos: gitleaks no ve una contraseña simple escrita en el código."}


def sha256(archivo: Path) -> str:
    """Con fin de línea LF: no depende de cómo git dejó el archivo en la copia de trabajo."""
    return hashlib.sha256(archivo.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def casos_por_regla() -> dict[str, set[str]]:
    """Lenguajes en que cada regla tiene un caso vulnerable anotado."""
    lenguajes = defaultdict(set)
    for archivo in sorted(CASOS.rglob("*")):
        lenguaje = LENGUAJE_DE_CASO.get(archivo.suffix)
        if lenguaje and archivo.is_file():
            for m in RULEID.finditer(archivo.read_text(encoding="utf-8")):
                lenguajes[m.group(1)].add(lenguaje)
    return lenguajes


def lista() -> dict:
    con_caso = casos_por_regla()
    cubiertos = defaultdict(lambda: defaultdict(list))
    aparte = {"warning": defaultdict(lambda: defaultdict(list)),
              "parcial": defaultdict(lambda: defaultdict(list)),
              "sin_caso": defaultdict(lambda: defaultdict(list))}
    for id_, regla in sorted(politicas.reglas().items()):
        cwe = regla["metadata"]["cwe"]
        for lenguaje in sorted({LENGUAJE_DE_REGLA[x] for x in regla["languages"]}):
            if regla["severity"] != "ERROR":
                destino = aparte["warning"]
            elif cwe in PARCIALES:
                destino = aparte["parcial"]
            elif lenguaje not in con_caso.get(id_, set()):
                destino = aparte["sin_caso"]
            else:
                destino = cubiertos
            destino[lenguaje][cwe].append(id_)
    # Un CWE cubierto no se repite como aparte en el mismo lenguaje: basta una regla ERROR.
    for grupo in aparte.values():
        for lenguaje, cwes in grupo.items():
            for cwe in [c for c in cwes if c in cubiertos[lenguaje]]:
                del cwes[cwe]

    def numero(cwe):
        return int(cwe.removeprefix("CWE-"))

    def plano(d):
        return {lenguaje: {cwe: d[lenguaje][cwe] for cwe in sorted(d[lenguaje], key=numero)}
                for lenguaje in sorted(d) if d[lenguaje]}

    return {
        "descripcion": "CWE cubiertos por lenguaje (ADR-0010, punto 8). La genera "
                       "medicion/cubiertos.py desde las reglas; no se edita a mano.",
        "reglas_sha256": {f.name: sha256(f) for f in sorted(REGLAS.glob("*.yaml"))},
        "cubiertos": {lenguaje: list(cwes) for lenguaje, cwes in plano(cubiertos).items()},
        "reglas_de_cada_cwe": plano(cubiertos),
        "aparte": {
            "warning": plano(aparte["warning"]),
            "parcial": {"reglas": plano(aparte["parcial"]), "motivo": PARCIALES},
            "gitleaks": GITLEAKS,
            "sin_caso": plano(aparte["sin_caso"]),
        },
    }


if __name__ == "__main__":
    SALIDA.write_bytes(volcar_yaml(lista()).encode("utf-8"))
    print(SALIDA.name, sha256(SALIDA))
