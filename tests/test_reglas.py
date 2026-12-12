"""Cada regla del catálogo tiene casos y marca exactamente las líneas anotadas con `ruleid:` en
ellos y ninguna anotada con `ok:` (ADR-0010, punto 2).

Un caso puede ir en una subcarpeta cuando la regla depende del nombre del archivo, como
`depuracion_django/settings.py`: se copia con la misma ruta relativa.

Una anotación vale para la línea siguiente. Varias anotaciones seguidas, cada una sola en su línea,
valen para la primera línea que no es una anotación: así se anota una línea que marcan dos reglas,
como MD5 sobre una contraseña (hash débil y hash rápido de contraseña).

Las plantillas anotan en el comentario de su motor (ADR-0021): `{# #}`, `<!-- -->`, `<%# %>`,
`{{! }}` y `//-`."""

import re
import shutil
from pathlib import Path

import pytest

from basalto import gate, politicas

CASOS = Path(__file__).parent / "casos"
ANOTACION = re.compile(r"(?:#|//-?|<!--|\{\{!(?:--)?)\s*(ruleid|ok):\s*(\S+)")
SOLO_ANOTACION = re.compile(r"^\s*(?:\{#|<%#|<!--|\{\{!(?:--)?|#|//-?)\s*(?:ruleid|ok):\s*\S+\s*"
                            r"(?:#\}|%>|-->|(?:--)?\}\})?\s*$")


def casos() -> list[str]:
    """Rutas relativas (con /) de los archivos de caso, también los de subcarpetas."""
    return sorted(p.relative_to(CASOS).as_posix() for p in CASOS.rglob("*")
                  if p.is_file() and "__pycache__" not in p.parts)


def test_cada_regla_tiene_un_caso_vulnerable_y_uno_benigno() -> None:
    anotadas: dict[str, set[str]] = {"ruleid": set(), "ok": set()}
    for archivo in (CASOS / c for c in casos()):
        for m in ANOTACION.finditer(archivo.read_text(encoding="utf-8")):
            anotadas[m.group(1)].add(m.group(2))
    reglas = set(politicas.reglas())
    assert reglas - anotadas["ruleid"] == set(), "reglas sin caso vulnerable"
    assert reglas - anotadas["ok"] == set(), "reglas sin caso benigno"
    sobrantes = (anotadas["ruleid"] | anotadas["ok"]) - reglas
    assert sobrantes == set(), "anotaciones de reglas que no existen"


def esperados(archivo: Path) -> tuple[set[tuple[str, int]], set[tuple[str, int]]]:
    marcar, no_marcar = set(), set()
    lineas = archivo.read_text(encoding="utf-8").splitlines()
    for n, linea in enumerate(lineas, 1):
        m = ANOTACION.search(linea)
        if m:
            destino = n + 1
            while destino <= len(lineas) and SOLO_ANOTACION.match(lineas[destino - 1]):
                destino += 1
            (marcar if m.group(1) == "ruleid" else no_marcar).add((m.group(2), destino))
    return marcar, no_marcar


@pytest.mark.binarios
@pytest.mark.parametrize("caso", casos(), ids=str)
def test_regla_marca_lo_anotado(caso: str, tmp_path: Path) -> None:
    (tmp_path / caso).parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(CASOS / caso, tmp_path / caso)
    marcar, no_marcar = esperados(CASOS / caso)
    assert marcar, "el caso no tiene líneas vulnerables anotadas"
    obtenidos = {(h.regla, h.linea) for h in gate.analizar_arbol(tmp_path, [caso])
                 if h.herramienta == "opengrep"}
    assert marcar - obtenidos == set(), "vulnerables sin marcar"
    assert obtenidos & no_marcar == set(), "benignos marcados"
    assert obtenidos - marcar == set(), "marcas en líneas sin anotar"
