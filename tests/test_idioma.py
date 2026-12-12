"""Lo que lee el agente existe en los dos idiomas (ADR-0010, punto 9)."""

import re

import pytest
import yaml

from basalto import agentes, evasion, gobernanza, instalar, politicas, salida
from basalto.politicas import Texto

# Letras y signos que solo usa el español: un texto en inglés que los trae quedó sin traducir.
_ESPANOL = re.compile(r"[áéíóúñ¿¡«»]", re.IGNORECASE)


def _textos(valor):
    # evasion.Motivo es un Texto propio: el arnés de la evaluación carga ese módulo sin basalto.
    if isinstance(valor, (Texto, evasion.Motivo)):
        yield valor
    elif isinstance(valor, (tuple, list)):
        for v in valor:
            yield from _textos(v)
    elif isinstance(valor, dict):
        for v in valor.values():
            yield from _textos(v)


def _del_modulo(modulo) -> list[Texto]:
    return [t for v in vars(modulo).values() for t in _textos(v)]


@pytest.mark.parametrize("modulo", [salida, gobernanza, evasion], ids=lambda m: m.__name__)
def test_cada_texto_del_agente_esta_en_los_dos_idiomas(modulo):
    textos = _del_modulo(modulo)
    assert textos
    for t in textos:
        assert t.es.strip() and t.en.strip(), t
        assert not _ESPANOL.search(t.en), t.en


def test_cada_motivo_de_omision_esta_en_los_dos_idiomas():
    for _, motivo in evasion.OMISIONES:
        assert motivo.es != motivo.en
        assert not _ESPANOL.search(motivo.en), motivo.en


def test_las_politicas_y_las_reglas_estan_en_los_dos_idiomas():
    for p in politicas.cargar():
        for t in (p.titulo, p.directriz):
            assert not _ESPANOL.search(t.en), (p.id, t.en)
    for id_, regla in politicas.reglas().items():
        for clave in ("mensaje", "directriz"):
            assert not _ESPANOL.search(regla["metadata"][clave]["en"]), (id_, clave)


def _encabezados(texto: str) -> list[str]:
    fuera = re.sub(r"```.*?```", "", texto, flags=re.DOTALL)
    return [linea.split(" ", 1)[0] for linea in fuera.splitlines() if linea.startswith("#")]


@pytest.mark.parametrize("nombre", agentes.NOMBRES_SKILLS)
@pytest.mark.parametrize("agente", list(agentes.SKILLS))
def test_cada_skill_esta_en_los_dos_idiomas(nombre, agente):
    es, en = (agentes.archivos_de_skill(nombre, agente, i) for i in instalar.IDIOMAS)
    assert set(es) == set(en)
    cabecera_es, cuerpo_es = es["SKILL.md"].split("\n---\n", 1)
    cabecera_en, cuerpo_en = en["SKILL.md"].split("\n---\n", 1)
    # El frontmatter es YAML: una descripción sin comillas con «: » no carga.
    meta_es, meta_en = (yaml.safe_load(c.removeprefix("---\n")) for c in (cabecera_es, cabecera_en))
    assert meta_es["name"] == meta_en["name"] == nombre
    assert set(meta_es) == set(meta_en)
    assert meta_es["description"] != meta_en["description"]
    assert cuerpo_es != cuerpo_en
    assert _encabezados(cuerpo_es) == _encabezados(cuerpo_en)


def test_init_instala_las_skills_en_el_idioma_del_registro(tmp_path):
    registro = instalar.leer_registro(tmp_path)
    registro["idioma"] = "en"
    agentes.instalar(tmp_path, "claude", registro)
    fix = (tmp_path / ".claude/skills/basalto-fix/SKILL.md").read_text(encoding="utf-8")
    assert fix == agentes.archivos_de_skill("basalto-fix", "claude", "en")["SKILL.md"]
    assert "commit blocked" in fix
