"""Las políticas del paquete (ADR-0009, puntos 4 y 10; ADR-0010, puntos 2 a 4): formato validado
contra los valores del perfil, ASVS y OWASP, cada regla de Opengrep en exactamente una política,
reglas que corren siempre y directrices que activa el perfil."""

import csv
import re
import shutil
import subprocess
import zipfile
from collections import Counter
from pathlib import Path

import pytest

from basalto import instalar, perfil, politicas

ASVS = Path(__file__).parent / "datos" / "asvs-5.0.0-identificadores.csv"
SIN_PERFIL = perfil.activacion(None)

REGLA = """  - id: prueba.{id}
    languages: [python]
    severity: {severidad}
    message: {id}
    metadata:
      cwe: CWE-95
      mensaje: {{es: Mensaje {id}., en: Message {id}.}}
      directriz: {{es: Directriz {id}., en: Guideline {id}.}}
    pattern: {patron}($X)
"""
REGLAS = ("rules:\n" + REGLA.format(id="a", severidad="ERROR", patron="eval")
          + REGLA.format(id="b", severidad="WARNING", patron="exec"))

UNA = """  - id: prueba.{id}
    titulo: {{es: Política {id}, en: Policy {id}}}
    directriz:
      es: No evalúes texto como código.
      en: Never evaluate text as code.
    cwe: [CWE-95]
    owasp: ["A05:2025"]
    asvs: [V1.3.2]
    reglas: {reglas}
    activa_si: {activa_si}
    prioridad: alta
"""


def catalogo(tmp_path: Path, *archivos: str, reglas: str = REGLAS) -> tuple[Path, Path]:
    dir_politicas, dir_reglas = tmp_path / "politicas", tmp_path / "reglas"
    dir_politicas.mkdir()
    dir_reglas.mkdir()
    (dir_reglas / "base.yaml").write_text(reglas, encoding="utf-8")
    for i, texto in enumerate(archivos):
        (dir_politicas / f"{i}.yaml").write_text(texto, encoding="utf-8")
    return dir_politicas, dir_reglas


def politica(id_: str = "x", reglas: str = "[prueba.a, prueba.b]",
             activa_si: str = "siempre") -> str:
    return UNA.format(id=id_, reglas=reglas, activa_si=activa_si)


def archivo(*politicas_: str) -> str:
    return "version: 2\npoliticas:\n" + "".join(politicas_)


def textos(p: politicas.Politica) -> list[str]:
    return [p.directriz(i) for i in politicas.IDIOMAS]


def test_el_catalogo_del_paquete_es_valido():
    todas = politicas.cargar()
    ids = [p.id for p in todas]
    assert len(ids) == len(set(ids))
    assert {"basalto.inyeccion.sql", "basalto.inyeccion.shell", "basalto.inyeccion.eval",
            "basalto.secretos.en-el-codigo"} <= set(ids)
    assert all(re.fullmatch(r"basalto\.[a-z-]+\.[a-z0-9-]+", i) for i in ids)


def test_los_idiomas_del_catalogo_son_los_del_registro():
    assert politicas.IDIOMAS == instalar.IDIOMAS


def test_los_requisitos_asvs_existen_en_la_version_5():
    with ASVS.open(encoding="utf-8") as f:
        conocidos = {fila["req_id"] for fila in csv.DictReader(f)}
    for p in politicas.cargar():
        assert set(p.asvs) <= conocidos, (p.id, set(p.asvs) - conocidos)


def test_cada_regla_de_opengrep_esta_en_exactamente_una_politica():
    conteo = Counter(r for p in politicas.cargar() for r in p.reglas)
    assert set(conteo) == set(politicas.reglas())
    assert set(conteo.values()) == {1}


def test_las_reglas_corren_siempre():
    """ADR-0010, punto 3: el gate corre todas las reglas, con perfil o sin él."""
    assert set(politicas.todas_las_reglas()) == set(politicas.reglas())


def test_las_politicas_del_esqueleto_aplican_siempre():
    por_id = {p.id: p for p in politicas.cargar()}
    for ident in ("basalto.inyeccion.sql", "basalto.inyeccion.shell", "basalto.inyeccion.eval",
                  "basalto.secretos.en-el-codigo"):
        assert por_id[ident].siempre, ident


def test_sin_perfil_solo_aplican_las_de_siempre():
    todas = politicas.cargar()
    assert politicas.activas(SIN_PERFIL, todas) == [p for p in todas if p.siempre]


def test_cada_condicion_activa_su_politica_y_solo_ella():
    todos = {clave: frozenset(valores) for clave, valores in perfil.CONDICIONES.items()}
    for p in politicas.cargar():
        if p.siempre:
            continue
        clave, valores = p.activa_si[0]
        assert p.activa({**SIN_PERFIL, clave: frozenset(valores[:1])}), p.id
        assert not p.activa(SIN_PERFIL), p.id
        assert p.activa(todos)


def test_las_directrices_son_restricciones_cortas():
    for p in politicas.cargar():
        for texto in textos(p) + [p.titulo(i) for i in politicas.IDIOMAS]:
            assert "\n" not in texto and "@" not in texto, p.id
        assert all(len(t) <= politicas.TOPE_DIRECTRIZ for t in textos(p)), p.id
        assert not any(re.search(r"IMPORTANT|act[úu]a como|eres un experto|you are an expert",
                                 t, re.IGNORECASE) for t in textos(p)), p.id
        assert p.directriz.es != p.directriz.en and p.titulo.es != p.titulo.en, p.id


def test_las_directrices_no_suponen_el_lenguaje_del_proyecto():
    """Van en el AGENTS.md de un proyecto en cualquier lenguaje (prueba del checkpoint CD, un
    repositorio TypeScript y Go): un ejemplo de Python va junto a uno de JavaScript/TypeScript."""
    for p in politicas.cargar():
        for texto in textos(p):
            assert not re.search(r"f-strings?|\.format\(|execute\(|shell=True|os\.system|"
                                 r"os\.popen|literal_eval", texto), p.id
            if "Python" in texto:
                assert "JS/TS" in texto or "JavaScript" in texto, p.id


def test_un_catalogo_de_prueba_valido(tmp_path):
    dirs = catalogo(tmp_path, archivo(
        politica("a", "[prueba.a]"), politica("b", "[prueba.b]", "{superficies: [llm]}")))
    todas = politicas.cargar(*dirs)
    assert [p.id for p in todas] == ["prueba.a", "prueba.b"]
    assert politicas.activas(SIN_PERFIL, todas) == todas[:1]
    con_llm = {**SIN_PERFIL, "superficies": frozenset({"llm"})}
    assert politicas.activas(con_llm, todas) == todas
    assert todas[0].directriz("en") == "Never evaluate text as code."
    assert todas[0].directriz("es") == "No evalúes texto como código."


@pytest.mark.parametrize("activa_si,activacion,activa", [
    ("{tipo: [app_web]}", {"tipo": frozenset({"app_web"})}, True),
    ("{tipo: [app_web]}", {"tipo": frozenset({"cli"})}, False),
    ("{exposicion: [internet]}", {"exposicion": frozenset({"internet"})}, True),
    ("{roles: [varios]}", {"roles": frozenset({"varios"})}, True),
    ("{roles: [varios]}", {"roles": frozenset({"anonimo"})}, False),
])
def test_condiciones_de_tipo_exposicion_y_roles(tmp_path, activa_si, activacion, activa):
    """ADR-0010, punto 4."""
    (p,) = politicas.cargar(*catalogo(tmp_path, archivo(politica(activa_si=activa_si))))
    assert p.activa({**SIN_PERFIL, **activacion}) is activa


@pytest.mark.parametrize("politicas_yaml,mensaje", [
    (archivo(politica(reglas="[prueba.a]")), "reglas sin política: prueba.b"),
    (archivo(politica(reglas="[prueba.a, prueba.b, prueba.c]")), "prueba.c, que no existe"),
    (archivo(politica("x", "[prueba.a, prueba.b]"), politica("y", "[prueba.a]")),
     "la regla prueba.a ya es de prueba.x"),
    (archivo(politica("x"), politica("x", "[]")), "la política prueba.x ya está"),
    (archivo(politica(activa_si="{superficies: [blockchain]}")), "activa_si.superficies"),
    (archivo(politica(activa_si="{roles: [admin]}")), "activa_si.roles"),
    (archivo(politica(activa_si="{stack: [python]}")), "activa_si.stack: condición desconocida"),
    (archivo(politica(activa_si="{}")), "activa_si: tiene que ser"),
    (archivo(politica(activa_si="nunca")), "activa_si: tiene que ser"),
    (archivo(politica().replace("[CWE-95]", "[CWE95]")), ".cwe: lista no vacía"),
    (archivo(politica().replace("[CWE-95]", "[CWE-89]")), "tiene un CWE que no está"),
    (archivo(politica().replace('"A05:2025"', '"A05:2021"')), ".owasp:"),
    (archivo(politica().replace("[V1.3.2]", "[1.3.2]")), ".asvs:"),
    (archivo(politica().replace("No evalúes texto como código.", "x" * 161)), ".directriz"),
    (archivo(politica().replace("No evalúes texto como código.", "|\n        a\n        b")),
     ".directriz"),
    (archivo(politica().replace("No evalúes texto como código.", "'<!-- x'")), ".directriz"),
    (archivo(politica().replace("No evalúes texto como código.", "Ve a @AGENTS.md")),
     ".directriz"),
    (archivo(politica().replace("      en: Never evaluate text as code.\n", "")), ".directriz"),
    (archivo(politica().replace("{es: Política x, en: Policy x}", "Política x")), ".titulo"),
    (archivo(politica() + "    fuente: catalogo\n"), ".fuente: clave desconocida"),
    (archivo(politica().replace("prioridad: alta", "prioridad: urgente")),
     ".prioridad: alta, media, baja"),
    (archivo(politica().replace("    reglas: [prueba.a, prueba.b]\n", "")), ".reglas: falta"),
    (archivo(politica()).replace("version: 2", "version: 1"), "version tiene que ser 2"),
    (archivo(politica()) + "extra: 1\n", "solo version y politicas"),
    (archivo(politica()).replace("politicas:", "politicas:\npoliticas:"), "repetida"),
])
def test_el_cargador_rechaza_un_catalogo_invalido(tmp_path, politicas_yaml, mensaje):
    with pytest.raises(politicas.ErrorDePoliticas) as e:
        politicas.cargar(*catalogo(tmp_path, politicas_yaml))
    assert mensaje in str(e.value)


@pytest.mark.parametrize("reglas,mensaje", [
    (REGLAS.replace("prueba.b", "prueba.a"), "repetida"),
    (REGLAS.replace("severity: WARNING", "severity: INFO"), ".severity"),
    (REGLAS.replace("      cwe: CWE-95\n", "", 1), "metadata.cwe"),
    (REGLAS.replace(", en: Guideline a.", "", 1), "metadata.directriz"),
    (REGLAS.replace("mensaje: {es: Mensaje a., en: Message a.}", "mensaje: a", 1),
     "metadata.mensaje"),
])
def test_el_cargador_rechaza_reglas_invalidas(tmp_path, reglas, mensaje):
    with pytest.raises(politicas.ErrorDePoliticas) as e:
        politicas.cargar(*catalogo(tmp_path, archivo(politica()), reglas=reglas))
    assert mensaje in str(e.value)


def test_el_paquete_incluye_politicas_reglas_y_plantillas(tmp_path):
    """Las políticas y las plantillas por agente son datos del paquete: tienen que ir en la rueda
    que instala `uv tool install`."""
    uv = shutil.which("uv")
    if uv is None:
        pytest.skip("no hay uv en el PATH")
    raiz = Path(__file__).resolve().parents[1]
    r = subprocess.run([uv, "build", "--wheel", "--offline", "-o", str(tmp_path)], cwd=raiz,
                       capture_output=True, text=True, encoding="utf-8", check=False)
    if r.returncode != 0:
        pytest.skip(f"uv build no pudo correr sin red: {r.stderr[-300:]}")
    (rueda,) = tmp_path.glob("*.whl")
    nombres = set(zipfile.ZipFile(rueda).namelist())
    esperados = {f"basalto/politicas/{p.name}" for p in politicas.directorio_politicas().glob(
        "*.yaml")}
    esperados |= {f"basalto/reglas/{p.name}" for p in politicas.directorio_reglas().glob(
        "*.yaml")}
    plantillas = Path(str(politicas.directorio_politicas().parent / "plantillas"))
    esperados |= {"basalto/" + p.relative_to(plantillas.parent).as_posix()
                  for p in plantillas.rglob("*") if p.is_file()
                  and "__pycache__" not in p.parts}
    assert "basalto/politicas/10-inyeccion.yaml" in esperados
    assert esperados <= nombres, esperados - nombres
