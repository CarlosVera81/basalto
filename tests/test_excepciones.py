"""Excepciones del gate y `basalto baseline` (ADR-0015)."""

import datetime as dt
import json
import shutil

import pytest
from typer.testing import CliRunner

from basalto import cli, estado, evasion, excepciones, gate, politicas
from basalto import dependencias as d
from basalto import git as g
from basalto.cli import app

from .test_check_paso import check_paso, resultado
from .test_dependencias import Registro, hook, malicioso
from .test_gate import SECRETO, SEGURO, VULNERABLE
from .test_hooks_git import commit, eventos, init

runner = CliRunner()
HUELLA = "0123456789abcdef01234567"


def excepcion(huella: str = HUELLA, regla: str = "basalto.python.sql-armado",
              donde: str = "app.py", cwe: str = "CWE-89") -> excepciones.Excepcion:
    return excepciones.Excepcion(huella, regla, cwe, donde, "Prueba <prueba@example.com>",
                                 "La consulta solo usa constantes.", dt.date(2026, 11, 6))


def escribir(repo, *lista: excepciones.Excepcion) -> None:
    texto = excepciones.CABECERA + "version: 1\nexcepciones:\n"
    for e in lista:
        texto, _ = excepciones.con_una_mas(texto.encode("utf-8"), e)
    repo.escribir(excepciones.RUTA, texto)


def hallazgo(huella: str = HUELLA, regla: str = "basalto.python.sql-armado") -> gate.Hallazgo:
    texto = politicas.Texto("m", "m")
    return gate.Hallazgo("opengrep", regla, "app.py", 5, texto, "CWE-89", texto, "ERROR", huella)


# ----- El archivo -----

def test_cargar_lee_un_archivo_valido_y_uno_vacio():
    texto = (f"version: 1\nexcepciones:\n  - huella: {HUELLA}\n    regla: r\n    cwe: CWE-89\n"
             "    donde: app.py\n    autor: Ana\n    justificacion: 'Usa constantes: es seguro.'\n"
             "    creada: 2026-11-06\n")
    [e] = excepciones.cargar(texto.encode())
    assert e.creada == dt.date(2026, 11, 6) and e.justificacion == "Usa constantes: es seguro."
    assert excepciones.cargar(texto.replace("2026-11-06", "'2026-11-06'").encode()) == [e]
    assert excepciones.cargar(b"# solo comentarios\n") == []
    assert excepciones.cargar(b"version: 1\nexcepciones: []\n") == []


@pytest.mark.parametrize(("cambio", "error"), [
    ({"otra": 1}, "campos desconocidos: otra"),
    ({"huella": "ABC"}, "huella"),
    ({"cwe": "89"}, "CWE-89"),
    ({"justificacion": "una\notra"}, "una línea"),
    ({"justificacion": "  "}, "no vacío"),
    ({"creada": "ayer"}, "fecha"),
])
def test_cargar_rechaza_entradas_invalidas(cambio, error):
    entrada = {**excepcion().como_dict(), **cambio}
    with pytest.raises(excepciones.ExcepcionesInvalidas, match=error):
        excepciones.validar({"version": 1, "excepciones": [entrada]})


def test_cargar_rechaza_el_documento_mal_formado():
    entrada = excepcion().como_dict()
    for datos, error in (({"version": 2, "excepciones": []}, "version"),
                         ({"version": 1, "excepciones": [entrada, entrada]}, "repetida"),
                         ({"version": 1, "excepciones": {}}, "lista"),
                         ([entrada], "mapa")):
        with pytest.raises(excepciones.ExcepcionesInvalidas, match=error):
            excepciones.validar(datos)
    for texto in (b"version: 1\nversion: 1\n", b"a: &x 1\nb: *x\n", b"\xff\xfe"):
        with pytest.raises(excepciones.ExcepcionesInvalidas):
            excepciones.cargar(texto)
    del entrada["autor"]
    with pytest.raises(excepciones.ExcepcionesInvalidas, match="faltan autor"):
        excepciones.validar({"version": 1, "excepciones": [entrada]})


def test_cubre_por_huella_y_regla():
    e = excepcion()
    restantes, cubiertos = excepciones.aplicar(
        [hallazgo(), hallazgo(regla="basalto.python.eval"), hallazgo("f" * 24)], [e])
    assert [h.regla for h, _ in cubiertos] == ["basalto.python.sql-armado"]
    assert [(h.huella, h.regla) for h in restantes] == [(HUELLA, "basalto.python.eval"),
                                                        ("f" * 24, "basalto.python.sql-armado")]


def test_nuevas_incluye_las_que_cambiaron():
    vieja = excepcion()
    cambiada = excepciones.Excepcion(**{**vieja.__dict__, "justificacion": "Otra razón."})
    assert excepciones.nuevas([vieja], [vieja]) == []
    assert excepciones.nuevas([vieja], [cambiada, excepcion("f" * 24)]) == [
        cambiada, excepcion("f" * 24)]


def test_agregar_conserva_los_comentarios_o_reescribe():
    actual = (excepciones.CABECERA + "# nota del humano\nversion: 1\nexcepciones:\n").encode()
    texto, reescrito = excepciones.con_una_mas(actual, excepcion())
    assert not reescrito and "# nota del humano" in texto
    assert excepciones.cargar(texto.encode()) == [excepcion()]
    # Con otro orden de claves el texto agregado no quedaría bien: se reescribe entero.
    texto, reescrito = excepciones.con_una_mas(b"excepciones: []\nversion: 1\n", excepcion())
    assert reescrito and excepciones.cargar(texto.encode()) == [excepcion()]


# ----- El filtro y `excepcion agregar` -----

@pytest.mark.parametrize("orden", [
    "basalto excepcion agregar 0123456789ab --justificacion x",
    "uv run basalto excepcion agregar 0123456789ab",
    "python -m basalto.cli excepcion agregar 0123456789ab",
    '"basalto" "excepcion" agregar x',
])
def test_el_filtro_le_niega_las_excepciones_al_agente(orden):
    assert evasion.revisar_orden(orden) is not None


def test_el_filtro_deja_correr_la_baseline():
    assert evasion.revisar_orden("basalto baseline --json") is None


def bloqueado(repo, huella: str = HUELLA, regla: str = "basalto.python.sql-armado") -> None:
    estado.anotar_bloqueados(repo.raiz, [hallazgo(huella, regla).como_dict()])


def agregar(repo, *opciones: str, entrada: str = "s\n"):
    return runner.invoke(app, ["excepcion", "agregar", "--carpeta", str(repo.raiz), *opciones],
                         input=entrada)


def test_agregar_sin_terminal_falla(repo):
    bloqueado(repo)
    r = agregar(repo, HUELLA[:12], "--justificacion", "Usa constantes.")
    assert r.exit_code == 1 and "terminal" in r.output
    assert not (repo.raiz / excepciones.RUTA).exists()


def test_agregar_resuelve_el_id_y_escribe_la_entrada(repo, monkeypatch):
    monkeypatch.setattr(cli, "_hay_terminal", lambda: True)
    bloqueado(repo)
    r = agregar(repo, HUELLA[:12], entrada="La consulta solo usa constantes.\ns\n")
    assert r.exit_code == 0, r.output
    assert "basalto.python.sql-armado" in r.output and "git add .basalto/excepciones.yaml" \
        in r.output
    [e] = excepciones.del_disco(repo.raiz)
    assert (e.huella, e.regla, e.donde, e.autor) == (
        HUELLA, "basalto.python.sql-armado", "app.py", "Prueba <prueba@example.com>")
    assert e.creada == dt.date.today() and e.justificacion == "La consulta solo usa constantes."
    assert [x["evento"] for x in eventos(repo)] == ["excepcion-agregada"]
    # La segunda vez no duplica.
    r = agregar(repo, HUELLA[:12], "--justificacion", "Otra vez.")
    assert r.exit_code == 0 and "ya hay una excepción" in r.output
    assert len(excepciones.del_disco(repo.raiz)) == 1


def test_agregar_rechaza_un_id_desconocido_ambiguo_o_mal_escrito(repo, monkeypatch):
    monkeypatch.setattr(cli, "_hay_terminal", lambda: True)
    bloqueado(repo)
    bloqueado(repo, HUELLA[:10] + "ffffffffffffff")
    assert agregar(repo, "fedcba9876543210").exit_code == 1
    r = agregar(repo, HUELLA[:10])
    assert r.exit_code == 1 and "usa más caracteres" in r.output
    assert agregar(repo, "xyz").exit_code == 2
    assert not (repo.raiz / excepciones.RUTA).exists()


def test_agregar_cancelado_no_escribe(repo, monkeypatch):
    monkeypatch.setattr(cli, "_hay_terminal", lambda: True)
    bloqueado(repo)
    r = agregar(repo, HUELLA[:12], "--justificacion", "Usa constantes.", entrada="n\n")
    assert r.exit_code == 1 and not (repo.raiz / excepciones.RUTA).exists()


def test_agregar_no_toca_un_archivo_invalido(repo, monkeypatch):
    monkeypatch.setattr(cli, "_hay_terminal", lambda: True)
    bloqueado(repo)
    repo.escribir(excepciones.RUTA, "version: 2\n")
    r = agregar(repo, HUELLA[:12], "--justificacion", "Usa constantes.")
    assert r.exit_code == 1 and "no es válido" in r.output
    assert (repo.raiz / excepciones.RUTA).read_text(encoding="utf-8") == "version: 2\n"


# ----- En el hook de instalación -----

def test_el_hook_deja_instalar_una_dependencia_exceptuada(repo, monkeypatch):
    monkeypatch.setattr(d, "consultar_http", Registro())
    r = hook(repo, "claude", "pip install acme-interno")
    assert r.exit_code == 2 and "(id " in r.output
    [anotado] = estado.bloqueados(repo.raiz)
    assert anotado["regla"] == "basalto.dependencias.inexistente"
    assert anotado["donde"] == "pypi:acme-interno"
    escribir(repo, excepcion(anotado["huella"], anotado["regla"], "pypi:acme-interno",
                             "CWE-1357"))
    assert hook(repo, "claude", "pip install acme-interno").exit_code == 0
    revisada = [e for e in eventos(repo) if e["evento"] == "instalacion-revisada"][-1]
    assert revisada["denegadas"] == []
    assert revisada["exceptuadas"] == ["basalto.dependencias.inexistente:pypi:acme-interno"]
    # La excepción es por regla: el mismo paquete con otra regla bloquea.
    monkeypatch.setattr(d, "consultar_http",
                        Registro(osv={"acme-interno": [malicioso("acme-interno")]}))
    r = hook(repo, "claude", "pip install acme-interno")
    assert r.exit_code == 2 and "basalto.dependencias.maliciosa" in r.output


def test_el_hook_deniega_con_excepciones_invalidas(repo, monkeypatch):
    monkeypatch.setattr(d, "consultar_http", Registro())
    repo.escribir(excepciones.RUTA, "version: 2\n")
    r = hook(repo, "claude", "pip install acme-interno")
    assert r.exit_code == 2 and "excepciones.yaml no es válido" in r.output


# ----- En el gate -----

@pytest.mark.binarios
def test_la_excepcion_commiteada_con_el_codigo_deja_pasar_el_paso(repo):
    repo.escribir("app.py", SEGURO)
    repo.preparar("app.py")
    base = repo.commit()
    repo.escribir("app.py", VULNERABLE)
    repo.preparar("app.py")
    [h] = gate.revisar(repo.raiz, base, None).nuevos
    escribir(repo, excepcion(h.huella, h.regla))
    repo.preparar(excepciones.RUTA)
    r = gate.revisar(repo.raiz, base, None)
    assert r.nuevos == [] and [x.huella for x, _ in r.exceptuados] == [h.huella]
    assert [e.huella for e in r.excepciones_nuevas] == [h.huella]
    # Ya commiteada, no es nueva, y el hallazgo pasa a ser previo.
    repo.commit("con excepción", "--no-verify")
    repo.escribir("app.py", VULNERABLE + "\nX = 1\n")
    repo.preparar("app.py")
    r = gate.revisar(repo.raiz, "HEAD", None)
    assert r.nuevos == [] and r.excepciones_nuevas == [] and r.previos == 1


@pytest.mark.binarios
def test_la_excepcion_no_cubre_el_fragmento_cambiado(repo):
    repo.escribir("app.py", VULNERABLE)
    repo.preparar("app.py")
    [h] = gate.revisar(repo.raiz, None, None).nuevos
    escribir(repo, excepcion(h.huella, h.regla))
    repo.escribir("app.py", VULNERABLE.replace("nombre = '{nombre}'", "alias = '{nombre}'"))
    repo.preparar("app.py", excepciones.RUTA)
    r = gate.revisar(repo.raiz, None, None)
    assert [x.regla for x in r.nuevos] == ["basalto.python.sql-armado"] and r.exceptuados == []


@pytest.mark.binarios
def test_excepciones_invalidas_en_lo_que_se_commitea_falla_cerrado(repo):
    repo.escribir("app.py", SEGURO)
    repo.escribir(excepciones.RUTA, "version: 1\nexcepciones:\n  - huella: x\n")
    repo.preparar("app.py", excepciones.RUTA)
    with pytest.raises(g.ContenidoRechazado, match=r"excepciones\.yaml"):
        gate.revisar(repo.raiz, None, None)
    # En la base no importa: el commit que lo corrige pasa.
    base = repo.commit("inválido", "--no-verify")
    escribir(repo)
    repo.preparar(excepciones.RUTA)
    assert gate.revisar(repo.raiz, base, None).nuevos == []


@pytest.mark.binarios
def test_check_paso_lista_exceptuados_y_excepciones_nuevas(repo):
    repo.escribir("app.py", SEGURO)
    repo.preparar("app.py")
    seguro = repo.commit()
    repo.escribir("app.py", VULNERABLE)
    repo.preparar("app.py")
    [h] = gate.revisar(repo.raiz, seguro, None).nuevos
    escribir(repo, excepcion(h.huella, h.regla))
    repo.preparar(excepciones.RUTA)
    con_excepcion = repo.commit("vulnerable", "--no-verify")
    r = check_paso(repo.raiz, "--base", seguro, "--arbol", con_excepcion)
    assert r.returncode == 0, r.stderr
    datos = resultado(r)
    assert datos["hallazgos"] == [] and datos["exceptuados"] == [
        "basalto.python.sql-armado@app.py:5"]
    assert datos["excepciones_nuevas"] == [f"{h.huella} basalto.python.sql-armado app.py"]
    assert "agrega 1 excepción" in r.stderr


@pytest.mark.binarios
def test_commit_con_la_excepcion_del_humano_pasa_y_queda_en_el_log(repo, monkeypatch):
    assert shutil.which("basalto"), "basalto tiene que estar en el PATH (uv run pytest)"
    init(repo)
    repo.escribir("README.md", "proyecto\n")
    repo.preparar("README.md")
    assert commit(repo).returncode == 0
    repo.escribir("app.py", VULNERABLE)
    repo.preparar("app.py")
    r = commit(repo)
    assert r.returncode != 0 and "(id " in r.stderr and "basalto excepcion agregar" in r.stderr
    [anotado] = estado.bloqueados(repo.raiz)
    monkeypatch.setattr(cli, "_hay_terminal", lambda: True)
    r = agregar(repo, anotado["huella"][:12], "--justificacion", "Nombre validado antes.")
    assert r.exit_code == 0, r.output
    repo.preparar(excepciones.RUTA)
    r = commit(repo)
    assert r.returncode == 0, r.stderr
    assert "agrega 1 excepción" in r.stderr and "quedan cubiertos" in r.stderr
    tipos = [e["evento"] for e in eventos(repo)]
    assert "excepcion-nueva" in tipos and "exceptuado" in tipos and tipos[-1] == "aprobado"


# ----- basalto baseline -----

def baseline(repo, *opciones: str):
    return runner.invoke(app, ["baseline", "--carpeta", str(repo.raiz), *opciones])


@pytest.fixture
def con_deuda(repo):
    """Un repositorio con código vulnerable, un secreto y una dependencia inexistente."""
    repo.escribir("app.py", VULNERABLE)
    repo.escribir("config.py", SECRETO)
    repo.escribir("requirements.txt", "requests\nno-existe-xyz\n")
    repo.preparar("app.py", "config.py", "requirements.txt")
    repo.commit("deuda", "--no-verify")
    return repo


@pytest.mark.binarios
def test_baseline_informa_lo_que_ya_hay_sin_bloquear(con_deuda, monkeypatch):
    monkeypatch.setattr(d, "consultar_http", Registro())
    r = baseline(con_deuda, "--json")
    assert r.exit_code == 0, r.output
    datos = json.loads(r.stdout)
    reglas = sorted(h["regla"] for h in datos["hallazgos"])
    assert "basalto.python.sql-armado" in reglas
    assert "basalto.dependencias.inexistente" in reglas
    assert any(x.startswith("gitleaks.") for x in reglas)
    assert datos["dependencias"] == 2 and datos["sin_analizar"] == []
    guardada = json.loads((con_deuda.raiz / ".git/basalto/linea-base.json").read_text(
        encoding="utf-8"))
    assert guardada["head"] == datos["head"]
    assert [e["evento"] for e in eventos(con_deuda)] == ["linea-base"]


@pytest.mark.binarios
def test_baseline_marca_excepciones_y_las_que_sobran(con_deuda, monkeypatch):
    monkeypatch.setattr(d, "consultar_http", Registro())
    datos = json.loads(baseline(con_deuda, "--json").stdout)
    secreto = next(h for h in datos["hallazgos"] if h["regla"].startswith("gitleaks."))
    escribir(con_deuda, excepcion(secreto["huella"], secreto["regla"], "config.py", "CWE-798"),
             excepcion("f" * 24))
    con_deuda.preparar(excepciones.RUTA)
    con_deuda.commit("excepciones", "--no-verify")
    r = baseline(con_deuda)
    assert r.exit_code == 0, r.output
    assert "1 cubierto(s) por excepciones" in r.output
    assert "ffffffffffff [basalto.python.sql-armado] app.py" in r.output
    datos = json.loads(baseline(con_deuda, "--json").stdout)
    assert [h["huella"] for h in datos["exceptuados"]] == [secreto["huella"]]
    assert [e["huella"] for e in datos["excepciones_sin_uso"]] == ["f" * 24]


@pytest.mark.binarios
def test_baseline_sin_red_informa_lo_demas_y_sale_con_1(con_deuda, monkeypatch):
    monkeypatch.setattr(d, "consultar_http",
                        Registro(error=d.ErrorDeVerificacion("sin red")))
    r = baseline(con_deuda, "--json")
    assert r.exit_code == 1
    datos = json.loads(r.stdout)
    assert datos["error_dependencias"] == "sin red"
    assert "basalto.python.sql-armado" in [h["regla"] for h in datos["hallazgos"]]


@pytest.mark.binarios
def test_agregar_una_excepcion_desde_la_baseline(con_deuda, monkeypatch):
    monkeypatch.setattr(d, "consultar_http", Registro())
    datos = json.loads(baseline(con_deuda, "--json").stdout)
    sql = next(h for h in datos["hallazgos"] if h["regla"] == "basalto.python.sql-armado")
    monkeypatch.setattr(cli, "_hay_terminal", lambda: True)
    r = agregar(con_deuda, sql["huella"][:12], "--justificacion", "Falso positivo conocido.")
    assert r.exit_code == 0, r.output
    assert [e.huella for e in excepciones.del_disco(con_deuda.raiz)] == [sql["huella"]]


def test_baseline_sin_commits(repo):
    r = baseline(repo)
    assert r.exit_code == 0 and "no tiene commits" in r.output
