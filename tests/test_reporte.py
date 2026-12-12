"""`basalto report` (ADR-0017): el resumen del log local y de lo versionado en HEAD."""

import json

from typer.testing import CliRunner

from basalto import estado, excepciones, reporte, salida
from basalto.cli import app

from .test_excepciones import HUELLA, escribir, excepcion

runner = CliRunner()


def registrar(repo, *eventos: tuple[str, dict]) -> None:
    for tipo, datos in eventos:
        estado.evento(repo.raiz, tipo, **datos)


def bloqueo(*hallazgos: str, segundos: float = 4.0) -> tuple[str, dict]:
    return "bloqueo", {"commit": None, "segundos": segundos, "seguidos": 1,
                       "hallazgos": list(hallazgos)}


def aprobado(segundos: float = 3.0, **extra) -> tuple[str, dict]:
    return "aprobado", {"commit": None, "segundos": segundos, "archivos": 1, "previos": 0,
                        **extra}


def informe(repo) -> dict:
    r = runner.invoke(app, ["report", "--carpeta", str(repo.raiz), "--json"])
    assert r.exit_code == 0, r.output
    return json.loads(r.stdout)


def test_sin_log_informa_en_cero(repo):
    datos = informe(repo)
    assert datos["log"] == {"eventos": 0, "ilegibles": 0, "desconocidos": 0, "desde": None,
                            "hasta": None}
    assert datos["gate"]["pasos"] == 0 and datos["remediacion"]["tasa"] is None
    assert datos["linea_base"] is None
    # No escribe nada: ni siquiera crea `.git/basalto/`.
    assert not (repo.raiz / ".git" / "basalto").exists()


def test_el_gate_y_sus_tiempos(repo):
    registrar(repo, bloqueo("r.a@app.py:1", "r.a@app.py:9", "r.b@x.py:2", segundos=6),
              aprobado(segundos=2), aprobado(segundos=4),
              # Un análisis posterior y un check --commit manual no son pasos del pre-commit.
              ("aprobado", {"commit": "c" * 40, "hook": "post-commit", "segundos": 50}),
              ("aprobado", {"commit": "c" * 40, "segundos": 50}),
              ("aviso", {"commit": None, "hallazgos": ["r.w@app.py:3"]}))
    gate = informe(repo)["gate"]
    assert (gate["pasos"], gate["aprobados"], gate["bloqueados"]) == (3, 2, 1)
    assert gate["segundos"] == {"n": 3, "mediana": 4.0, "p95": 6.0, "maximo": 6.0}
    assert gate["reglas_que_bloquean"] == [["r.a", 2], ["r.b", 1]]
    assert gate["reglas_que_avisan"] == [["r.w", 1]]


def test_episodios_de_remediacion():
    eventos = [
        {"evento": "bloqueo"}, {"evento": "bloqueo"}, {"evento": "aprobado"},  # corregido, 2
        {"evento": "bloqueo"}, {"evento": "excepcion-nueva", "commit": None},
        {"evento": "aprobado"},  # con excepción, 1
        {"evento": "aprobado"},  # sin episodio
        # Un commit sin pre-commit que el post-commit no aprueba no cierra el episodio.
        {"evento": "bloqueo"}, {"evento": "commit-no-aprobado", "commit": "c", "hook": "x"},
        {"evento": "aprobado", "commit": "c", "hook": "post-commit"},
    ]
    assert reporte.episodios(eventos) == [
        {"bloqueos": 2, "fin": "corregido"}, {"bloqueos": 1, "fin": "con-excepcion"},
        {"bloqueos": 1, "fin": "abierto"}]


def test_la_remediacion_en_el_informe(repo):
    registrar(repo, bloqueo("r@a:1"), bloqueo("r@a:1"), bloqueo("r@a:1"), aprobado(),
              bloqueo("r@a:1"), aprobado(), bloqueo("r@a:1"))
    rem = informe(repo)["remediacion"]
    assert rem == {"episodios": 3, "corregidos": 2, "con_excepcion": 0, "abiertos": 1,
                   "tasa": 0.667, "iteraciones": {"mediana": 2.0, "maximo": 3.0}}


def test_el_agente_los_commits_posteriores_y_el_sistema(repo):
    registrar(
        repo,
        ("evasion-denegada", {"agente": "claude", "motivo": "toca los hooks de git"}),
        ("evasion-denegada", {"agente": "codex", "motivo": "toca los hooks de git"}),
        ("evasion-denegada", {"agente": "claude", "motivo": "omite el gate"}),
        ("feedback", {"segundos": 5, "hallazgos": ["r@a:1"], "avisos": [], "sin_analizar": None}),
        ("feedback", {"segundos": 1.5, "hallazgos": [], "avisos": ["w@a:2"],
                      "sin_analizar": "tiempo agotado"}),
        ("feedback-error", {"detalle": "x"}),
        ("instalacion-revisada", {"denegadas": ["d:npm:x"], "exceptuadas": []}),
        ("instalacion-revisada", {"denegadas": [], "exceptuadas": []}),
        ("instalacion-no-verificada", {"detalle": "sin red"}),
        ("commit-no-aprobado", {"commit": "c", "hook": "post-commit", "segundos": 3,
                                "hallazgos": ["r@a:1"]}),
        ("commit-no-aprobado", {"commit": "d", "hook": "post-merge",
                                "motivo": "gobernanza-alterada"}),
        ("push-bloqueado", {"commit": "c", "hallazgos": ["r@a:1"]}),
        ("error-del-gate", {"detalle": "x"}), ("gobernanza-alterada", {"problemas": ["x"]}),
    )
    datos = informe(repo)
    agente = datos["agente"]
    assert agente["evasiones_denegadas"] == 3
    assert agente["evasiones_por_motivo"] == [["toca los hooks de git", 2], ["omite el gate", 1]]
    assert agente["feedback"] == {
        "llamadas": 2, "con_hallazgos": 1, "con_avisos": 1, "sin_analizar": 1, "errores": 1,
        "segundos": {"n": 2, "mediana": 3.25, "p95": 5.0, "maximo": 5.0}}
    assert agente["instalaciones"] == {"revisadas": 2, "denegadas": 1, "no_verificadas": 1}
    post = datos["posteriores"]
    assert (post["no_aprobados"], post["push_bloqueados"]) == (2, 1)
    assert post["motivos"] == [["gobernanza-alterada", 1], ["hallazgos", 1]]
    assert datos["sistema"] == {"errores_del_gate": 1, "proteccion_incompleta": 0,
                                "gobernanza_alterada": 1}


def test_las_excepciones_de_head_y_del_log(repo):
    escribir(repo, excepcion(), excepcion(huella="b" * 24, regla="gitleaks.generic-api-key",
                                          donde="config.txt", cwe="CWE-798"))
    repo.preparar(excepciones.RUTA)
    repo.commit("excepciones")
    registrar(repo, ("excepcion-agregada", {"excepcion": {"huella": HUELLA}}),
              ("excepcion-nueva", {"commit": None, "excepciones": [{}, {}]}),
              ("exceptuado", {"commit": None, "hallazgos": ["r@a:1"], "huellas": [HUELLA]}))
    exc = informe(repo)["excepciones"]
    assert exc["vigentes"] == 2 and exc["error"] is None
    assert exc["por_regla"] == [["basalto.python.sql-armado", 1], ["gitleaks.generic-api-key", 1]]
    assert exc["por_autor"] == [["Prueba <prueba@example.com>", 2]]
    assert (exc["agregadas"], exc["nuevas_en_pasos"], exc["hallazgos_exceptuados"]) == (1, 2, 1)


def test_un_registro_o_un_perfil_invalido_en_head_no_impide_el_resto(repo):
    repo.escribir(excepciones.RUTA, "version: 2\n")
    repo.escribir(".basalto/perfil.yaml", "no: [es un perfil\n")
    repo.preparar(".basalto")
    repo.commit("invalidos", "--no-verify")
    registrar(repo, aprobado())
    datos = informe(repo)
    assert datos["excepciones"]["error"] and datos["perfil"]["error"]
    assert datos["perfil"]["en_head"] is None and datos["gate"]["pasos"] == 1


def test_salta_las_lineas_ilegibles_y_cuenta_los_tipos_desconocidos(repo):
    registrar(repo, aprobado(), ("algo-nuevo", {}))
    with (estado.directorio(repo.raiz) / reporte.EVENTOS).open("ab") as f:
        f.write(b"no es json\n\xff\xfe\n[1, 2]\n{\"sin\": \"tipo\"}\n\n")
    registrar(repo, aprobado(segundos=float("nan")))
    log = informe(repo)["log"]
    assert (log["eventos"], log["ilegibles"], log["desconocidos"]) == (3, 4, 1)
    assert informe(repo)["gate"]["segundos"]["n"] == 1


def test_la_linea_base_y_el_perfil(repo):
    repo.escribir("app.py", "x = 1\n")
    repo.preparar("app.py")
    repo.commit("inicial")
    estado.guardar_linea_base(repo.raiz, {
        "head": "a" * 40, "hallazgos": [{"huella": "1", "severidad": "ERROR"},
                                       {"huella": "2", "severidad": "WARNING"}],
        "exceptuados": [{"huella": "3"}], "sin_analizar": ["x.js"],
        "error_dependencias": "sin red"})
    datos = informe(repo)
    assert datos["linea_base"] == {"t": datos["linea_base"]["t"], "head": "a" * 40,
                                   "errores": 1, "avisos": 1, "exceptuados": 1,
                                   "sin_analizar": 1, "dependencias_sin_verificar": True}
    assert datos["perfil"]["en_head"] is False and datos["perfil"]["error"] is None
    assert datos["perfil"]["politicas_activas"]


def test_el_texto_en_los_dos_idiomas(repo):
    registrar(repo, bloqueo("basalto.python.sql-armado@app.py:5"), aprobado(),
              ("evasion-denegada", {"motivo": "toca los hooks de git"}))
    r = runner.invoke(app, ["report", "--carpeta", str(repo.raiz)])
    assert r.exit_code == 0, r.output
    assert "Gate en el pre-commit: 2 paso(s), 1 aprobado(s), 1 bloqueado(s)" in r.stdout
    assert "basalto.python.sql-armado: 1" in r.stdout
    assert "1 corregido(s)" in r.stdout and "falsos positivos" in r.stdout
    assert "Línea base: no se ha corrido" in r.stdout
    en = salida.reporte(reporte.generar(repo.raiz), excepciones.RUTA, "en")
    assert "Pre-commit gate: 2 step(s), 1 approved, 1 blocked" in en
    assert "median 3.5 s" in en and "false positive rate" in en


def test_fuera_de_un_repositorio_falla_con_un_mensaje(tmp_path):
    r = runner.invoke(app, ["report", "--carpeta", str(tmp_path)])
    assert r.exit_code == 1 and "no está dentro de un repositorio" in r.output
