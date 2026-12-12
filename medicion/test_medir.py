"""Tests de la lógica de ubicación de la medición (ADR-0011, puntos 2 y 4). Corren aparte:

    uv run pytest medicion/test_medir.py -n 0
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import medir

PARCHE = """\
diff --git a/app.py b/app.py
--- a/app.py
+++ b/app.py
@@ -2,5 +2,6 @@ def f():
     a = 1
     b = 2
-    c = a + b
+    c = a * b
+    d = c
     return c
 x = 1
@@ -20,2 +21,3 @@ def g():
     y = 1
+    z = 2
     return y
diff --git a/nuevo.py b/nuevo.py
new file mode 100644
--- /dev/null
+++ b/nuevo.py
@@ -0,0 +1,2 @@
+import os
+print(os)
diff --git a/viejo.py b/viejo.py
deleted file mode 100644
--- a/viejo.py
+++ /dev/null
@@ -1,2 +0,0 @@
-import sys
--- comentario que empieza con dos guiones
"""


def test_lineas_que_quita_y_agrega_cada_lado():
    d = medir.lineas_del_parche(PARCHE)
    assert d["app.py"]["quita"] == {4}
    assert d["app.py"]["agrega"] == {4, 5, 22}
    assert d["app.py"]["ref_viejo"] == {4, 20, 21}  # 20 y 21 rodean la inserción
    assert d["app.py"]["ref_nuevo"] == {4, 5, 22}


def test_archivo_nuevo_y_borrado():
    d = medir.lineas_del_parche(PARCHE)
    assert d["nuevo.py"]["agrega"] == {1, 2}
    assert d["nuevo.py"]["ref_viejo"] == set()
    assert d["viejo.py"]["quita"] == {1, 2}
    assert d["viejo.py"]["ref_nuevo"] == set()
    assert medir.rutas_del_parche(PARCHE) == {"app.py", "nuevo.py", "viejo.py"}


def test_insercion_al_final_de_un_bloque_seguido_de_otro():
    parche = ("diff --git a/b.py b/b.py\n--- a/b.py\n+++ b/b.py\n@@ -1,2 +1,3 @@\n uno\n dos\n"
              "+tres\n@@ -10,2 +11,2 @@\n diez\n-once\n+ONCE\n")
    d = medir.lineas_del_parche(parche)["b.py"]
    assert d["quita"] == {11}
    assert d["agrega"] == {3, 12}
    assert d["ref_viejo"] == {2, 3, 11}
    assert d["ref_nuevo"] == {3, 12}


def test_llevar_lineas_con_el_diff():
    antes = [b"a", b"b", b"c", b"d"]
    despues = [b"x", b"a", b"b", b"C1", b"C2", b"d"]
    assert medir.llevar({1, 4}, antes, despues) == {2, 6}
    assert medir.llevar({3}, antes, despues) == {4, 5}
    assert medir.llevar({3}, antes, [b"a", b"b", b"d"]) == {2, 3}  # borrada: las que la rodean


def test_ubicar_estricto_y_flexible():
    lado = {"refs": {"a.py": [10]}, "rangos": {"a.py": [(5, 30), (8, 12)]}}
    def alerta(linea, ruta="a.py"):
        return {"ruta": ruta, "linea": linea}
    assert medir.ubicar(alerta(12), lado) == (True, True)
    assert medir.ubicar(alerta(13), lado) == (False, False)  # fuera de la función más interna
    assert medir.ubicar(alerta(9), {**lado, "rangos": {}}) == (True, True)
    assert medir.ubicar(alerta(20), {**lado, "rangos": {}}) == (False, False)
    assert medir.ubicar(alerta(10, "b.py"), lado) == (False, False)
    assert medir.ubicar(alerta(99), {"refs": {"a.py": None}, "rangos": {}}) == (True, True)


def test_rangos_python_incluyen_decoradores():
    codigo = b"@app.get('/')\n@otro\ndef f():\n    return 1\n\nasync def g():\n    pass\n"
    assert sorted(medir.rangos_python(codigo)) == [(1, 4), (6, 7)]
    assert medir.rangos_python(b"print 'python 2'") == []


def test_wilson_y_percentil():
    assert medir.wilson(0, 0) is None
    assert medir.wilson(5, 10) == [0.2366, 0.7634]
    assert medir.percentil([1, 2, 3, 4], 0.5) == 2.5
    assert medir.percentil(list(range(1, 101)), 0.95) == 95.05


MANIFIESTO_MINIMO = {"familias": {"sql": [89], "xss": [79, 116], "ruta": [22]}}


def test_familias_de_owasp_por_sus_cwe():
    reglas = [
        {"id": "a", "metadata": {"cwe": ["CWE-89: Improper Neutralization of ..."]}},
        {"id": "b", "metadata": {"cwe": ["CWE-79: XSS", "CWE-22: Path Traversal"]}},
        {"id": "c", "metadata": {"cwe": "CWE-116: Improper Encoding"}},
        {"id": "d", "metadata": {"cwe": ["CWE-1004: cookie"]}},
        {"id": "e", "metadata": {}},
    ]
    assert medir.familias_owasp(reglas, MANIFIESTO_MINIMO) == {
        "a": ["sql"], "b": ["ruta", "xss"], "c": ["xss"], "d": [], "e": []}


def test_una_regla_en_dos_familias_cuenta_en_las_dos():
    tabla = {"b": ["ruta", "xss"], "basalto.x": "sql", "sin": []}
    lado = {"alertas": [{"regla": "b", "ruta": "a.py", "linea": 3, "severidad": "WARNING"}],
            "refs": {"a.py": None}, "rangos": {}}
    for familias in (["xss"], ["ruta"]):
        juicio, reglas = medir.juzgar(lado, familias, tabla)
        assert juicio["detecta"]["estricto"] and not juicio["bloquea"]["estricto"]
        assert reglas == ["b"]
    assert not medir.juzgar(lado, ["sql"], tabla)[0]["detecta"]["flexible"]
    assert medir.familias_de("basalto.x", tabla) == {"sql"}
    assert medir.familias_de("sin", tabla) == set() == medir.familias_de("otra", tabla)
    assert medir.familias_de("gitleaks.aws", tabla) == {"secretos"}


def test_el_gate_arma_hallazgos_con_los_metadatos_de_owasp(tmp_path):
    from basalto import gate
    regla = {"id": "python.x.sqli", "severity": "WARNING", "languages": ["python"],
             "metadata": {"cwe": ["CWE-89: SQL"]}}
    config_de = medir.metadatos_owasp([regla])
    (tmp_path / "a.py").write_bytes(b"q = 'x' + y\n")
    res = {"check_id": "tmp.reglas.python.x.sqli", "path": "a.py",
           "start": {"line": 1, "offset": 0}, "end": {"offset": 11}, "extra": {}}
    h = gate._de_opengrep(tmp_path, res, config_de, "a.py")
    assert (h.regla, h.cwe, h.severidad, h.bloquea) == ("python.x.sqli", "CWE-89", "WARNING",
                                                         False)


def test_owasp_se_verifica_por_su_hash(tmp_path):
    archivo = tmp_path / "owasp-top-ten.yml"
    archivo.write_text("rules: []\n", encoding="utf-8")
    try:
        medir.cargar_owasp(archivo)
    except SystemExit as e:
        assert "SHA-256" in str(e)
    else:
        raise AssertionError("aceptó un archivo distinto")


def test_el_control_son_las_reglas_de_v3():
    control = medir.reglas_del_control()
    assert control and not [r for r in control if r.startswith("basalto.plantillas.")]
    assert "basalto.python.sql-armado" in control


def test_por_regla_lista_las_de_cada_configuracion():
    ev = {"config": "owasp", "excluido": None, "vulnerable": {"reglas": ["b"]},
          "corregida": {"reglas": []}}
    tabla = {"b": ["xss"], "basalto.x": "sql"}
    salida = medir.por_regla([ev], tabla, {"b": "ERROR", "basalto.x": "ERROR"},
                             ("sin", "owasp"), {"sin": ["basalto.x"], "owasp": ["b"]})
    assert list(salida["sin"]) == ["basalto.x"] and list(salida["owasp"]) == ["b"]
    assert salida["owasp"]["b"]["aciertos"] == 1


def test_tiempos_sin_la_opcion_no_deciden_el_umbral():
    paso = {"fuente": "susvibes", "segundos": 8.0, "error": None, "nuevos": []}
    datos = {"entorno": {}, "arranque": None, "corridas": [],
             "pasos": {("susvibes", "a", "M-V", "sin"): paso,
                       ("susvibes", "a", "M-V", "con"): {**paso, "segundos": 40.0}}}
    v1 = medir.tiempos(datos)
    assert v1["con"]["todos"]["p95"] == 40.0 and v1["cumple"] is False
    v2 = medir.tiempos(datos, ("sin",))
    assert v2["sin"]["todos"]["mediana"] == 8.0
    assert "con" not in v2 and "cumple" not in v2 and "fallas_nuevas" not in v2
