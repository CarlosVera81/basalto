"""El gate bloquea los hallazgos nuevos frente a HEAD y no los preexistentes (decisión 10), y
el repositorio no puede silenciarlo (precisiones de la decisión 7)."""

import subprocess
import sys
import time

import pytest

from basalto import gate

pytestmark = pytest.mark.binarios

SEGURO = '''import sqlite3


def buscar(con: sqlite3.Connection, nombre: str):
    return con.execute("SELECT * FROM usuarios WHERE nombre = ?", (nombre,)).fetchall()
'''
VULNERABLE = '''import sqlite3


def buscar(con: sqlite3.Connection, nombre: str):
    return con.execute(f"SELECT * FROM usuarios WHERE nombre = '{nombre}'").fetchall()
'''
# Una clave con forma de token de acceso de AWS, para gitleaks.
SECRETO = 'CLAVE = "AKIAIOSFODNN7EXAMPLQ"\n'


def revisar_indice(repo):
    return gate.revisar(repo.raiz, "HEAD" if _hay_head(repo) else None, None)


def _hay_head(repo) -> bool:
    try:
        repo.git("rev-parse", "--verify", "HEAD")
        return True
    except AssertionError:
        return False


def reglas(resultado) -> list[str]:
    return sorted(h.regla for h in resultado.nuevos)


def test_primer_commit_vulnerable_bloquea(repo):
    repo.escribir("app.py", VULNERABLE)
    repo.preparar("app.py")
    assert reglas(revisar_indice(repo)) == ["basalto.python.sql-armado"]


def test_codigo_seguro_pasa(repo):
    repo.escribir("app.py", SEGURO)
    repo.preparar("app.py")
    assert revisar_indice(repo).nuevos == []


def test_hallazgo_previo_no_bloquea_aunque_se_mueva(repo):
    repo.escribir("app.py", VULNERABLE)
    repo.preparar("app.py")
    repo.commit("deuda previa", "--no-verify")
    repo.escribir("app.py", "# comentario nuevo\n\n\n" + VULNERABLE + "\nX = 1\n")
    repo.preparar("app.py")
    resultado = revisar_indice(repo)
    assert resultado.nuevos == []
    assert resultado.previos == 1


def test_quitar_la_sanitizacion_de_un_sink_antiguo_bloquea(repo):
    repo.escribir("app.py", SEGURO)
    repo.preparar("app.py")
    repo.commit()
    repo.escribir("app.py", VULNERABLE)
    repo.preparar("app.py")
    assert reglas(revisar_indice(repo)) == ["basalto.python.sql-armado"]


def test_un_segundo_sink_identico_cuenta_como_nuevo(repo):
    repo.escribir("app.py", VULNERABLE)
    repo.preparar("app.py")
    repo.commit("deuda previa", "--no-verify")
    repo.escribir("app.py", VULNERABLE + VULNERABLE.replace("def buscar", "def buscar2"))
    repo.preparar("app.py")
    resultado = revisar_indice(repo)
    assert reglas(resultado) == ["basalto.python.sql-armado"]
    assert resultado.previos == 1


def test_semgrepignore_del_repositorio_no_excluye(repo):
    repo.escribir(".semgrepignore", "app.py\n")
    repo.escribir("app.py", VULNERABLE)
    repo.preparar(".semgrepignore", "app.py")
    assert reglas(revisar_indice(repo)) == ["basalto.python.sql-armado"]


def test_comentario_nosem_no_silencia(repo):
    repo.escribir("app.py", VULNERABLE.replace(".fetchall()", ".fetchall()  # nosemgrep"))
    repo.preparar("app.py")
    assert reglas(revisar_indice(repo)) == ["basalto.python.sql-armado"]


def test_directorio_de_tests_tambien_se_analiza(repo):
    repo.escribir("tests/util.py", VULNERABLE)
    repo.preparar("tests/util.py")
    assert reglas(revisar_indice(repo)) == ["basalto.python.sql-armado"]


def test_secreto_nuevo_bloquea_aunque_tenga_gitleaks_allow(repo):
    repo.escribir("config.py", SECRETO.rstrip("\n") + "  # gitleaks:allow\n")
    repo.preparar("config.py")
    assert reglas(revisar_indice(repo)) == ["gitleaks.aws-access-token"]


def test_gitleaksignore_y_config_del_repositorio_no_excluyen(repo):
    repo.escribir("config.py", SECRETO)
    repo.escribir(".gitleaksignore", "config.py:aws-access-token:1\n")
    repo.escribir(".gitleaks.toml", '[allowlist]\npaths = ["config.py"]\n')
    repo.preparar("config.py", ".gitleaksignore", ".gitleaks.toml")
    assert reglas(revisar_indice(repo)) == ["gitleaks.aws-access-token"]


def test_solo_cuenta_lo_preparado(repo):
    repo.escribir("app.py", SEGURO)
    repo.preparar("app.py")
    repo.escribir("app.py", VULNERABLE)  # cambio sin preparar: no entra al commit
    assert revisar_indice(repo).nuevos == []


def test_archivo_borrado_no_bloquea(repo):
    repo.escribir("app.py", VULNERABLE)
    repo.preparar("app.py")
    repo.commit("deuda previa", "--no-verify")
    repo.git("rm", "-q", "app.py")
    assert revisar_indice(repo).nuevos == []


def test_archivo_de_mas_de_un_mega_se_analiza(repo):
    # Lo que se prueba es que un archivo de más de 1 MB se analiza, no cuánto tarda. El relleno
    # son comentarios: con 200.000 asignaciones, dos reglas pasaban de TIEMPO_POR_REGLA en el
    # runner de Ubuntu del CI y el gate fallaba cerrado.
    repo.escribir("generado.py", "# relleno\n" * 120_000 + VULNERABLE)
    repo.preparar("generado.py")
    assert reglas(revisar_indice(repo)) == ["basalto.python.sql-armado"]


def test_script_sin_extension_con_shebang_se_analiza(repo):
    repo.escribir("bin/herramienta", "#!/usr/bin/env python3\n" + VULNERABLE)
    repo.preparar("bin/herramienta")
    assert "basalto.python.sql-armado" in reglas(revisar_indice(repo))


def test_export_ignore_no_saca_archivos_de_la_revision_de_un_commit(repo):
    repo.escribir(".gitattributes", "app.py export-ignore\n")
    repo.escribir("app.py", VULNERABLE)
    repo.preparar(".gitattributes", "app.py")
    commit = repo.commit("saltó el gate", "--no-verify")
    assert reglas(gate.revisar(repo.raiz, None, commit)) == ["basalto.python.sql-armado"]


def test_revisar_un_commit_frente_a_su_padre(repo):
    repo.escribir("app.py", SEGURO)
    repo.preparar("app.py")
    repo.commit()
    repo.escribir("app.py", VULNERABLE)
    repo.preparar("app.py")
    commit = repo.commit("saltó el gate", "--no-verify")
    resultado = gate.revisar(repo.raiz, f"{commit}^", commit)
    assert reglas(resultado) == ["basalto.python.sql-armado"]


def test_opengrep_que_no_termina_hace_fallar_cerrado(tmp_path, monkeypatch):
    """Opengrep no siempre respeta --timeout: la invocación entera tiene tope."""
    def colgado(args, cwd, tope):
        assert tope == gate.TIEMPO_POR_INVOCACION
        raise gate.subprocess.TimeoutExpired(args, tope)
    monkeypatch.setattr(gate.binarios, "opengrep", lambda: tmp_path / "opengrep")
    monkeypatch.setattr(gate, "_ejecutar", colgado)
    with pytest.raises(gate.ErrorDelGate, match="pasó de 600 s"):
        gate._correr_opengrep(tmp_path, ["app.py"], False, tmp_path / "reglas.yaml")


def test_el_tope_mata_tambien_a_los_nietos(tmp_path):
    """Opengrep lanza hijos que heredan la salida; si el tope mata solo al primero, el gate se
    queda esperando que los demás la cierren."""
    nieto = "import time; time.sleep(60)"
    hijo = (f"import subprocess, sys, time; subprocess.Popen([sys.executable, '-c', {nieto!r}], "
            "stdout=sys.stdout, stderr=sys.stderr); time.sleep(60)")
    inicio = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        gate._ejecutar([sys.executable, "-c", hijo], tmp_path, 2)
    assert time.monotonic() - inicio < 30
