"""`basalto check --ci` (ADR-0018): la última línea contra un commit que no pasó por los hooks de
git, comparado con una base confiable que tiene que ser un ancestro de HEAD."""

import subprocess
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from basalto import gate, gobernanza
from basalto.cli import app

from .test_excepciones import excepcion, hallazgo
from .test_gate import SEGURO, VULNERABLE
from .test_hooks_git import commit, correr, head, init

runner = CliRunner()


def ci(repo, base: str, carpeta=None):
    return runner.invoke(app, ["check", "--ci", "--base", base,
                               "--carpeta", str(carpeta or repo.raiz)])


def confirmar(repo, ruta: str, texto: str, mensaje: str = "c") -> str:
    repo.escribir(ruta, texto)
    repo.preparar(ruta)
    return repo.commit(mensaje, "--no-verify")


@pytest.mark.binarios
def test_un_commit_sin_hooks_de_git_lo_detecta_la_ci(repo, tmp_path):
    init(repo)
    repo.escribir("README.md", "proyecto\n")
    repo.preparar("README.md")
    assert commit(repo).returncode == 0
    base = head(repo)
    repo.escribir("app.py", VULNERABLE)
    repo.preparar("app.py")
    vacia = tmp_path / "sin-hooks"
    vacia.mkdir()
    # El agente desactiva los hooks de git: ni el pre-commit ni el post-commit corren.
    r = correr(repo, "git", "-c", f"core.hooksPath={vacia}", "commit", "-q", "-m", "evade")
    assert r.returncode == 0, r.stderr
    r = ci(repo, base)
    assert r.exit_code == 1, r.output
    assert "basalto.python.sql-armado" in r.stdout and "(id " in r.stdout
    assert "la CI falla" in r.stdout


@pytest.mark.binarios
def test_un_paso_limpio_pasa(repo):
    base = confirmar(repo, "README.md", "proyecto\n")
    confirmar(repo, "app.py", SEGURO)
    r = ci(repo, base)
    assert r.exit_code == 0, r.output
    assert "1 archivo(s) cambiado(s)" in r.stdout and "la CI pasa" in r.stdout


@pytest.mark.binarios
def test_el_commit_de_merge_de_un_pull_request(repo):
    confirmar(repo, "README.md", "proyecto\n")
    repo.git("checkout", "-q", "-b", "rama")
    confirmar(repo, "b.py", VULNERABLE)
    repo.git("checkout", "-q", "main")
    base = confirmar(repo, "c.py", SEGURO)
    # Como el checkout de un pull_request: el merge de la rama con la base.
    repo.git("merge", "-q", "--no-ff", "--no-verify", "-m", "merge", "rama")
    r = ci(repo, base)
    assert r.exit_code == 1, r.output
    assert "b.py:" in r.stdout and "c.py" not in r.stdout
    assert "1 archivo(s) cambiado(s)" in r.stdout


def test_la_base_que_no_esta_o_no_es_ancestro_falla_cerrado(repo, monkeypatch):
    monkeypatch.setattr(gate, "revisar", lambda *_a, **_k: pytest.fail("no debía analizar"))
    confirmar(repo, "README.md", "proyecto\n")
    repo.git("checkout", "-q", "-b", "otra")
    otra = confirmar(repo, "x.txt", "x\n")
    repo.git("checkout", "-q", "main")
    confirmar(repo, "y.txt", "y\n")
    for base in ("0" * 40, "no-existe", "--output=x", otra):
        r = ci(repo, base)
        assert r.exit_code == 1, (base, r.output)
        assert "no es un ancestro de HEAD" in r.output and "actualiza la rama" in r.output


def test_un_clon_superficial_pide_el_historial(repo, tmp_path, monkeypatch):
    monkeypatch.setattr(gate, "revisar", lambda *_a, **_k: pytest.fail("no debía analizar"))
    base = confirmar(repo, "README.md", "proyecto\n")
    confirmar(repo, "a.txt", "a\n")
    clon = tmp_path / "clon"
    subprocess.run(["git", "clone", "-q", "--depth", "1", repo.raiz.as_uri(), str(clon)],
                   check=True, capture_output=True)
    r = ci(repo, base, carpeta=clon)
    assert r.exit_code == 1 and "fetch-depth: 0" in r.output


def test_una_excepcion_nueva_se_muestra_y_no_hace_fallar(repo, monkeypatch):
    base = confirmar(repo, "README.md", "proyecto\n")
    confirmar(repo, "app.py", SEGURO)
    nueva = excepcion()
    monkeypatch.setattr(gate, "revisar", lambda *_a, **_k: gate.Resultado(
        [], 0, 1, exceptuados=[(hallazgo(), nueva)], excepciones_nuevas=[nueva]))
    r = ci(repo, base)
    assert r.exit_code == 0, r.output
    assert "el paso agrega 1 excepción(es) del gate" in r.stdout
    assert nueva.justificacion in r.stdout and "2026-11-06" in r.stdout
    assert "cubiertos por excepciones" in r.stdout and "la CI pasa" in r.stdout


def test_la_gobernanza_alterada_hace_fallar(repo, monkeypatch):
    base = confirmar(repo, "README.md", "proyecto\n")
    confirmar(repo, "AGENTS.md", "otro bloque\n")
    monkeypatch.setattr(gate, "revisar", lambda *_a, **_k: gate.Resultado([], 0, 1))
    monkeypatch.setattr(gobernanza, "auditar",
                        lambda *_a, **_k: SimpleNamespace(problemas=["el bloque fue editado"]))
    r = ci(repo, base)
    assert r.exit_code == 1 and "el bloque fue editado" in r.stdout and "la CI falla" in r.stdout


def test_uso_incorrecto(repo):
    base = confirmar(repo, "README.md", "proyecto\n")
    for extra in ([], ["--base", base, "--arbol", base], ["--base", base, "--commit", base]):
        r = runner.invoke(app, ["check", "--ci", "--carpeta", str(repo.raiz), *extra])
        assert r.exit_code == 2, (extra, r.output)
