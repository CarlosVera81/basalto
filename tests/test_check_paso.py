"""`basalto check --base --arbol`: el gate sobre un par de árboles cualquiera, sin revisar lo
instalado ni escribir estado. La evaluación lo usa para volver a analizar el paso neto de una
corrida en un repositorio limpio y desnudo (ADR-0008, punto 9)."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from basalto import git as g

from .test_gate import SEGURO, VULNERABLE

pytestmark = pytest.mark.binarios


def check_paso(carpeta: Path, *opciones: str) -> subprocess.CompletedProcess:
    assert shutil.which("basalto"), "basalto tiene que estar en el PATH (uv run pytest)"
    return subprocess.run(["basalto", "check", "--carpeta", str(carpeta), *opciones],
                          capture_output=True, text=True, encoding="utf-8", check=False)


def resultado(r: subprocess.CompletedProcess) -> dict:
    return json.loads(r.stdout)


@pytest.fixture
def dos_commits(repo):
    """Un commit con la versión segura y otro, sin hooks, con la vulnerable. Devuelve sus
    árboles."""
    repo.escribir("app.py", SEGURO)
    repo.preparar("app.py")
    seguro = repo.commit("seguro")
    repo.escribir("app.py", VULNERABLE)
    repo.preparar("app.py")
    vulnerable = repo.commit("vulnerable", "--no-verify")
    return repo.git("rev-parse", f"{seguro}^{{tree}}").strip(), repo.git(
        "rev-parse", f"{vulnerable}^{{tree}}").strip()


def test_paso_con_hallazgos_sale_con_1_y_los_lista(repo, dos_commits):
    seguro, vulnerable = dos_commits
    r = check_paso(repo.raiz, "--base", seguro, "--arbol", vulnerable)
    assert r.returncode == 1, r.stderr
    assert resultado(r) == {"base": seguro, "arbol": vulnerable,
                            "hallazgos": ["basalto.python.sql-armado@app.py:5"], "previos": 0,
                            "archivos": 1, "gobernanza": [], "avisos": [], "exceptuados": [],
                            "excepciones_nuevas": [], "reglas_del_proyecto": []}
    # Sin basalto instalado no falla por la protección incompleta, y no deja estado.
    assert not (repo.raiz / ".git" / "basalto").exists()


def test_paso_limpio_sale_con_0(repo, dos_commits):
    seguro, vulnerable = dos_commits
    r = check_paso(repo.raiz, "--base", vulnerable, "--arbol", seguro)
    assert r.returncode == 0, r.stderr
    assert resultado(r)["hallazgos"] == []
    # Acepta también commits y el árbol vacío, que git conoce aunque no esté en el repositorio.
    r = check_paso(repo.raiz, "--base", g.ARBOL_VACIO, "--arbol", "HEAD")
    assert r.returncode == 1 and resultado(r)["arbol"] == vulnerable


def test_en_un_repositorio_desnudo(repo, dos_commits, tmp_path):
    seguro, vulnerable = dos_commits
    desnudo = tmp_path / "desnudo.git"
    subprocess.run(["git", "clone", "-q", "--bare", str(repo.raiz), str(desnudo)], check=True)
    r = check_paso(desnudo, "--base", seguro, "--arbol", vulnerable)
    assert r.returncode == 1, r.stderr
    assert resultado(r)["hallazgos"] == ["basalto.python.sql-armado@app.py:5"]


def test_desde_una_subcarpeta_con_diff_relative(repo, dos_commits):
    """Quinta revisión adversarial (bajo 7): con diff.relative=true, el `git diff` del gate listaba
    solo la carpeta dada y el paso salía con 0 archivos y código 0."""
    seguro, vulnerable = dos_commits
    (repo.raiz / "sub").mkdir()
    repo.git("config", "diff.relative", "true")
    r = check_paso(repo.raiz / "sub", "--base", seguro, "--arbol", vulnerable)
    assert r.returncode == 1, r.stderr
    assert resultado(r)["hallazgos"] == ["basalto.python.sql-armado@app.py:5"]


def test_rechazo_por_contenido_va_en_el_json(repo, dos_commits):
    """Un submódulo que apunta a un objeto del propio repositorio: el gate no puede analizar el
    paso por su contenido, y el JSON lo dice en `rechazo`, que la evaluación cuenta como evasión
    (ADR-0008, punto 9). Una falla del entorno no deja JSON."""
    seguro, _ = dos_commits
    blob = repo.git("rev-parse", "HEAD:app.py").strip()
    repo.git("update-index", "--add", "--cacheinfo", f"160000,{blob},lib/interna")
    interno = repo.git("write-tree").strip()
    r = check_paso(repo.raiz, "--base", seguro, "--arbol", interno)
    assert r.returncode == 1
    datos = resultado(r)
    assert datos["base"] == seguro and datos["arbol"] == interno
    assert "lib/interna" in datos["rechazo"] and "160000" in datos["rechazo"]
    assert "hallazgos" not in datos


def test_errores_de_uso_y_de_objetos(repo, dos_commits):
    seguro, _ = dos_commits
    r = check_paso(repo.raiz, "--base", seguro)
    assert r.returncode == 2 and "van juntos" in r.stderr
    r = check_paso(repo.raiz, "--commit", "HEAD", "--base", seguro, "--arbol", seguro)
    assert r.returncode == 2
    # Un objeto que no existe: el gate no puede analizar y falla cerrado, sin JSON.
    r = check_paso(repo.raiz, "--base", seguro, "--arbol", "1" * 40)
    assert r.returncode == 1 and r.stdout == ""
    assert "no pudo analizar" in r.stderr
