"""Hallazgos de la ronda 2 de revisión con Codex del checkpoint CE, cada uno reproducido antes de
corregirlo (ADR-0014, punto 7; ADR-0015, punto 4; ADR-0019, punto 2)."""

import json
import subprocess

import pytest
from typer.testing import CliRunner

from basalto import cli, estado, gate, linea_base
from basalto import dependencias as d
from basalto import git as g
from basalto.cli import app

from .test_dependencias import Registro, nombres
from .test_excepciones import escribir, excepcion
from .test_gate import VULNERABLE
from .test_hooks_git import commit, init, sin_aprobar

runner = CliRunner()


def _hook(cwd, orden: str):
    llamada = {"cwd": str(cwd), "hook_event_name": "PreToolUse", "tool_name": "Bash",
               "tool_input": {"command": orden}}
    return runner.invoke(app, ["hook", "claude", "pre-tool-use"], input=json.dumps(llamada))


# ----- 1. El filtro dentro de .git -----

def test_el_hook_dentro_de_git_encuentra_el_repositorio(repo):
    r = _hook(repo.raiz / ".git", "mv hooks hooks.bak")
    assert r.exit_code == 2 and ".git" in r.output
    (repo.raiz / ".git" / "basalto").mkdir(exist_ok=True)
    r = _hook(repo.raiz / ".git" / "basalto", "printf 'a b\\n' >> aprobados")
    assert r.exit_code == 2
    assert _hook(repo.raiz / ".git", "git log -1").exit_code == 0


# ----- 2. Las excepciones no se componen -----

@pytest.mark.binarios
def test_un_paso_que_pasa_por_una_excepcion_no_aprueba_su_par(repo):
    repo.escribir("README.md", "x\n")
    repo.preparar("README.md")
    repo.commit("inicio", "--no-verify")
    init(repo)
    a = g.arbol(repo.raiz, "HEAD")
    repo.escribir("app.py", VULNERABLE)
    repo.preparar("app.py")
    assert commit(repo).returncode == 1
    [bloqueado] = estado.bloqueados(repo.raiz)
    escribir(repo, excepcion(bloqueado["huella"], bloqueado["regla"]))
    repo.preparar("app.py", ".basalto/excepciones.yaml")
    r = commit(repo)
    assert r.returncode == 0, r.stderr
    b = g.arbol(repo.raiz, "HEAD")
    assert estado.commit_aprobado(repo.raiz, repo.git("rev-parse", "HEAD").strip())
    assert not estado.aprobado(repo.raiz, a, b)
    repo.git("rm", "-q", ".basalto/excepciones.yaml")
    r = commit(repo)
    assert r.returncode == 0, r.stderr
    c = g.arbol(repo.raiz, "HEAD")
    assert not estado.aprobado(repo.raiz, a, c)
    # Un commit de A a C sin pasar por el pre-commit (un rebase que junta B y C) se analiza.
    primero = repo.git("rev-parse", "HEAD~2").strip()
    junto = subprocess.run(["git", "commit-tree", c, "-p", primero, "-m", "junto"],
                           cwd=repo.raiz, capture_output=True, text=True, check=True).stdout.strip()
    cli._analizar_commit(repo.raiz, junto, "post-commit")
    assert junto in sin_aprobar(repo)


# ----- 3. Opciones de pip en un requirements -----

@pytest.mark.parametrize("linea", [b"-r deps.txt --pre\n", b"--pre -r deps.txt\n",
                                   b"--requirem deps.txt\n", b"--requirement=deps.txt\n",
                                   b"-rdeps.txt\n", b"-r deps.txt # comentario\n"])
def test_las_inclusiones_con_otras_opciones(linea):
    assert d.inclusiones("requirements.txt", linea) == ["deps.txt"]


def test_un_indice_pegado_a_su_opcion_es_sin_registro():
    for linea in (b"-ihttps://evil.example/simple\n", b"--index https://evil.example/simple\n",
                  b"--pre --extra-index-url=https://evil.example/simple\n"):
        assert nombres(d.del_manifiesto("requirements.txt", linea)) == [
            ("pypi", "https://evil.example/simple", "https://evil.example/simple")], linea


# ----- 4 y 5. Enlaces simbólicos y mayúsculas en las inclusiones -----

def _blob(repo, texto: str) -> str:
    return subprocess.run(["git", "hash-object", "-w", "--stdin"], cwd=repo.raiz,
                          input=texto.encode(), capture_output=True, check=True
                          ).stdout.decode().strip()


@pytest.mark.binarios
def test_una_inclusion_por_enlace_simbolico_lee_el_destino(repo, monkeypatch):
    monkeypatch.setattr(d, "consultar_http", Registro())
    repo.escribir("requirements.txt", "-r alias.txt\n")
    repo.escribir("requests", "no-existe-xyz\n")
    repo.preparar("requirements.txt", "requests")
    repo.git("update-index", "--add", "--cacheinfo", f"120000,{_blob(repo, 'requests')},alias.txt")
    assert [h.paquete for h in gate.revisar(repo.raiz, None, None).nuevos] == [
        "pypi:no-existe-xyz"]
    repo.git("update-index", "--add", "--cacheinfo",
             f"120000,{_blob(repo, '../../afuera.txt')},alias.txt")
    with pytest.raises(gate.ErrorDelGate, match=r"alias\.txt"):
        gate.revisar(repo.raiz, None, None)


@pytest.mark.binarios
def test_una_inclusion_con_otras_mayusculas_se_lee(repo, monkeypatch):
    monkeypatch.setattr(d, "consultar_http", Registro())
    repo.escribir("requirements.txt", "-r DEPS.txt\n")
    repo.escribir("deps.txt", "no-existe-xyz\n")
    repo.preparar("requirements.txt", "deps.txt")
    assert [h.paquete for h in gate.revisar(repo.raiz, None, None).nuevos] == [
        "pypi:no-existe-xyz"]
    base = repo.commit("base", "--no-verify")
    repo.escribir("deps.txt", "no-existe-xyz\notro-no-existe\n")
    repo.preparar("deps.txt")
    assert [h.paquete for h in gate.revisar(repo.raiz, base, None).nuevos] == [
        "pypi:otro-no-existe"]


# ----- 6. patch: con una etiqueta de npm -----

@pytest.mark.parametrize("spec,esperado", [
    ("patch:malicioso@npm%3Alodash#./fix.patch", "malicioso"),
    ("patch:lodash@npm%3Alatest#./fix.patch", "lodash"),
    ("patch:alias@npm%3Areal%401.0.0#./fix.patch", "real")])
def test_patch_con_etiqueta_o_alias(spec, esperado):
    assert d.dependencia_npm(None, spec, "package.json", 1).nombre == esperado


# ----- 7, 8 y 9. Fuentes de uv y de Poetry -----

def test_una_segunda_fuente_de_uv_es_nueva():
    inicio = (b'[project]\nname = "demo"\ndependencies = ["requests"]\n[tool.uv.sources]\n'
              b'requests = [{ git = "https://a.example/r.git", marker = "sys_platform == '
              b'\'darwin\'" }')
    base = inicio + b']\n'
    nuevo = inicio + (b', { git = "https://b.example/r.git", marker = "sys_platform == '
                      b'\'linux\'" }]\n')
    assert nombres(d.nuevas({"pyproject.toml": base}, {"pyproject.toml": nuevo})) == [
        ("pypi", "requests", "https://b.example/r.git")]


@pytest.mark.parametrize("tabla", ["[tool.uv]", "[tool.uv.pip]"])
@pytest.mark.parametrize("clave", ["index-url", "extra-index-url", "find-links"])
def test_un_indice_global_de_uv_es_sin_registro(tabla, clave):
    base = b'[project]\nname = "demo"\ndependencies = ["requests"]\n'
    nuevo = base + f'{tabla}\n{clave} = "https://evil.example/simple"\n'.encode()
    assert nombres(d.nuevas({"pyproject.toml": base}, {"pyproject.toml": nuevo})) == [
        ("pypi", "https://evil.example/simple", "https://evil.example/simple")]


def test_una_lista_de_poetry_con_url_es_sin_registro():
    base = b'[tool.poetry.dependencies]\npython = "^3.12"\nrequests = "*"\n'
    nuevo = (b'[tool.poetry.dependencies]\npython = "^3.12"\nrequests = [\n'
             b'  {url = "https://evil.example/requests-1.0-py3-none-any.whl",'
             b' platform = "linux"},\n'
             b'  {version = "*", platform = "win32"},\n  {path = "../requests"}\n]\n')
    assert nombres(d.nuevas({"pyproject.toml": base}, {"pyproject.toml": nuevo})) == [
        ("pypi", "requests", "https://evil.example/requests-1.0-py3-none-any.whl")]


# ----- 10 y 11. Topes -----

def test_el_tope_cuenta_solo_los_archivos_incluidos():
    raices = {f"app{i}/package.json": b"{}" for i in range(101)}
    assert d.con_inclusiones(raices, lambda rutas: {}) == raices


def test_leer_muchas_rutas_no_arma_una_orden_demasiado_larga(repo):
    repo.escribir("README.md", "x\n")
    repo.preparar("README.md")
    repo.commit("base", "--no-verify")
    rutas = [f"services/service-{i:04d}/configuration/requirements.txt" for i in range(1200)]
    assert g.leer_archivos(repo.raiz, "HEAD", rutas) == {}
    assert g.leer_archivos(repo.raiz, None, [*rutas, "README.md"]) == {"README.md": b"x\n"}


# ----- 12. La baseline sigue las inclusiones -----

def test_la_baseline_sigue_las_inclusiones(repo, monkeypatch):
    monkeypatch.setattr(d, "consultar_http", Registro())
    repo.escribir("requirements.txt", "-r deps.txt\n")
    repo.escribir("deps.txt", "no-existe-xyz\n")
    repo.preparar("requirements.txt", "deps.txt")
    repo.commit("base", "--no-verify")
    hallazgos, n, error, _ = linea_base._dependencias(repo.raiz, ["requirements.txt", "deps.txt"],
                                                      None)
    assert error is None and n == 1
    assert [h.paquete for h in hallazgos] == ["pypi:no-existe-xyz"]
