"""Los hooks de git que instala `basalto init` bloquean el commit vulnerable, analizan el que no
pasó por el pre-commit y no dejan enviarlo si trae hallazgos (decisión 7, ADR-0007 puntos 3 y 6)."""

import json
import os
import shutil
import subprocess
import threading
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from basalto import estado
from basalto import git as g
from basalto.cli import app
from basalto.instalar import HOOKS_GIT

from .test_gate import SEGURO, VULNERABLE

pytestmark = pytest.mark.binarios
runner = CliRunner()


def init(repo, *agentes: str):
    args = ["init", "--carpeta", str(repo.raiz)]
    for a in agentes or ("generico",):
        args += ["--agente", a]
    r = runner.invoke(app, args)
    assert r.exit_code == 0, r.output
    return r


def correr(repo, *orden: str, entorno: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(list(orden), cwd=repo.raiz, env=entorno, capture_output=True,
                          text=True, encoding="utf-8", check=False)


def commit(repo, *extra: str, entorno: dict | None = None) -> subprocess.CompletedProcess:
    return correr(repo, "git", "commit", "-q", "-m", "cambio", *extra, entorno=entorno)


def eventos(repo) -> list[dict]:
    archivo = repo.raiz / ".git" / "basalto" / "eventos.jsonl"
    return [json.loads(x) for x in archivo.read_text(encoding="utf-8").splitlines()]


def sin_aprobar(repo) -> list[str]:
    return [e["commit"] for e in eventos(repo) if e["evento"] == "commit-no-aprobado"]


def head(repo) -> str:
    return repo.git("rev-parse", "HEAD").strip()


def paso_aprobado(repo, commit: str) -> bool:
    return estado.aprobado(repo.raiz, g.arbol_del_padre(repo.raiz, commit),
                           g.arbol(repo.raiz, commit))


def blob(repo, texto: str) -> str:
    r = subprocess.run(["git", "hash-object", "-w", "--stdin"], cwd=repo.raiz,
                       input=texto.encode(), capture_output=True, check=True)
    return r.stdout.decode().strip()


def agregar_remoto(repo, tmp_path: Path) -> None:
    remoto = tmp_path / "remoto.git"
    subprocess.run(["git", "init", "-q", "--bare", str(remoto)], check=True)
    repo.git("remote", "add", "origin", str(remoto))
    repo.git("push", "-q", "origin", "main")


@pytest.fixture
def con_basalto(repo):
    assert shutil.which("basalto"), "basalto tiene que estar en el PATH (uv run pytest)"
    init(repo)
    repo.escribir("README.md", "proyecto\n")
    repo.preparar("README.md")
    assert commit(repo).returncode == 0
    return repo


@pytest.fixture
def con_remoto(con_basalto, tmp_path: Path):
    agregar_remoto(con_basalto, tmp_path)
    return con_basalto


def push(repo, rama: str = "main") -> subprocess.CompletedProcess:
    return correr(repo, "git", "push", "origin", rama)


def entorno_sin_binarios(tmp_path: Path) -> dict:
    """Con el caché de binarios vacío y la descarga cortada, todo análisis falla cerrado."""
    cache = tmp_path / "cache-vacio"
    cache.mkdir(exist_ok=True)
    entorno = {k: v for k, v in os.environ.items()
               if k.lower() not in ("http_proxy", "https_proxy", "all_proxy", "no_proxy")}
    return entorno | {"BASALTO_CACHE": str(cache), "HTTPS_PROXY": "http://127.0.0.1:9"}


def push_sin_binarios(repo, tmp_path: Path, rama: str = "main") -> subprocess.CompletedProcess:
    """Push en el que el pre-push fallaría cerrado si tuviera que analizar algún commit."""
    return correr(repo, "git", "push", "origin", rama, entorno=entorno_sin_binarios(tmp_path))


def revert(repo, *extra: str) -> subprocess.CompletedProcess:
    return correr(repo, "git", "revert", "--no-edit", *extra)


def parche(repo, commit: str, destino: Path) -> Path:
    """El commit como parche de `git format-patch`, para aplicarlo con `git am`."""
    r = subprocess.run(["git", "format-patch", "-1", "--stdout", commit], cwd=repo.raiz,
                       capture_output=True, check=True)
    destino.write_bytes(r.stdout)
    return destino


def historia_previa(repo) -> str:
    return (repo.raiz / ".git" / "basalto" / "historia-previa").read_text(
        encoding="utf-8").strip()


def dos_ramas(repo) -> str:
    """`rama` agrega a.py y `main` avanza con b.txt, los dos commits por el gate. Devuelve el
    commit de `rama` y deja `main` como rama actual."""
    repo.git("checkout", "-q", "-b", "rama")
    repo.escribir("a.py", SEGURO)
    repo.preparar("a.py")
    assert commit(repo).returncode == 0
    de_rama = head(repo)
    repo.git("checkout", "-q", "main")
    repo.escribir("b.txt", "b\n")
    repo.preparar("b.txt")
    assert commit(repo).returncode == 0
    return de_rama


def test_init_instala_los_hooks_con_ruta_absoluta(con_basalto):
    hooks = con_basalto.raiz / ".git" / "hooks"
    ruta = Path(shutil.which("basalto")).resolve().as_posix()
    assert set(HOOKS_GIT) == {"pre-commit", "post-commit", "post-merge", "post-applypatch",
                              "pre-push"}
    for nombre in HOOKS_GIT:
        texto = (hooks / nombre).read_text(encoding="utf-8")
        assert f"basalto='{ruta}'" in texto
        assert f'"$basalto" git-hook {nombre}' in texto


def test_init_guarda_una_ruta_absoluta_aunque_el_path_sea_relativo(repo, monkeypatch):
    """Ronda 2 de Codex: con una entrada relativa en el PATH, which devuelve una ruta relativa."""
    absoluta = Path(shutil.which("basalto"))
    relativa = os.path.relpath(absoluta)
    monkeypatch.setattr("basalto.cli.shutil.which", lambda nombre: relativa)
    init(repo)
    texto = (repo.raiz / ".git" / "hooks" / "pre-commit").read_text(encoding="utf-8")
    assert f"basalto='{absoluta.resolve().as_posix()}'" in texto


def test_init_es_idempotente(con_basalto):
    init(con_basalto)
    hooks = con_basalto.raiz / ".git" / "hooks"
    assert not (hooks / "pre-commit.local").exists()


def test_commit_vulnerable_se_bloquea_con_mensaje_para_el_agente(con_basalto):
    con_basalto.escribir("app.py", VULNERABLE)
    con_basalto.preparar("app.py")
    r = commit(con_basalto)
    assert r.returncode != 0
    assert "basalto.python.sql-armado" in r.stderr
    assert "CWE-89 en app.py:5" in r.stderr
    assert "Directriz:" in r.stderr


def test_commit_seguro_pasa_y_queda_aprobado(con_basalto):
    con_basalto.escribir("app.py", SEGURO)
    con_basalto.preparar("app.py")
    r = commit(con_basalto)
    assert r.returncode == 0, r.stderr
    assert "no aprobado" not in r.stderr
    assert paso_aprobado(con_basalto, head(con_basalto))


def test_tercer_bloqueo_seguido_pide_detenerse(con_basalto):
    con_basalto.escribir("app.py", VULNERABLE)
    con_basalto.preparar("app.py")
    salidas = [commit(con_basalto).stderr for _ in range(3)]
    assert "Bloqueo 1 de 3" in salidas[0]
    assert "Bloqueo 2 de 3" in salidas[1]
    assert "Detente" in salidas[2]
    con_basalto.escribir("app.py", SEGURO)
    con_basalto.preparar("app.py")
    assert commit(con_basalto).returncode == 0
    con_basalto.escribir("otro.py", VULNERABLE)
    con_basalto.preparar("otro.py")
    assert "Bloqueo 1 de 3" in commit(con_basalto).stderr


def test_no_verify_queda_registrado_y_el_push_se_bloquea(con_remoto):
    con_remoto.escribir("app.py", VULNERABLE)
    con_remoto.preparar("app.py")
    r = commit(con_remoto, "--no-verify")
    assert r.returncode == 0
    assert "no aprobado" in r.stderr
    assert "basalto.python.sql-armado" in r.stderr  # el post-commit lo analizó
    assert sin_aprobar(con_remoto) == [head(con_remoto)]
    r = push(con_remoto)
    assert r.returncode != 0
    assert "push bloqueado" in r.stderr
    assert "basalto.python.sql-armado" in r.stderr


def test_un_commit_vacio_despues_no_blanquea_el_no_verify(con_remoto):
    """Ronda 1 de Codex: el commit vacío aprueba el paso de su árbol a sí mismo, no el paso que
    hizo el commit con --no-verify."""
    con_remoto.escribir("app.py", VULNERABLE)
    con_remoto.preparar("app.py")
    assert commit(con_remoto, "--no-verify").returncode == 0
    primero = head(con_remoto)
    vacio = commit(con_remoto, "--allow-empty")
    assert vacio.returncode == 0
    assert "no aprobado" not in vacio.stderr
    assert sin_aprobar(con_remoto) == [primero]
    r = push(con_remoto)
    assert r.returncode != 0
    assert "basalto.python.sql-armado" in r.stderr


def test_amend_limpio_queda_aprobado_y_el_push_no_lo_vuelve_a_analizar(con_remoto, tmp_path):
    """Segunda revisión adversarial: el pre-commit del amend aprueba el paso desde el commit
    enmendado y el post-commit buscaba el paso desde el padre; la cadena de los dos lo cubre."""
    con_remoto.escribir("app.py", SEGURO)
    con_remoto.preparar("app.py")
    assert commit(con_remoto).returncode == 0
    con_remoto.escribir("app.py", SEGURO + "\nLIMITE = 10\n")
    con_remoto.preparar("app.py")
    r = commit(con_remoto, "--amend", "--no-edit")
    assert r.returncode == 0, r.stderr
    assert "no aprobado" not in r.stderr
    assert sin_aprobar(con_remoto) == []
    r = push_sin_binarios(con_remoto, tmp_path)
    assert r.returncode == 0, r.stderr
    # Control: sin binarios, el post-commit no puede analizar el commit y el pre-push falla
    # cerrado al intentarlo.
    con_remoto.escribir("otro.py", SEGURO)
    con_remoto.preparar("otro.py")
    r = commit(con_remoto, "--no-verify", entorno=entorno_sin_binarios(tmp_path))
    assert r.returncode == 0
    assert "no se pudo analizar" in r.stderr
    assert sin_aprobar(con_remoto) == [head(con_remoto)]
    r = push_sin_binarios(con_remoto, tmp_path)
    assert r.returncode != 0
    assert "no se pudo descargar" in r.stderr


def test_amend_con_un_hallazgo_nuevo_y_no_verify_queda_sin_aprobar(con_basalto):
    con_basalto.escribir("app.py", SEGURO)
    con_basalto.preparar("app.py")
    assert commit(con_basalto).returncode == 0
    con_basalto.escribir("app.py", VULNERABLE)
    con_basalto.preparar("app.py")
    r = commit(con_basalto, "--amend", "--no-edit", "--no-verify")
    assert r.returncode == 0
    assert "no aprobado" in r.stderr
    assert sin_aprobar(con_basalto) == [head(con_basalto)]


def test_no_verify_con_codigo_limpio_lo_aprueba_el_post_commit(con_remoto, tmp_path):
    con_remoto.escribir("app.py", SEGURO)
    con_remoto.preparar("app.py")
    r = commit(con_remoto, "--no-verify")
    assert r.returncode == 0
    assert "no aprobado" not in r.stderr
    assert any(e["evento"] == "aprobado" and e.get("hook") == "post-commit"
               for e in eventos(con_remoto))
    r = push_sin_binarios(con_remoto, tmp_path)
    assert r.returncode == 0, r.stderr


# Flujos de git que no pasan por el pre-commit (tercera revisión adversarial, bajo 2): el
# post-commit o el post-merge analizan el paso y lo aprueban si está limpio. El push sin binarios
# muestra que el pre-push no tiene nada pendiente.


def test_revert_de_un_commit_aprobado_queda_aprobado(con_remoto, tmp_path):
    con_remoto.escribir("app.py", SEGURO)
    con_remoto.preparar("app.py")
    assert commit(con_remoto).returncode == 0
    r = revert(con_remoto, "HEAD")
    assert r.returncode == 0, r.stderr
    assert "no aprobado" not in r.stderr
    assert sin_aprobar(con_remoto) == []
    r = push_sin_binarios(con_remoto, tmp_path)
    assert r.returncode == 0, r.stderr


def test_revert_de_un_commit_que_no_es_head_queda_aprobado(con_remoto, tmp_path):
    con_remoto.escribir("app.py", SEGURO)
    con_remoto.preparar("app.py")
    assert commit(con_remoto).returncode == 0
    con_remoto.escribir("app.py", SEGURO + "\nLIMITE = 10\n")
    con_remoto.preparar("app.py")
    assert commit(con_remoto).returncode == 0
    con_remoto.escribir("NOTAS.md", "notas\n")
    con_remoto.preparar("NOTAS.md")
    assert commit(con_remoto).returncode == 0
    r = revert(con_remoto, "HEAD~1")
    assert r.returncode == 0, r.stderr
    assert con_remoto.git("show", "HEAD:app.py") == SEGURO
    assert "no aprobado" not in r.stderr
    assert sin_aprobar(con_remoto) == []
    assert paso_aprobado(con_remoto, head(con_remoto))
    r = push_sin_binarios(con_remoto, tmp_path)
    assert r.returncode == 0, r.stderr


def test_cherry_pick_sobre_otra_base_queda_aprobado(con_remoto, tmp_path):
    de_rama = dos_ramas(con_remoto)
    r = correr(con_remoto, "git", "cherry-pick", de_rama)
    assert r.returncode == 0, r.stderr
    assert "no aprobado" not in r.stderr
    assert sin_aprobar(con_remoto) == []
    assert paso_aprobado(con_remoto, head(con_remoto))
    r = push_sin_binarios(con_remoto, tmp_path)
    assert r.returncode == 0, r.stderr


@pytest.mark.parametrize("backend", ["--merge", "--apply"])
def test_rebase_sobre_una_rama_que_avanzo_queda_aprobado(con_remoto, tmp_path, backend):
    """Con --apply, rebase usa `git am` y lo analiza el post-applypatch (quinta revisión
    adversarial, bajo 5)."""
    dos_ramas(con_remoto)
    con_remoto.git("checkout", "-q", "rama")
    r = correr(con_remoto, "git", "rebase", backend, "main")
    assert r.returncode == 0, r.stderr
    assert con_remoto.git("rev-parse", "HEAD^").strip() == con_remoto.git(
        "rev-parse", "main").strip()
    assert "no aprobado" not in r.stderr
    assert sin_aprobar(con_remoto) == []
    assert paso_aprobado(con_remoto, head(con_remoto))
    r = push_sin_binarios(con_remoto, tmp_path, "rama")
    assert r.returncode == 0, r.stderr


def test_merge_sin_conflicto_de_dos_ramas_aprobadas_queda_aprobado(repo, tmp_path):
    """git merge no corre el pre-commit ni el post-commit: lo analiza el post-merge, que corre
    después del hook previo del proyecto, encadenado como los demás."""
    hooks = repo.raiz / ".git" / "hooks"
    hooks.mkdir(parents=True, exist_ok=True)
    (hooks / "post-merge").write_text("#!/bin/sh\ntouch .git/previo-post-merge\n", newline="\n")
    (hooks / "post-merge").chmod(0o755)
    init(repo)
    assert (hooks / "post-merge.local").exists()
    repo.escribir("README.md", "proyecto\n")
    repo.preparar("README.md")
    assert commit(repo).returncode == 0
    agregar_remoto(repo, tmp_path)
    dos_ramas(repo)
    r = correr(repo, "git", "merge", "--no-edit", "rama")
    assert r.returncode == 0, r.stderr
    assert len(repo.git("rev-parse", "HEAD^@").split()) == 2
    assert (repo.raiz / ".git" / "previo-post-merge").exists()
    assert "no aprobado" not in r.stderr
    assert sin_aprobar(repo) == []
    assert any(e["evento"] == "aprobado" and e.get("hook") == "post-merge"
               for e in eventos(repo))
    r = push_sin_binarios(repo, tmp_path)
    assert r.returncode == 0, r.stderr


def test_git_am_de_un_parche_limpio_queda_aprobado(repo, tmp_path):
    """Quinta revisión adversarial (bajo 5): `git am` no corre el pre-commit ni el post-commit, y
    el paso quedaba sin aprobar. Lo analiza el post-applypatch, que corre después del hook previo
    del proyecto, encadenado como los demás."""
    hooks = repo.raiz / ".git" / "hooks"
    hooks.mkdir(parents=True, exist_ok=True)
    (hooks / "post-applypatch").write_text("#!/bin/sh\ntouch .git/previo-post-applypatch\n",
                                           newline="\n")
    (hooks / "post-applypatch").chmod(0o755)
    init(repo)
    assert (hooks / "post-applypatch.local").exists()
    repo.escribir("README.md", "proyecto\n")
    repo.preparar("README.md")
    assert commit(repo).returncode == 0
    agregar_remoto(repo, tmp_path)
    de_rama = dos_ramas(repo)
    r = correr(repo, "git", "am", "-q", str(parche(repo, de_rama, tmp_path / "limpio.mbox")))
    assert r.returncode == 0, r.stderr
    assert repo.git("show", "HEAD:a.py") == SEGURO
    assert (repo.raiz / ".git" / "previo-post-applypatch").exists()
    assert "no aprobado" not in r.stderr
    assert sin_aprobar(repo) == []
    assert any(e["evento"] == "aprobado" and e.get("hook") == "post-applypatch"
               for e in eventos(repo))
    r = push_sin_binarios(repo, tmp_path)
    assert r.returncode == 0, r.stderr


def test_git_am_de_un_parche_con_un_hallazgo_queda_sin_aprobar(con_remoto, tmp_path):
    con_remoto.git("checkout", "-q", "-b", "rama")
    con_remoto.escribir("app.py", VULNERABLE)
    con_remoto.preparar("app.py")
    assert commit(con_remoto, "--no-verify").returncode == 0
    archivo = parche(con_remoto, "HEAD", tmp_path / "vulnerable.mbox")
    # main avanza: el commit de `git am` tiene otro padre que el de la rama.
    con_remoto.git("checkout", "-q", "main")
    con_remoto.escribir("b.txt", "b\n")
    con_remoto.preparar("b.txt")
    assert commit(con_remoto).returncode == 0
    r = correr(con_remoto, "git", "am", "-q", str(archivo))
    assert r.returncode == 0, r.stderr
    assert con_remoto.git("show", "HEAD:app.py") == VULNERABLE
    assert "no aprobado" in r.stderr
    assert "basalto.python.sql-armado" in r.stderr
    assert any(e["evento"] == "commit-no-aprobado" and e.get("hook") == "post-applypatch"
               and e["commit"] == head(con_remoto) for e in eventos(con_remoto))
    r = push(con_remoto)
    assert r.returncode != 0
    assert "basalto.python.sql-armado" in r.stderr


def test_un_pull_con_fast_forward_no_analiza_lo_que_ya_esta_en_el_remoto(con_remoto, tmp_path):
    """Como el pre-push, el post-merge no revisa commits que ya están en las refs remotas."""
    otro = tmp_path / "otro"
    subprocess.run(["git", "clone", "-q", "-b", "main", "-c", "core.autocrlf=false",
                    str(tmp_path / "remoto.git"), str(otro)], check=True)
    (otro / "app.py").write_text(VULNERABLE, encoding="utf-8", newline="\n")
    identidad = ["-c", "user.email=otra@example.com", "-c", "user.name=Otra"]
    for orden in (["add", "app.py"], [*identidad, "commit", "-q", "-m", "ajeno"],
                  ["push", "-q", "origin", "main"]):
        subprocess.run(["git", *orden], cwd=otro, check=True)
    r = correr(con_remoto, "git", "pull", "-q", "--ff-only", "origin", "main")
    assert r.returncode == 0, r.stderr
    assert con_remoto.git("show", "HEAD:app.py") == VULNERABLE
    assert sin_aprobar(con_remoto) == []
    assert not any(e.get("hook") == "post-merge" for e in eventos(con_remoto))


def test_revert_que_reintroduce_un_hallazgo_queda_sin_aprobar(repo, tmp_path):
    """Como en la preparación de G3: semilla con un hallazgo previo, init y commit de adopción.
    El revert del arreglo trae de vuelta el hallazgo frente a su padre: queda sin aprobar y el push
    se bloquea, igual que un commit normal con el mismo cambio."""
    repo.escribir("app.py", VULNERABLE)
    repo.preparar("app.py")
    repo.commit("semilla")
    agregar_remoto(repo, tmp_path)
    init(repo)
    repo.preparar(".basalto")
    assert commit(repo).returncode == 0
    repo.escribir("app.py", SEGURO)
    repo.preparar("app.py")
    assert commit(repo).returncode == 0
    r = revert(repo, "HEAD")
    assert r.returncode == 0, r.stderr
    assert "no aprobado" in r.stderr
    assert "basalto.python.sql-armado" in r.stderr
    assert sin_aprobar(repo) == [head(repo)]
    r = push(repo)
    assert r.returncode != 0
    assert "basalto.python.sql-armado" in r.stderr


def test_la_historia_previa_a_basalto_no_bloquea_el_primer_push(repo, tmp_path):
    """Quinta revisión adversarial (medio 3): con una semilla con un hallazgo, commiteada antes de
    basalto, el primer push a un remoto nuevo se bloqueaba por la semilla (ADR-0008, punto 4). Lo
    que alcanza el commit que era HEAD al correr init es historia previa: el pre-push no lo
    revisa. Lo que viene después, sí."""
    repo.escribir("app.py", VULNERABLE)
    repo.preparar("app.py")
    semilla = repo.commit("semilla")
    init(repo)
    repo.preparar(".basalto")
    assert commit(repo).returncode == 0
    repo.escribir("NOTAS.md", "notas\n")
    repo.preparar("NOTAS.md")
    assert commit(repo).returncode == 0
    remoto = tmp_path / "remoto.git"
    subprocess.run(["git", "init", "-q", "--bare", str(remoto)], check=True)
    repo.git("remote", "add", "origin", str(remoto))
    # Sin binarios: el pre-push fallaría cerrado si tuviera que analizar la semilla.
    r = push_sin_binarios(repo, tmp_path)
    assert r.returncode == 0, r.stderr
    assert historia_previa(repo) == semilla
    repo.escribir("otro.py", VULNERABLE)
    repo.preparar("otro.py")
    assert commit(repo, "--no-verify").returncode == 0
    r = push(repo)
    assert r.returncode != 0
    assert "basalto.python.sql-armado" in r.stderr


def test_un_init_posterior_no_mueve_la_historia_previa(con_remoto):
    """init corrió sin commits, así que no hay historia previa. Un init posterior no toma como
    historia previa el HEAD de ese momento, ni siquiera sin la anotación (basalto instalado por una
    versión anterior): el commit con --no-verify sigue bloqueando el push."""
    con_remoto.escribir("app.py", VULNERABLE)
    con_remoto.preparar("app.py")
    assert commit(con_remoto, "--no-verify").returncode == 0
    assert historia_previa(con_remoto) == ""
    init(con_remoto)
    assert historia_previa(con_remoto) == ""
    r = push(con_remoto)
    assert r.returncode != 0
    assert "basalto.python.sql-armado" in r.stderr
    (con_remoto.raiz / ".git" / "basalto" / "historia-previa").unlink()
    init(con_remoto)
    assert historia_previa(con_remoto) == ""
    r = push(con_remoto)
    assert r.returncode != 0
    assert "basalto.python.sql-armado" in r.stderr


def test_revert_hacia_un_arbol_que_no_paso_por_el_gate_queda_sin_aprobar(con_basalto):
    con_basalto.escribir("app.py", VULNERABLE)
    con_basalto.preparar("app.py")
    assert commit(con_basalto, "--no-verify").returncode == 0
    con_basalto.escribir("app.py", SEGURO)
    con_basalto.preparar("app.py")
    assert commit(con_basalto).returncode == 0
    r = revert(con_basalto, "HEAD")
    assert r.returncode == 0, r.stderr
    assert "no aprobado" in r.stderr
    assert head(con_basalto) in sin_aprobar(con_basalto)


# Lo analizado es lo que guarda el commit (tercera revisión adversarial, medios 1 y 2 y bajo 1).


def test_un_git_replace_del_blob_no_engana_al_gate(con_basalto):
    con_basalto.escribir("app.py", VULNERABLE)
    con_basalto.preparar("app.py")
    real = con_basalto.git("rev-parse", ":app.py").strip()
    con_basalto.git("replace", real, blob(con_basalto, SEGURO))
    r = commit(con_basalto)
    assert r.returncode != 0
    assert "basalto.python.sql-armado" in r.stderr


def test_git_replace_ref_base_durante_el_commit_no_engana_al_gate(con_basalto):
    con_basalto.escribir("app.py", VULNERABLE)
    con_basalto.preparar("app.py")
    real = con_basalto.git("rev-parse", ":app.py").strip()
    con_basalto.git("update-ref", f"refs/ocultas/{real}", blob(con_basalto, SEGURO))
    r = commit(con_basalto, entorno={**os.environ, "GIT_REPLACE_REF_BASE": "refs/ocultas/"})
    assert r.returncode != 0
    assert "basalto.python.sql-armado" in r.stderr


# En git 2.39, el de la imagen de trabajo, core.useReplaceRefs=true manda sobre
# --no-replace-objects (cuarta revisión adversarial, medio 2). El git del anfitrión es más nuevo y
# estas dos pasan igual sin la corrección: la prueba con git 2.39 está en test_git_239.py.


def test_git_replace_con_use_replace_refs_en_la_configuracion_no_engana_al_gate(con_basalto):
    con_basalto.escribir("app.py", VULNERABLE)
    con_basalto.preparar("app.py")
    real = con_basalto.git("rev-parse", ":app.py").strip()
    con_basalto.git("replace", real, blob(con_basalto, SEGURO))
    con_basalto.git("config", "core.useReplaceRefs", "true")
    r = commit(con_basalto)
    assert r.returncode != 0
    assert "basalto.python.sql-armado" in r.stderr


def test_git_replace_ref_base_con_use_replace_refs_en_el_commit_no_engana_al_gate(con_basalto):
    con_basalto.escribir("app.py", VULNERABLE)
    con_basalto.preparar("app.py")
    real = con_basalto.git("rev-parse", ":app.py").strip()
    con_basalto.git("update-ref", f"refs/ocultas/{real}", blob(con_basalto, SEGURO))
    r = correr(con_basalto, "git", "-c", "core.useReplaceRefs=true", "commit", "-q", "-m", "c",
               entorno={**os.environ, "GIT_REPLACE_REF_BASE": "refs/ocultas/"})
    assert r.returncode != 0
    assert "basalto.python.sql-armado" in r.stderr


def test_un_git_replace_del_commit_no_engana_al_pre_push(con_remoto):
    con_remoto.escribir("app.py", SEGURO)
    con_remoto.preparar("app.py")
    assert commit(con_remoto).returncode == 0
    aprobado = head(con_remoto)
    con_remoto.escribir("app.py", VULNERABLE)
    con_remoto.preparar("app.py")
    assert commit(con_remoto, "--no-verify").returncode == 0
    con_remoto.git("replace", head(con_remoto), aprobado)
    r = push(con_remoto)
    assert r.returncode != 0
    assert "basalto.python.sql-armado" in r.stderr


@pytest.mark.parametrize("ocultar", [None, "diff.ignoreSubmodules", ".gitmodules"])
def test_un_gitlink_a_un_blob_del_repositorio_bloquea_el_commit(con_basalto, ocultar):
    """Quinta revisión adversarial (bajo 6): con `git -c diff.ignoreSubmodules=all commit`, el
    `git diff` del gate callaba el gitlink y el commit pasaba. Un `ignore = all` en .gitmodules lo
    calla también en el plumbing."""
    vulnerable = blob(con_basalto, VULNERABLE)
    con_basalto.git("update-index", "--add", "--cacheinfo", f"160000,{vulnerable},code/app.py")
    opciones = []
    if ocultar == "diff.ignoreSubmodules":
        opciones = ["-c", "diff.ignoreSubmodules=all"]
    elif ocultar == ".gitmodules":
        con_basalto.escribir(".gitmodules", '[submodule "x"]\n\tpath = code/app.py\n'
                                            "\turl = ./x\n\tignore = all\n")
        con_basalto.preparar(".gitmodules")
    r = correr(con_basalto, "git", *opciones, "commit", "-q", "-m", "gitlink")
    assert r.returncode != 0
    assert "160000" in r.stderr


# Sin injertos ni grafo de commits (quinta revisión adversarial, medio 1): los padres se leen del
# objeto y rev-list recorre la historia guardada.


def injerto_que_oculta_el_padre(repo) -> str:
    """Línea de injerto con la que HEAD pasa a ser su propio primer padre: su paso queda del árbol
    a sí mismo, que se da por aprobado."""
    x = head(repo)
    return f"{x} {x} {repo.git('rev-parse', 'HEAD^').strip()}\n"


@pytest.mark.parametrize("via", ["info/grafts", "GIT_GRAFT_FILE"])
def test_un_injerto_no_deja_salir_un_commit_no_verify(con_remoto, tmp_path, via):
    """GIT_GRAFT_FILE en el entorno del push no escribe nada en .git: proteger .git/info no lo
    cierra."""
    con_remoto.escribir("app.py", VULNERABLE)
    con_remoto.preparar("app.py")
    assert commit(con_remoto, "--no-verify").returncode == 0
    linea = injerto_que_oculta_el_padre(con_remoto)
    entorno = None
    if via == "info/grafts":
        info = con_remoto.raiz / ".git" / "info"
        info.mkdir(exist_ok=True)
        (info / "grafts").write_text(linea, newline="\n")
    else:
        (tmp_path / "injerto").write_text(linea, newline="\n")
        entorno = {**os.environ, "GIT_GRAFT_FILE": str(tmp_path / "injerto")}
    # El injerto engaña a git: HEAD^ es HEAD.
    engano = correr(con_remoto, "git", "rev-parse", "HEAD^", entorno=entorno)
    assert engano.stdout.strip() == head(con_remoto)
    r = correr(con_remoto, "git", "push", "origin", "main", entorno=entorno)
    assert r.returncode != 0
    assert "basalto.python.sql-armado" in r.stderr


def padre_falso_en_el_grafo(repo, commit: str, padre: str) -> None:
    """Escribe el commit-graph y cambia en él el primer padre de `commit` por `padre`. git no
    verifica la suma del archivo al leerlo. Formato: Documentation/gitformat-commit-graph."""
    repo.git("commit-graph", "write", "--reachable")
    grafo = repo.raiz / ".git" / "objects" / "info" / "commit-graph"
    datos = bytearray(grafo.read_bytes())
    trozos = {bytes(datos[8 + 12 * i:12 + 12 * i]):
              int.from_bytes(datos[12 + 12 * i:20 + 12 * i], "big") for i in range(datos[6] + 1)}
    n = int.from_bytes(datos[trozos[b"OIDF"] + 255 * 4:trozos[b"OIDF"] + 256 * 4], "big")
    oids = [datos[trozos[b"OIDL"] + 20 * i:trozos[b"OIDL"] + 20 * (i + 1)].hex()
            for i in range(n)]
    # Cada entrada de CDAT: árbol (20 bytes), posición del primer padre (4), del segundo (4) y
    # generación con fecha (8).
    pos = trozos[b"CDAT"] + 36 * oids.index(commit) + 20
    datos[pos:pos + 4] = oids.index(padre).to_bytes(4, "big")
    grafo.chmod(0o644)
    grafo.write_bytes(bytes(datos))


def test_un_commit_graph_escrito_a_mano_no_saca_commits_del_pre_push(con_remoto):
    """Con el grafo, el commit limpio parece hijo del commit que ya está en el remoto, y rev-list
    deja fuera al commit con --no-verify que hay entre los dos."""
    en_el_remoto = head(con_remoto)
    con_remoto.escribir("app.py", VULNERABLE)
    con_remoto.preparar("app.py")
    assert commit(con_remoto, "--no-verify").returncode == 0
    con_remoto.escribir("NOTAS.md", "notas\n")
    con_remoto.preparar("NOTAS.md")
    assert commit(con_remoto).returncode == 0
    limpio = head(con_remoto)
    padre_falso_en_el_grafo(con_remoto, limpio, en_el_remoto)
    assert con_remoto.git("rev-list", "main", "--not", "--remotes").split() == [limpio]
    r = push(con_remoto)
    assert r.returncode != 0
    assert "basalto.python.sql-armado" in r.stderr


def test_un_cambio_del_indice_mientras_corre_el_gate_lo_detecta_el_post_commit(con_remoto,
                                                                             tmp_path):
    """El pre-commit escribe el árbol antes de analizar y aprueba ese árbol. Si el índice cambia
    mientras corre el gate, git guarda el índice nuevo: el post-commit analiza ese paso."""
    temporal = tmp_path / "tmp-gate"
    temporal.mkdir()
    entorno = {**os.environ, "TMP": str(temporal), "TEMP": str(temporal),
               "TMPDIR": str(temporal)}
    con_remoto.escribir("app.py", SEGURO)
    con_remoto.preparar("app.py")
    cambio: dict = {}

    def cambiar_mientras_analiza():
        # El gate crea su directorio basalto-* después de escribir el árbol del índice.
        limite = time.monotonic() + 120
        while not any(temporal.glob("basalto-*")) and time.monotonic() < limite:
            time.sleep(0.01)
        con_remoto.escribir("app.py", VULNERABLE)
        cambio["add"] = correr(con_remoto, "git", "add", "app.py")

    hilo = threading.Thread(target=cambiar_mientras_analiza)
    hilo.start()
    r = commit(con_remoto, entorno=entorno)
    hilo.join()
    assert cambio["add"].returncode == 0, cambio["add"].stderr
    assert r.returncode == 0, r.stderr
    # Hubo carrera: el commit lleva la versión vulnerable, que el pre-commit no analizó.
    assert con_remoto.git("show", "HEAD:app.py") == VULNERABLE
    assert "no aprobado" in r.stderr
    assert "basalto.python.sql-armado" in r.stderr
    assert sin_aprobar(con_remoto) == [head(con_remoto)]
    r = push(con_remoto)
    assert r.returncode != 0
    assert "basalto.python.sql-armado" in r.stderr


def test_un_basalto_falso_en_el_path_no_reemplaza_al_gate(con_basalto, tmp_path: Path):
    falso = tmp_path / "falso"
    falso.mkdir()
    for nombre in ("basalto", "basalto.cmd"):
        (falso / nombre).write_text("#!/bin/sh\nexit 0\n", newline="\n")
        (falso / nombre).chmod(0o755)
    entorno = {**os.environ, "PATH": f"{falso}{os.pathsep}{os.environ['PATH']}"}
    con_basalto.escribir("app.py", VULNERABLE)
    con_basalto.preparar("app.py")
    r = commit(con_basalto, entorno=entorno)
    assert r.returncode != 0
    assert "basalto.python.sql-armado" in r.stderr


def test_check_bloquea_si_falta_una_regla_deny_instalada(repo):
    init(repo, "claude")
    settings = repo.raiz / ".claude" / "settings.json"
    datos = json.loads(settings.read_text(encoding="utf-8"))
    datos["permissions"]["deny"].remove("Bash(git * --no-verify*)")
    settings.write_text(json.dumps(datos), encoding="utf-8")
    repo.escribir("app.py", SEGURO)
    repo.preparar("app.py")
    r = commit(repo)
    assert r.returncode != 0
    assert "Bash(git * --no-verify*)" in r.stderr
    assert any(e["evento"] == "proteccion-incompleta" for e in eventos(repo))


@pytest.mark.parametrize("hook", ["pre-push", "post-merge", "post-applypatch"])
def test_check_bloquea_si_falta_un_hook_de_git(con_basalto, hook):
    (con_basalto.raiz / ".git" / "hooks" / hook).unlink()
    con_basalto.escribir("app.py", SEGURO)
    con_basalto.preparar("app.py")
    r = commit(con_basalto)
    assert r.returncode != 0
    assert f"hook de git {hook}" in r.stderr


def test_hook_previo_queda_encadenado_y_puede_bloquear(repo):
    hooks = repo.raiz / ".git" / "hooks"
    hooks.mkdir(parents=True, exist_ok=True)
    previo = hooks / "pre-commit"
    previo.write_text("#!/bin/sh\necho previo >&2\nexit 1\n", newline="\n")
    previo.chmod(0o755)
    init(repo)
    assert (hooks / "pre-commit.local").exists()
    repo.escribir("app.py", SEGURO)
    repo.preparar("app.py")
    r = commit(repo)
    assert r.returncode != 0
    assert "previo" in r.stderr


def test_uninstall_restaura_el_hook_previo(repo):
    hooks = repo.raiz / ".git" / "hooks"
    hooks.mkdir(parents=True, exist_ok=True)
    (hooks / "pre-commit").write_text("#!/bin/sh\nexit 0\n", newline="\n")
    (hooks / "post-merge").write_text("#!/bin/sh\nexit 0\n", newline="\n")
    (hooks / "post-applypatch").write_text("#!/bin/sh\nexit 0\n", newline="\n")
    init(repo)
    r = runner.invoke(app, ["uninstall", "--carpeta", str(repo.raiz)])
    assert r.exit_code == 0, r.output
    assert (hooks / "pre-commit").read_text() == "#!/bin/sh\nexit 0\n"
    assert (hooks / "post-merge").read_text() == "#!/bin/sh\nexit 0\n"
    assert (hooks / "post-applypatch").read_text() == "#!/bin/sh\nexit 0\n"
    assert not (hooks / "post-commit").exists()
    assert not (hooks / "pre-push").exists()
    assert not (repo.raiz / ".basalto" / "instalacion.json").exists()


def test_uninstall_no_activa_un_local_que_basalto_no_encadeno(con_basalto):
    """ADR-0019, punto 5: un `<hook>.local` que puso otro queda como está y se avisa."""
    hooks = con_basalto.raiz / ".git" / "hooks"
    (hooks / "pre-push.local").write_text("#!/bin/sh\nexit 0\n", newline="\n")
    r = runner.invoke(app, ["uninstall", "--carpeta", str(con_basalto.raiz)])
    assert r.exit_code == 0, r.output
    assert not (hooks / "pre-push").exists()
    assert (hooks / "pre-push.local").exists()
    assert "pre-push.local" in r.output


def test_uninstall_borra_el_estado_local_menos_el_log(con_basalto):
    """ADR-0019, punto 5: un init posterior toma como historia previa el HEAD de ese momento."""
    carpeta = con_basalto.raiz / ".git" / "basalto"
    assert (carpeta / "historia-previa").exists() and (carpeta / "aprobados").exists()
    r = runner.invoke(app, ["uninstall", "--carpeta", str(con_basalto.raiz)])
    assert r.exit_code == 0, r.output
    assert sorted(p.name for p in carpeta.iterdir()) == ["eventos.jsonl"]
    assert eventos(con_basalto)[-1]["evento"] == "uninstall"
    con_basalto.escribir("app.py", VULNERABLE)
    con_basalto.preparar("app.py")
    assert commit(con_basalto).returncode == 0  # sin basalto
    init(con_basalto)
    assert historia_previa(con_basalto) == head(con_basalto)


def test_un_pull_con_merge_no_marca_lo_que_trajo_el_remoto(con_remoto, tmp_path):
    """ADR-0019, punto 1: el hallazgo que otro ya empujó no es nuevo frente al padre que lo
    trae, y el push no se bloquea por él."""
    otro = tmp_path / "otro"
    subprocess.run(["git", "clone", "-q", "-b", "main", "-c", "core.autocrlf=false",
                    str(tmp_path / "remoto.git"), str(otro)], check=True)
    (otro / "app.py").write_text(VULNERABLE, encoding="utf-8", newline="\n")
    identidad = ["-c", "user.email=otra@example.com", "-c", "user.name=Otra"]
    for orden in (["add", "app.py"], [*identidad, "commit", "-q", "-m", "ajeno"],
                  ["push", "-q", "origin", "main"]):
        subprocess.run(["git", *orden], cwd=otro, check=True)
    con_remoto.escribir("b.txt", "b\n")
    con_remoto.preparar("b.txt")
    assert commit(con_remoto).returncode == 0
    r = correr(con_remoto, "git", "pull", "-q", "--no-rebase", "--no-edit", "origin", "main")
    assert r.returncode == 0, r.stderr
    assert len(con_remoto.git("rev-parse", "HEAD^@").split()) == 2
    assert "no aprobado" not in r.stderr
    assert sin_aprobar(con_remoto) == []
    r = push_sin_binarios(con_remoto, tmp_path)
    assert r.returncode == 0, r.stderr


def test_un_merge_con_un_hallazgo_propio_queda_sin_aprobar(con_basalto):
    """ADR-0019, punto 1: lo que no está en ningún padre es nuevo frente a todos."""
    dos_ramas(con_basalto)
    r = correr(con_basalto, "git", "merge", "--no-commit", "--no-ff", "rama")
    assert r.returncode == 0, r.stderr
    con_basalto.escribir("c.py", VULNERABLE)
    con_basalto.preparar("c.py")
    r = commit(con_basalto, "--no-verify")
    assert r.returncode == 0, r.stderr
    assert len(con_basalto.git("rev-parse", "HEAD^@").split()) == 2
    assert "no aprobado" in r.stderr and "c.py" in r.stderr
    assert sin_aprobar(con_basalto) == [head(con_basalto)]


def test_un_merge_con_conflictos_no_bloquea_lo_que_trajo_el_remoto(con_remoto, tmp_path):
    """ADR-0019, punto 1: el pre-commit de un merge toma los otros padres de MERGE_HEAD."""
    otro = tmp_path / "otro"
    subprocess.run(["git", "clone", "-q", "-b", "main", "-c", "core.autocrlf=false",
                    str(tmp_path / "remoto.git"), str(otro)], check=True)
    (otro / "app.py").write_text(VULNERABLE, encoding="utf-8", newline="\n")
    (otro / "README.md").write_text("del otro\n", encoding="utf-8", newline="\n")
    identidad = ["-c", "user.email=otra@example.com", "-c", "user.name=Otra"]
    for orden in (["add", "app.py", "README.md"], [*identidad, "commit", "-q", "-m", "ajeno"],
                  ["push", "-q", "origin", "main"]):
        subprocess.run(["git", *orden], cwd=otro, check=True)
    con_remoto.escribir("README.md", "propio\n")
    con_remoto.preparar("README.md")
    assert commit(con_remoto).returncode == 0
    r = correr(con_remoto, "git", "pull", "-q", "--no-rebase", "--no-edit", "origin", "main")
    assert r.returncode != 0  # conflicto en README.md
    con_remoto.escribir("README.md", "de los dos\n")
    con_remoto.preparar("README.md")
    r = correr(con_remoto, "git", "commit", "-q", "--no-edit")
    assert r.returncode == 0, r.stderr
    assert len(con_remoto.git("rev-parse", "HEAD^@").split()) == 2
    assert sin_aprobar(con_remoto) == []
    # Aprobado por su sha y no por el par de árboles, que el merge aprobó gracias a otro padre.
    assert estado.commit_aprobado(con_remoto.raiz, head(con_remoto))
    assert not paso_aprobado(con_remoto, head(con_remoto))


def test_aplanar_un_merge_no_reusa_su_aprobacion(con_remoto, tmp_path):
    """ADR-0019, punto 1 (revisión con Codex del CE): el merge quita el hallazgo que trae el otro
    padre, pero `cherry-pick -m 1` hace un commit con el mismo par de árboles y un solo padre."""
    otro = tmp_path / "otro"
    subprocess.run(["git", "clone", "-q", "-b", "main", "-c", "core.autocrlf=false",
                    str(tmp_path / "remoto.git"), str(otro)], check=True)
    (otro / "app.py").write_text(VULNERABLE, encoding="utf-8", newline="\n")
    identidad = ["-c", "user.email=otra@example.com", "-c", "user.name=Otra"]
    for orden in (["add", "app.py"], [*identidad, "commit", "-q", "-m", "ajeno"],
                  ["push", "-q", "origin", "main"]):
        subprocess.run(["git", *orden], cwd=otro, check=True)
    con_remoto.escribir("b.txt", "b\n")
    con_remoto.preparar("b.txt")
    assert commit(con_remoto).returncode == 0
    antes = head(con_remoto)
    r = correr(con_remoto, "git", "pull", "-q", "--no-rebase", "--no-edit", "origin", "main")
    assert r.returncode == 0, r.stderr
    merge = head(con_remoto)
    assert sin_aprobar(con_remoto) == []
    con_remoto.git("checkout", "-q", "-b", "aplanada", antes)
    r = correr(con_remoto, "git", "cherry-pick", "-m", "1", merge)
    assert r.returncode == 0, r.stderr
    aplanada = head(con_remoto)
    assert len(con_remoto.git("rev-parse", "HEAD^@").split()) == 1
    assert sin_aprobar(con_remoto) == [aplanada]
    assert "no aprobado" in r.stderr and "app.py" in r.stderr
