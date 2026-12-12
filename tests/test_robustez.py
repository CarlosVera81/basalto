"""Lo que el gate analiza es lo commiteado y, si no puede analizarlo todo, falla cerrado
(ronda 1 de revisión con Codex; ADR-0007, puntos 2 y 4). No necesita los binarios del gate."""

import json
import subprocess
from types import SimpleNamespace

import pytest

from basalto import agentes, binarios, gate
from basalto import git as g

VULNERABLE = "eval(input())\n"


def test_exportar_ignora_export_ignore_de_gitattributes(repo, tmp_path):
    repo.escribir(".gitattributes", "app.py export-ignore\n")
    repo.escribir("app.py", VULNERABLE)
    repo.preparar(".gitattributes", "app.py")
    commit = repo.commit()
    g.exportar(repo.raiz, commit, ["app.py"], tmp_path / "out")
    assert (tmp_path / "out" / "app.py").read_text(encoding="utf-8") == VULNERABLE


def test_exportar_del_indice_ignora_los_filtros_smudge(repo, tmp_path):
    repo.git("config", "filter.inocuo.smudge", "cat >/dev/null; echo x = 1")
    repo.escribir(".gitattributes", "*.py filter=inocuo\n")
    repo.escribir("app.py", VULNERABLE)
    repo.preparar(".gitattributes", "app.py")
    g.exportar(repo.raiz, None, ["app.py"], tmp_path / "out")
    assert (tmp_path / "out" / "app.py").read_text(encoding="utf-8") == VULNERABLE


def test_exportar_conserva_rutas_con_espacios_y_acentos(repo, tmp_path):
    repo.escribir("módulo con espacio/añadir.py", VULNERABLE)
    repo.preparar("módulo con espacio/añadir.py")
    commit = repo.commit()
    rutas = g.cambios(repo.raiz, g.ARBOL_VACIO, commit)
    assert rutas == ["módulo con espacio/añadir.py"]
    g.exportar(repo.raiz, commit, rutas, tmp_path / "out")
    assert (tmp_path / "out" / rutas[0]).read_text(encoding="utf-8") == VULNERABLE


def test_rutas_que_chocan_en_el_sistema_de_archivos_fallan_cerrado(repo, tmp_path):
    """Ronda 2 de Codex: en Windows o macOS, APP.py y app.py son el mismo archivo."""
    repo.escribir("app.py", "x = 1\n")
    repo.preparar("app.py")
    blob = repo.git("hash-object", "-w", "app.py").strip()
    repo.git("update-index", "--add", "--cacheinfo", f"100644,{blob},APP.py")
    (tmp_path / "Prueba").write_text("")
    distingue_mayusculas = not (tmp_path / "prueba").exists()
    if distingue_mayusculas:
        g.exportar(repo.raiz, None, ["APP.py", "app.py"], tmp_path / "out")
        assert sorted(p.name for p in (tmp_path / "out").iterdir()) == ["APP.py", "app.py"]
    else:
        with pytest.raises(g.ErrorGit, match="choca"):
            g.exportar(repo.raiz, None, ["APP.py", "app.py"], tmp_path / "out")


def _blob(repo, texto: str) -> str:
    r = subprocess.run(["git", "hash-object", "-w", "--stdin"], cwd=repo.raiz,
                       input=texto.encode(), capture_output=True, check=True)
    return r.stdout.decode().strip()


def test_exportar_lee_el_objeto_real_aunque_haya_un_reemplazo(repo, tmp_path):
    """Tercera revisión adversarial: con `git replace`, el gate leía el blob reemplazante y el
    commit guardaba el original."""
    repo.escribir("app.py", VULNERABLE)
    repo.preparar("app.py")
    commit = repo.commit()
    original = repo.git("rev-parse", "HEAD:app.py").strip()
    repo.git("replace", original, _blob(repo, "x = 1\n"))
    assert repo.git("show", "HEAD:app.py") == "x = 1\n"  # git sin la opción ve el reemplazo
    g.exportar(repo.raiz, commit, ["app.py"], tmp_path / "out")
    assert (tmp_path / "out" / "app.py").read_text(encoding="utf-8") == VULNERABLE


def test_exportar_ignora_los_reemplazos_de_git_replace_ref_base(repo, tmp_path, monkeypatch):
    repo.escribir("app.py", VULNERABLE)
    repo.preparar("app.py")
    original = repo.git("rev-parse", ":app.py").strip()
    repo.git("update-ref", f"refs/ocultas/{original}", _blob(repo, "x = 1\n"))
    monkeypatch.setenv("GIT_REPLACE_REF_BASE", "refs/ocultas/")
    g.exportar(repo.raiz, None, ["app.py"], tmp_path / "out")
    assert (tmp_path / "out" / "app.py").read_text(encoding="utf-8") == VULNERABLE


def test_un_gitlink_a_un_objeto_del_repositorio_hace_fallar_el_gate(repo):
    """Tercera revisión adversarial: una entrada de modo 160000 que apunta a un blob propio
    pasaba como submódulo, y su contenido entraba sin analizar."""
    blob = _blob(repo, VULNERABLE)
    repo.git("update-index", "--add", "--cacheinfo", f"160000,{blob},code/app.py")
    with pytest.raises(g.ErrorGit, match="160000"):
        gate.revisar(repo.raiz, None, None)


@pytest.mark.parametrize("ocultar", ["diff.ignoreSubmodules", "submodule.x.ignore",
                                     ".gitmodules"])
def test_la_configuracion_de_submodulos_no_oculta_un_gitlink(repo, ocultar):
    """Quinta revisión adversarial (bajo 6): `git diff` es porcelana y con diff.ignoreSubmodules=all
    no listaba el gitlink, así que el gate no fallaba cerrado. El `ignore = all` de un submódulo,
    en la configuración o en .gitmodules, lo oculta también en diff-tree y diff-index."""
    blob = _blob(repo, VULNERABLE)
    repo.git("update-index", "--add", "--cacheinfo", f"160000,{blob},code/app.py")
    repo.escribir(".gitmodules", '[submodule "x"]\n\tpath = code/app.py\n\turl = ./x\n'
                  + ("\tignore = all\n" if ocultar == ".gitmodules" else ""))
    repo.preparar(".gitmodules")
    if ocultar != ".gitmodules":
        repo.git("config", ocultar, "all")
    arbol = repo.git("write-tree").strip()
    assert "code/app.py" in g.cambios(repo.raiz, g.ARBOL_VACIO, None)
    assert "code/app.py" in g.cambios(repo.raiz, g.ARBOL_VACIO, arbol)
    with pytest.raises(g.ErrorGit, match="160000"):
        gate.revisar(repo.raiz, None, None)


def test_cambios_lista_desde_la_raiz_con_diff_relative(repo):
    """Quinta revisión adversarial (bajo 7): con diff.relative=true, `git diff` desde una carpeta
    listaba solo los archivos de esa carpeta."""
    repo.escribir("sub/a.txt", "a\n")
    repo.escribir("app.py", VULNERABLE)
    repo.preparar("sub/a.txt", "app.py")
    commit = repo.commit()
    repo.git("config", "diff.relative", "true")
    sub = repo.raiz / "sub"
    assert sorted(g.cambios(sub, g.ARBOL_VACIO, commit)) == ["app.py", "sub/a.txt"]
    assert sorted(g.cambios(sub, g.ARBOL_VACIO, None)) == ["app.py", "sub/a.txt"]


def _tres_commits(repo) -> list[str]:
    commits = []
    for i in range(3):
        repo.escribir("f.txt", f"{i}\n")
        repo.preparar("f.txt")
        commits.append(repo.commit(str(i)))
    return commits


@pytest.mark.parametrize("via", ["info/grafts", "GIT_GRAFT_FILE"])
def test_el_padre_se_lee_del_objeto_aunque_haya_injertos(repo, tmp_path, monkeypatch, via):
    """Quinta revisión adversarial (medio 1): `rev-parse X^` aplica los injertos, y con uno en que
    X es su propio padre, el paso de X quedaba del árbol a sí mismo."""
    primero, segundo, tercero = _tres_commits(repo)
    linea = f"{tercero} {tercero} {segundo}\n"
    if via == "info/grafts":
        (repo.raiz / ".git" / "info").mkdir(exist_ok=True)
        (repo.raiz / ".git" / "info" / "grafts").write_text(linea, newline="\n")
    else:
        (tmp_path / "injerto").write_text(linea, newline="\n")
        monkeypatch.setenv("GIT_GRAFT_FILE", str(tmp_path / "injerto"))
    assert repo.git("rev-parse", f"{tercero}^").strip() == tercero  # el injerto engaña a git
    assert g.arbol_del_padre(repo.raiz, tercero) == g.arbol(repo.raiz, segundo)
    assert g.arbol_del_padre(repo.raiz, primero) == g.ARBOL_VACIO
    assert g.padres(repo.raiz, tercero) == [segundo]


def test_un_submodulo_real_sigue_sin_analizarse(repo):
    """Un submódulo apunta a un commit de otro repositorio, que no está en este."""
    repo.git("update-index", "--add", "--cacheinfo", f"160000,{'1' * 40},lib/externa")
    resultado = gate.revisar(repo.raiz, None, None)
    assert resultado.nuevos == []
    assert resultado.archivos == 1


def test_un_gitlink_interno_en_la_base_no_bloquea_quitarlo(repo):
    """En el lado base, el gitlink se omite como cualquier submódulo: quitarlo no falla."""
    blob = _blob(repo, VULNERABLE)
    repo.git("update-index", "--add", "--cacheinfo", f"160000,{blob},code/app.py")
    repo.commit("gitlink", "--no-verify")
    repo.git("rm", "-q", "--cached", "code/app.py")
    assert gate.revisar(repo.raiz, "HEAD", None).nuevos == []


@pytest.mark.parametrize("shebang", ["#!/usr/bin/env python3", "#!/usr/bin/env pypy3",
                                     "#!/usr/bin/node", "#!/usr/bin/env -S deno run"])
def test_scripts_con_shebang_cuentan_como_codigo(tmp_path, shebang):
    (tmp_path / "run").write_text(shebang + "\n" + VULNERABLE)
    assert gate._es_codigo(tmp_path, "run")


def test_script_de_shell_no_cuenta_como_codigo(tmp_path):
    (tmp_path / "run").write_text("#!/bin/sh\necho hola\n")
    assert not gate._es_codigo(tmp_path, "run")


def test_ruta_que_no_es_utf8_hace_fallar_el_gate(repo):
    blob = subprocess.run(["git", "hash-object", "-w", "--stdin"], cwd=repo.raiz,
                          input=VULNERABLE.encode(), capture_output=True, check=True)
    entrada = b"100644 " + blob.stdout.strip() + b"\tmalo\xff.py\n"
    subprocess.run(["git", "update-index", "--index-info"], cwd=repo.raiz, input=entrada,
                   check=True)
    with pytest.raises(g.ErrorGit, match="no es UTF-8"):
        g.cambios(repo.raiz, g.ARBOL_VACIO, None)


def _opengrep_falso(monkeypatch, salida: dict):
    monkeypatch.setattr(binarios, "opengrep", lambda: "opengrep")
    monkeypatch.setattr(gate, "_ejecutar", lambda *a, **k: SimpleNamespace(
        returncode=0, stdout=json.dumps(salida).encode(), stderr=b""))


def test_tiempo_agotado_de_opengrep_falla_cerrado(monkeypatch, tmp_path):
    (tmp_path / "app.py").write_text(VULNERABLE)
    _opengrep_falso(monkeypatch, {"results": [], "paths": {"scanned": ["app.py"]}, "errors": [
        {"level": "warn", "type": "Timeout", "path": "app.py"}]})
    with pytest.raises(gate.ErrorDelGate, match="Timeout"):
        gate._opengrep(tmp_path, ["app.py"])


def test_archivo_de_codigo_sin_analizar_falla_cerrado(monkeypatch, tmp_path):
    (tmp_path / "app.py").write_text(VULNERABLE)
    _opengrep_falso(monkeypatch, {"results": [], "paths": {"scanned": []}, "errors": []})
    with pytest.raises(gate.ErrorDelGate, match=r"no analizó app\.py"):
        gate._opengrep(tmp_path, ["app.py"])


def test_archivo_que_no_es_codigo_puede_quedar_sin_analizar(monkeypatch, tmp_path):
    (tmp_path / "README.md").write_text("hola\n")
    _opengrep_falso(monkeypatch, {"results": [], "paths": {"scanned": []}, "errors": []})
    assert gate._opengrep(tmp_path, ["README.md"]) == []


def test_un_ejecutable_alterado_en_el_cache_no_se_usa(monkeypatch, tmp_path):
    """El caché no sirve de prueba: un binario falso con un sello falso no se acepta."""
    monkeypatch.setenv("BASALTO_CACHE", str(tmp_path))
    artefacto = binarios.GITLEAKS[binarios.plataforma()]
    sufijo = ".exe" if binarios.sys.platform == "win32" else ""
    falso = tmp_path / "bin" / f"gitleaks-{binarios.GITLEAKS_VERSION}{sufijo}"
    falso.parent.mkdir(parents=True)
    falso.write_bytes(b"falso")
    sello = falso.with_name(falso.name + ".sha256")
    sello.write_text(f"{artefacto.sha256} {binarios.hashlib.sha256(b'falso').hexdigest()}\n")

    def sin_red(url):
        raise binarios.BinarioNoDisponible("sin red")

    monkeypatch.setattr(binarios, "_descargar", sin_red)
    with pytest.raises(binarios.BinarioNoDisponible):
        binarios.gitleaks()


def test_configuracion_mal_formada_cuenta_como_proteccion_incompleta(tmp_path):
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text('{"permissions": null, "hooks": []}')
    registro = {"agentes": [], "entradas_agregadas": {".claude/settings.json": {
        "permissions.deny": ["Edit(/.basalto/**)"], "hooks.PreToolUse": [{"matcher": "x"}]}}}
    # La regla deny y el hook anotados, más los hooks posteriores vigentes: el registro no anota
    # a Claude Code, pero dejó hooks en su archivo (ADR-0033).
    assert agentes.faltantes(tmp_path, registro) == [
        ".claude/settings.json: regla deny Edit(/.basalto/**)",
        ".claude/settings.json: hook PreToolUse de basalto",
        ".claude/settings.json: hook PostToolUse de basalto",
        ".claude/settings.json: hook PostToolUseFailure de basalto"]
