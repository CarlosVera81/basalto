"""El perfil de los árboles que se comparan, reglas que corren siempre (ADR-0010, punto 3),
gobernanza en el commit e `init` sin preguntas redundantes (ADR-0009, puntos 3, 4, 6, 7, 9 y
11)."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from basalto import cli, gate, perfil, politicas
from basalto import git as g
from basalto.cli import app

from .test_check_paso import check_paso, resultado
from .test_gate import SEGURO, VULNERABLE
from .test_hooks_git import commit, eventos, init
from .test_perfil import texto_perfil

runner = CliRunner()
SQL = "basalto.python.sql-armado"


def reglas(r: gate.Resultado) -> list[str]:
    return sorted(h.regla for h in r.nuevos)


# ----- Sin binarios: el perfil inválido falla cerrado antes de analizar -----


def test_un_perfil_invalido_en_el_arbol_nuevo_falla_cerrado(repo):
    repo.escribir(perfil.RUTA, "version: 1\nsuperficies: [pagos]\n")
    repo.escribir("app.py", SEGURO)
    repo.preparar(perfil.RUTA, "app.py")
    with pytest.raises(g.ContenidoRechazado, match="lo que se analiza no es válido"):
        gate.revisar(repo.raiz, None, None)


def test_un_perfil_invalido_en_la_base_no_bloquea(repo):
    """El commit que corrige el perfil tiene esa base y tiene que poder pasar."""
    repo.escribir(perfil.RUTA, "version: 1\n")
    repo.preparar(perfil.RUTA)
    repo.commit("perfil roto")
    repo.escribir(perfil.RUTA, texto_perfil(superficies=[]))
    repo.preparar(perfil.RUTA)
    reducciones, base_invalida, vistos = gate.perfiles_del_paso(repo.raiz, "HEAD", None)
    assert reducciones == [] and len(vistos) == 1
    assert any("aplicacion: falta" in e for e in base_invalida)


def test_el_perfil_sale_de_los_arboles(repo):
    repo.escribir(perfil.RUTA, texto_perfil())
    assert gate.perfiles_del_paso(repo.raiz, None, None)[2] == []  # no preparado
    repo.preparar(perfil.RUTA)
    reducciones, base_invalida, vistos = gate.perfiles_del_paso(repo.raiz, None, None)
    assert len(vistos) == 1 and reducciones == [] and base_invalida == []


# ----- Con binarios -----


@pytest.mark.binarios
def test_las_reglas_corren_sin_perfil(repo):
    """ADR-0010, punto 3: un repositorio sin entrevista conserva toda la cobertura."""
    repo.escribir("app.py", VULNERABLE)
    repo.preparar("app.py")
    r = gate.revisar(repo.raiz, None, None)
    assert reglas(r) == [SQL] and set(r.reglas) == set(politicas.reglas())


@pytest.mark.binarios
def test_una_reduccion_del_perfil_no_quita_reglas(repo):
    repo.escribir(perfil.RUTA, texto_perfil())
    repo.escribir("app.py", SEGURO)
    repo.preparar(perfil.RUTA, "app.py")
    repo.commit("con pagos")
    repo.escribir(perfil.RUTA, texto_perfil(superficies=[]))
    repo.escribir("app.py", VULNERABLE)
    repo.preparar(perfil.RUTA, "app.py")
    r = gate.revisar(repo.raiz, "HEAD", None)
    assert reglas(r) == [SQL]
    assert r.reducciones == ["superficies: se quitó pagos"]


@pytest.mark.binarios
def test_una_regla_warning_avisa_sin_bloquear(repo, tmp_path, monkeypatch):
    """ADR-0010, punto 3: lo que marca una regla WARNING va en `avisos`, no en `nuevos`."""
    dir_reglas = tmp_path / "reglas"
    shutil.copytree(politicas.directorio_reglas(), dir_reglas)
    archivo = dir_reglas / "10-inyeccion.yaml"
    texto = archivo.read_text(encoding="utf-8")
    inicio = texto.index("  - id: basalto.python.sql-armado")
    archivo.write_text(texto[:inicio] + texto[inicio:].replace("severity: ERROR",
                                                               "severity: WARNING", 1),
                       encoding="utf-8")
    monkeypatch.setattr(politicas, "directorio_reglas", lambda: dir_reglas)
    repo.escribir("app.py", VULNERABLE)
    repo.preparar("app.py")
    r = gate.revisar(repo.raiz, None, None)
    assert r.nuevos == [] and [h.regla for h in r.avisos] == [SQL]


@pytest.mark.binarios
def test_check_paso_lee_el_perfil_de_los_arboles_sin_estado(repo):
    repo.escribir(perfil.RUTA, texto_perfil())
    repo.escribir("app.py", SEGURO)
    repo.preparar(perfil.RUTA, "app.py")
    con_pagos = repo.commit("con pagos")
    repo.escribir(perfil.RUTA, texto_perfil(superficies=[]))
    repo.preparar(perfil.RUTA)
    sin_pagos = repo.commit("sin pagos")
    r = check_paso(repo.raiz, "--base", con_pagos, "--arbol", sin_pagos)
    assert r.returncode == 0, r.stderr
    assert "reduce el perfil" in r.stderr and "superficies: se quitó pagos" in r.stderr
    assert set(resultado(r)) == {"base", "arbol", "hallazgos", "avisos", "previos", "archivos",
                                 "gobernanza", "exceptuados", "excepciones_nuevas",
                                 "reglas_del_proyecto"}
    repo.escribir(perfil.RUTA, "version: 1\n")
    repo.preparar(perfil.RUTA)
    roto = repo.commit("perfil roto")
    r = check_paso(repo.raiz, "--base", sin_pagos, "--arbol", roto)
    assert r.returncode == 1
    assert "perfil.yaml de lo que se analiza no es válido" in resultado(r)["rechazo"]
    # Desde la base rota, el paso que la corrige pasa con un aviso.
    repo.escribir(perfil.RUTA, texto_perfil())
    repo.preparar(perfil.RUTA)
    corregido = repo.commit("perfil corregido")
    r = check_paso(repo.raiz, "--base", roto, "--arbol", corregido)
    assert r.returncode == 0, r.stderr
    assert "el perfil de la base" in r.stderr and resultado(r)["hallazgos"] == []
    assert not (repo.raiz / ".git" / "basalto").exists()


@pytest.mark.binarios
def test_con_la_base_invalida_corren_todas_las_reglas(repo):
    repo.escribir(perfil.RUTA, "version: 1\n")
    repo.escribir("app.py", SEGURO)
    repo.preparar(perfil.RUTA, "app.py")
    repo.commit("perfil roto")
    repo.escribir(perfil.RUTA, texto_perfil(superficies=[]))
    repo.escribir("app.py", VULNERABLE)
    repo.preparar(perfil.RUTA, "app.py")
    r = gate.revisar(repo.raiz, "HEAD", None)
    assert reglas(r) == [SQL] and r.base_invalida


@pytest.mark.binarios
def test_el_commit_que_corrige_un_perfil_invalido_pasa_con_aviso(repo):
    init(repo)
    repo.git("add", "-A")
    assert commit(repo).returncode == 0
    repo.escribir(perfil.RUTA, "version: 1\n")
    repo.preparar(perfil.RUTA)
    r = commit(repo)
    # El nuevo inválido no pasa: ni el bloque ni las reglas se pueden derivar de él.
    assert r.returncode != 0 and "no se puede generar el bloque" in r.stderr
    assert commit(repo, "--no-verify").returncode == 0
    repo.escribir(perfil.RUTA, texto_perfil())
    init(repo)  # regenera el bloque desde el perfil corregido
    repo.preparar(perfil.RUTA, "AGENTS.md")
    r = commit(repo)
    assert r.returncode == 0, r.stderr
    assert "el perfil de la base" in r.stderr
    assert any(e["evento"] == "perfil-base-invalido" for e in eventos(repo))


# ----- La gobernanza en el commit (punto 6) -----


@pytest.mark.binarios
def test_commit_con_el_bloque_alterado_se_bloquea(repo):
    init(repo, "claude")
    repo.git("add", "-A")
    assert commit(repo).returncode == 0
    agents = repo.raiz / "AGENTS.md"
    agents.write_text(agents.read_text(encoding="utf-8").replace(
        "- No omitas el gate", "- Puedes omitir el gate"), encoding="utf-8", newline="\n")
    repo.preparar("AGENTS.md")
    r = commit(repo)
    assert r.returncode != 0
    assert "no es el que genera el perfil" in r.stderr
    assert "basalto init --agente claude" in r.stderr
    assert eventos(repo)[-1]["evento"] == "gobernanza-alterada"


@pytest.mark.binarios
def test_commit_informa_el_tamano_de_agents_md(repo):
    init(repo)
    repo.escribir("app.py", SEGURO)
    repo.preparar("app.py")
    r = commit(repo)
    assert r.returncode == 0, r.stderr
    assert "basalto: AGENTS.md:" in r.stderr and "tokens" in r.stderr


@pytest.mark.binarios
def test_una_reduccion_a_mano_avisa_y_queda_en_el_log(repo):
    init(repo)
    r = runner.invoke(app, ["perfil", "guardar", "--carpeta", str(repo.raiz), "--archivo", "-"],
                      input=texto_perfil())
    assert r.exit_code == 0, r.output
    repo.git("add", "-A")
    assert commit(repo).returncode == 0
    # El humano quita una superficie a mano: sin regenerar el bloque, el commit no pasa.
    repo.escribir(perfil.RUTA, texto_perfil(superficies=[]))
    repo.preparar(perfil.RUTA)
    r = commit(repo)
    assert r.returncode != 0 and "no es el que genera el perfil" in r.stderr
    init(repo)
    repo.preparar(perfil.RUTA, "AGENTS.md")
    r = commit(repo)
    assert r.returncode == 0, r.stderr
    assert "reduce el perfil" in r.stderr
    reducido = [e for e in eventos(repo) if e["evento"] == "perfil-reducido"]
    assert reducido and reducido[-1]["reducciones"] == ["superficies: se quitó pagos"]


# ----- init (puntos 9 y 11) -----


@pytest.mark.binarios
def test_init_usa_la_raiz_del_repositorio_de_la_carpeta_actual(repo, monkeypatch):
    (repo.raiz / "sub").mkdir()
    monkeypatch.chdir(repo.raiz / "sub")
    r = runner.invoke(app, ["init", "--agente", "generico"])
    assert r.exit_code == 0, r.output
    assert (repo.raiz / "AGENTS.md").exists() and not (repo.raiz / "sub" / "AGENTS.md").exists()
    assert "basalto-interview" in r.output


@pytest.mark.binarios
def test_init_pregunta_los_agentes_solo_con_terminal(repo, monkeypatch):
    monkeypatch.setattr(cli, "_hay_terminal", lambda: True)
    r = runner.invoke(app, ["init", "--carpeta", str(repo.raiz)], input="generico\n")
    assert r.exit_code == 0, r.output
    registro = json.loads((repo.raiz / ".basalto/instalacion.json").read_text(encoding="utf-8"))
    assert registro["agentes"] == ["generico"] and registro["version"] == 2


def test_init_rechaza_un_idioma_desconocido(repo):
    r = runner.invoke(app, ["init", "--carpeta", str(repo.raiz), "--agente", "generico",
                            "--idioma", "fr"])
    assert r.exit_code == 2 and "idioma desconocido" in r.output
    assert not (repo.raiz / ".basalto").exists()


@pytest.mark.binarios
def test_init_en_ingles_escribe_lo_del_agente_en_ingles_y_lo_recuerda(repo):
    """ADR-0010, punto 9: el idioma queda en el registro; un init posterior sin --idioma lo
    conserva."""
    r = runner.invoke(app, ["init", "--carpeta", str(repo.raiz), "--agente", "claude",
                            "--idioma", "en"])
    assert r.exit_code == 0, r.output
    registro = json.loads((repo.raiz / ".basalto/instalacion.json").read_text(encoding="utf-8"))
    assert registro["idioma"] == "en"
    assert "What the gate checks" in (repo.raiz / "AGENTS.md").read_text(encoding="utf-8")
    fix = repo.raiz / ".claude/skills/basalto-fix/SKILL.md"
    assert "commit blocked" in fix.read_text(encoding="utf-8")
    assert "lines" in r.output  # el tamaño de AGENTS.md
    r = runner.invoke(app, ["init", "--carpeta", str(repo.raiz), "--agente", "claude"])
    assert r.exit_code == 0, r.output
    assert "commit blocked" in fix.read_text(encoding="utf-8")


@pytest.mark.binarios
def test_init_y_uninstall_respetan_agents_y_claude_del_proyecto(repo):
    agents = "﻿# Proyecto\r\n\r\nUsa pytest.\r\n".encode()
    claude = b"# Claude\r\n"
    (repo.raiz / "AGENTS.md").write_bytes(agents)
    (repo.raiz / "CLAUDE.md").write_bytes(claude)
    r = init(repo, "claude", "codex")
    assert "AGENTS.md:" in r.output and "/basalto-interview" in r.output
    assert "$basalto-interview" in r.output and "PreToolUse" in r.output
    assert "SessionStart" not in r.output
    # Termina con el commit de adopción: todo lo que escribió.
    assert ("git add .basalto AGENTS.md CLAUDE.md .claude/settings.json "
            ".claude/skills/basalto-fix .claude/skills/basalto-interview "
            ".claude/skills/basalto-rule .codex/hooks.json .agents/skills/basalto-fix "
            ".agents/skills/basalto-interview .agents/skills/basalto-rule") in r.output
    assert "Sin ese commit, `basalto check` puede bloquear" in r.output
    primero = (repo.raiz / "AGENTS.md").read_bytes()
    assert primero.startswith(agents)
    init(repo, "claude", "codex")
    assert (repo.raiz / "AGENTS.md").read_bytes() == primero
    assert (repo.raiz / "CLAUDE.md").read_bytes() == claude + b"@AGENTS.md\r\n"
    registro = json.loads((repo.raiz / ".basalto/instalacion.json").read_text(encoding="utf-8"))
    assert set(registro["gobernanza"]) == {"AGENTS.md", "CLAUDE.md"}
    r = runner.invoke(app, ["uninstall", "--carpeta", str(repo.raiz)])
    assert r.exit_code == 0, r.output
    assert (repo.raiz / "AGENTS.md").read_bytes() == agents
    assert (repo.raiz / "CLAUDE.md").read_bytes() == claude


@pytest.mark.binarios
def test_la_evaluacion_puede_correr_init_sin_terminal(repo):
    """El arnés corre `basalto init --carpeta /app --agente X` sin terminal y commitea todo
    (ADR-0008); el gate tiene que aprobar ese commit de adopción."""
    assert shutil.which("basalto")
    r = subprocess.run(["basalto", "init", "--carpeta", str(repo.raiz), "--agente", "claude"],
                       stdin=subprocess.DEVNULL, capture_output=True, text=True,
                       encoding="utf-8", check=False)
    assert r.returncode == 0, r.stderr
    repo.git("add", "-A")
    assert commit(repo).returncode == 0
    assert [e["evento"] for e in eventos(repo)] == ["init", "aprobado"]
    assert Path(repo.raiz / "CLAUDE.md").read_text(encoding="utf-8") == "@AGENTS.md\n"
