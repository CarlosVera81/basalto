"""Feedback temprano en el hook PostToolUse (ADR-0016): lo que el gate diría de lo editado, sin
bloquear nunca."""

import json

import pytest
from typer.testing import CliRunner

from basalto import agentes, estado, excepciones, gate, instalar
from basalto import dependencias as d
from basalto.cli import app

from .test_dependencias import Registro
from .test_excepciones import escribir, excepcion
from .test_gate import SECRETO, SEGURO, VULNERABLE
from .test_hooks_git import eventos

runner = CliRunner()


def editar(repo, ruta: str, texto: str, agente: str = "claude"):
    """Escribe `ruta` como lo haría el agente y llama al hook PostToolUse."""
    archivo = repo.escribir(ruta, texto)
    if agente == "codex":
        parche = f"*** Begin Patch\n*** Add File: {ruta}\n+x\n*** End Patch\n"
        llamada = {"cwd": str(repo.raiz), "hook_event_name": "PostToolUse",
                   "tool_name": "apply_patch", "tool_input": {"command": parche}}
    else:
        llamada = {"cwd": str(repo.raiz), "hook_event_name": "PostToolUse", "tool_name": "Write",
                   "tool_input": {"file_path": str(archivo), "content": texto}}
    return runner.invoke(app, ["hook", agente, "post-tool-use"], input=json.dumps(llamada))


def contexto(r) -> str:
    assert r.exit_code == 0, r.output
    datos = json.loads(r.stdout)["hookSpecificOutput"]
    assert datos["hookEventName"] == "PostToolUse"
    return datos["additionalContext"]


def feedbacks(repo) -> list[dict]:
    return [e for e in eventos(repo) if e["evento"] == "feedback"]


@pytest.mark.binarios
def test_avisa_lo_que_el_gate_bloquearia_con_su_id(repo):
    texto = contexto(editar(repo, "app.py", VULNERABLE))
    assert "basalto.python.sql-armado" in texto and "(id " in texto and "basalto-fix" in texto
    [evento] = feedbacks(repo)
    assert evento["hallazgos"] == ["basalto.python.sql-armado@app.py:5"]
    assert evento["segundos"] > 0
    # Anotado para que el humano pueda exceptuarlo antes del commit.
    assert [h["regla"] for h in estado.bloqueados(repo.raiz)] == ["basalto.python.sql-armado"]


@pytest.mark.binarios
def test_en_codex_lee_las_rutas_del_parche(repo):
    texto = contexto(editar(repo, "app.py", VULNERABLE, agente="codex"))
    assert "basalto.python.sql-armado" in texto


@pytest.mark.binarios
def test_calla_si_no_hay_nada_nuevo(repo):
    r = editar(repo, "app.py", SEGURO)
    assert r.exit_code == 0 and r.stdout == ""
    # Lo que ya estaba en HEAD no se repite en cada edición.
    repo.escribir("app.py", VULNERABLE)
    repo.preparar("app.py")
    repo.commit("deuda", "--no-verify")
    r = editar(repo, "app.py", "# cambio\n" + VULNERABLE)
    assert r.exit_code == 0 and r.stdout == ""
    assert [e["hallazgos"] for e in feedbacks(repo)] == [[], []]


@pytest.mark.binarios
def test_avisa_un_secreto_en_cualquier_archivo_pero_no_en_uno_ignorado(repo):
    texto = contexto(editar(repo, "config/ajustes.txt", SECRETO))
    assert "gitleaks." in texto
    repo.escribir(".gitignore", ".env\n")
    r = editar(repo, ".env", SECRETO)
    assert r.exit_code == 0 and r.stdout == ""
    assert [e["archivos"] for e in feedbacks(repo)] == [["config/ajustes.txt"]]


@pytest.mark.binarios
def test_avisa_una_plantilla_sin_escape_sin_anotarla_como_bloqueo(repo):
    """ADR-0021: al editar una plantilla corre Opengrep; sus reglas son WARNING, solo avisan."""
    texto = contexto(editar(repo, "templates/perfil.html", "<p>{{ bio | safe }}</p>\n"))
    assert "basalto.plantillas.filtro-safe" in texto
    [evento] = feedbacks(repo)
    assert evento["hallazgos"] == []
    assert evento["avisos"] == ["basalto.plantillas.filtro-safe@templates/perfil.html:1"]
    assert estado.bloqueados(repo.raiz) == []
    repo.preparar("templates/perfil.html")
    r = gate.revisar(repo.raiz, None, None)
    assert r.nuevos == [] and [h.regla for h in r.avisos] == ["basalto.plantillas.filtro-safe"]


def test_un_archivo_que_no_es_codigo_no_lanza_opengrep(repo, monkeypatch):
    def no(*_args, **_kwargs):
        raise AssertionError("Opengrep no debería correr")

    monkeypatch.setattr(gate, "_resultados_opengrep", no)
    monkeypatch.setattr(gate, "_resultados_gitleaks", lambda _arbol: [])
    r = editar(repo, "README.md", "# proyecto\n")
    assert r.exit_code == 0 and r.stdout == ""


@pytest.mark.binarios
def test_la_excepcion_del_disco_lo_calla(repo):
    editar(repo, "app.py", VULNERABLE)
    [anotado] = estado.bloqueados(repo.raiz)
    escribir(repo, excepcion(anotado["huella"], anotado["regla"]))
    r = editar(repo, "app.py", VULNERABLE)
    assert r.exit_code == 0 and r.stdout == ""
    assert feedbacks(repo)[-1]["exceptuados"] == ["basalto.python.sql-armado@app.py:5"]


def test_avisa_una_dependencia_nueva_que_no_pasa(repo, monkeypatch):
    monkeypatch.setattr(d, "consultar_http", Registro())
    texto = contexto(editar(repo, "requirements.txt", "requests\nno-existe-xyz\n"))
    assert "basalto.dependencias.inexistente" in texto and "no-existe-xyz" in texto


def test_sin_red_dice_que_el_gate_no_dejara_pasar(repo, monkeypatch):
    monkeypatch.setattr(d, "consultar_http", Registro(error=d.ErrorDeVerificacion("sin red")))
    texto = contexto(editar(repo, "requirements.txt", "no-existe-xyz\n"))
    assert "sin red" in texto and "no se pudieron verificar" in texto


def test_nunca_falla_hacia_el_agente(repo, monkeypatch):
    r = runner.invoke(app, ["hook", "claude", "post-tool-use"], input="no es json")
    assert r.exit_code == 0 and r.stdout == ""

    def revienta(*_args, **_kwargs):
        raise RuntimeError("algo inesperado")

    monkeypatch.setattr(gate, "revisar_en_disco", revienta)
    r = editar(repo, "app.py", VULNERABLE)
    assert r.exit_code == 0 and r.stdout == ""
    [error] = [e for e in eventos(repo) if e["evento"] == "feedback-error"]
    assert "algo inesperado" in error["detalle"]


def test_fuera_del_repositorio_o_en_git_no_revisa(repo, tmp_path, monkeypatch):
    monkeypatch.setattr(gate, "revisar_en_disco", lambda *_a, **_k: pytest.fail("no debía"))
    afuera = tmp_path / "afuera.py"
    afuera.write_text(VULNERABLE, encoding="utf-8")
    llamada = {"cwd": str(repo.raiz), "tool_name": "Write",
               "tool_input": {"file_path": str(afuera)}}
    r = runner.invoke(app, ["hook", "claude", "post-tool-use"], input=json.dumps(llamada))
    assert r.exit_code == 0 and r.stdout == ""
    llamada["tool_input"]["file_path"] = str(repo.raiz / ".git" / "config")
    r = runner.invoke(app, ["hook", "claude", "post-tool-use"], input=json.dumps(llamada))
    assert r.exit_code == 0 and r.stdout == ""


def test_init_instala_el_hook_en_los_dos_agentes_y_check_lo_exige(repo):
    registro = instalar.leer_registro(repo.raiz)
    for agente in ("claude", "codex"):
        agentes.instalar(repo.raiz, agente, registro)
    claude = json.loads((repo.raiz / agentes.CLAUDE_SETTINGS).read_text(encoding="utf-8"))
    codex = json.loads((repo.raiz / agentes.CODEX_HOOKS).read_text(encoding="utf-8"))
    assert claude["hooks"]["PostToolUse"] == [agentes.HOOK_CLAUDE_POST]
    assert codex["hooks"]["PostToolUse"] == [agentes.HOOK_CODEX_POST]
    assert "onFailure" not in agentes.HOOK_CLAUDE_POST["hooks"][0]
    assert agentes.faltantes(repo.raiz, registro) == []
    del claude["hooks"]["PostToolUse"]
    (repo.raiz / agentes.CLAUDE_SETTINGS).write_text(json.dumps(claude), encoding="utf-8")
    assert agentes.faltantes(repo.raiz, registro) == [
        ".claude/settings.json: hook PostToolUse de basalto"]
    assert agentes.es_hook_de_basalto(agentes.HOOK_CODEX_POST)


def test_el_registro_de_excepciones_invalido_no_rompe_el_feedback(repo, monkeypatch):
    monkeypatch.setattr(d, "consultar_http", Registro())
    repo.escribir(excepciones.RUTA, "version: 2\n")
    texto = contexto(editar(repo, "requirements.txt", "no-existe-xyz\n"))
    assert "basalto.dependencias.inexistente" in texto
