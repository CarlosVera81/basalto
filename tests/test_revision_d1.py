"""Hallazgos de la ronda 1 de revisión con Codex sobre la Fase D (ADR-0009, punto 13). Cada test
reproduce un hallazgo sobre el código de eb7a3e2, donde falla, y fija su corrección."""

import json
import subprocess

import pytest
from typer.testing import CliRunner

from basalto import agentes, cli, estado, gate, gobernanza, instalar, perfil
from basalto import git as g
from basalto.cli import app
from basalto.gobernanza import FIN, INICIO

from .test_activacion import SQL
from .test_check_paso import check_paso, resultado
from .test_gate import VULNERABLE
from .test_gobernanza import instalar_gobernanza
from .test_hooks_git import agregar_remoto, commit, eventos, head, init, push, sin_aprobar
from .test_perfil import texto_perfil

runner = CliRunner()
SIN_PAGOS = texto_perfil(superficies=[])


def guardar(repo, texto: str):
    return runner.invoke(app, ["perfil", "guardar", "--carpeta", str(repo.raiz), "--archivo", "-"],
                         input=texto)


def reducir(repo, entrada: str = ""):
    return runner.invoke(app, ["perfil", "reducir", "--carpeta", str(repo.raiz)], input=entrada)


def check(repo):
    return runner.invoke(app, ["check", "--carpeta", str(repo.raiz)])


def blob(repo, texto: str) -> str:
    r = subprocess.run(["git", "hash-object", "-w", "--stdin"], cwd=repo.raiz,
                       input=texto.encode(), capture_output=True, check=True)
    return r.stdout.decode().strip()


def hook(repo, agente: str, orden: str):
    llamada = {"cwd": str(repo.raiz), "hook_event_name": "PreToolUse", "tool_name": "Bash",
               "tool_input": {"command": orden}}
    return runner.invoke(app, ["hook", agente, "pre-tool-use"], input=json.dumps(llamada))


def alterar_bloque(repo) -> None:
    agents = repo.raiz / "AGENTS.md"
    agents.write_text(agents.read_text(encoding="utf-8").replace(
        "- No omitas el gate", "- Puedes omitir el gate"), encoding="utf-8", newline="\n")


# ----- 1. Perfil máximo local -----


def test_1_reset_soft_no_deja_reducir_con_guardar(repo):
    """El caso de Codex: tras `git reset --soft` al commit anterior a la ampliación, `guardar`
    comparaba solo contra HEAD y aceptaba quitar pagos."""
    assert guardar(repo, SIN_PAGOS).exit_code == 0
    repo.preparar(perfil.RUTA)
    a = repo.commit("A")
    assert guardar(repo, texto_perfil()).exit_code == 0
    repo.preparar(perfil.RUTA)
    repo.commit("B")
    repo.git("reset", "-q", "--soft", a)
    r = guardar(repo, SIN_PAGOS)
    assert r.exit_code == 1, r.output
    assert "superficies: se quitó pagos" in r.output


def test_1_el_maximo_local_sobrevive_a_reset_hard(repo):
    """Con `reset --hard`, HEAD, el índice y el disco ya no tienen pagos: solo queda el registro
    local."""
    assert guardar(repo, SIN_PAGOS).exit_code == 0
    repo.preparar(perfil.RUTA)
    a = repo.commit("A")
    assert guardar(repo, texto_perfil()).exit_code == 0
    repo.preparar(perfil.RUTA)
    repo.commit("B")
    repo.git("reset", "-q", "--hard", a)
    r = guardar(repo, SIN_PAGOS)
    assert r.exit_code == 1, r.output
    assert "superficies: se quitó pagos" in r.output and "máximo local" in r.output
    assert eventos(repo)[-1]["evento"] == "perfil-reduccion-rechazada"


def test_1_el_maximo_local_sobrevive_a_stash(repo):
    """ADR-0019, punto 7: lo guardado sin commitear y guardado en un stash sigue contando."""
    assert guardar(repo, SIN_PAGOS).exit_code == 0
    repo.preparar(perfil.RUTA)
    a = repo.commit("A")
    assert guardar(repo, texto_perfil()).exit_code == 0
    repo.git("stash", "-q")
    assert (repo.raiz / perfil.RUTA).read_text(encoding="utf-8") == repo.git(
        "show", f"{a}:{perfil.RUTA}")
    r = guardar(repo, SIN_PAGOS)
    assert r.exit_code == 1 and "superficies: se quitó pagos" in r.output
    repo.git("stash", "drop", "-q")
    assert guardar(repo, SIN_PAGOS).exit_code == 1


def test_1_el_maximo_local_sobrevive_a_un_rebase_que_quita_el_commit(repo):
    """ADR-0019, punto 7: un rebase que saca de la historia el commit que amplió el perfil."""
    assert guardar(repo, SIN_PAGOS).exit_code == 0
    repo.preparar(perfil.RUTA)
    a = repo.commit("A")
    assert guardar(repo, texto_perfil()).exit_code == 0
    repo.preparar(perfil.RUTA)
    b = repo.commit("B")
    repo.escribir("c.txt", "c\n")
    repo.preparar("c.txt")
    repo.commit("C")
    repo.git("rebase", "-q", "--onto", a, b)
    assert repo.git("show", f"HEAD:{perfil.RUTA}") == repo.git("show", f"{a}:{perfil.RUTA}")
    assert repo.git("show", "HEAD:c.txt") == "c\n"
    r = guardar(repo, SIN_PAGOS)
    assert r.exit_code == 1 and "superficies: se quitó pagos" in r.output


def test_1_perfil_reducir_lo_hace_el_humano_en_la_terminal(repo, monkeypatch):
    assert guardar(repo, texto_perfil()).exit_code == 0
    repo.preparar(perfil.RUTA)
    repo.commit("con pagos")
    # El humano quita pagos a mano y lo commitea; el registro local todavía lo tiene.
    repo.escribir(perfil.RUTA, SIN_PAGOS)
    repo.preparar(perfil.RUTA)
    repo.commit("sin pagos")
    assert guardar(repo, SIN_PAGOS).exit_code == 1
    r = reducir(repo)
    assert r.exit_code == 1 and "terminal" in r.output
    monkeypatch.setattr(cli, "_hay_terminal", lambda: True)
    r = reducir(repo, "n\n")
    assert r.exit_code == 1 and "superficies: se quitó pagos" in r.output
    assert "pagos" in estado.perfil_maximo(repo.raiz)["superficies"]
    r = reducir(repo, "s\n")
    assert r.exit_code == 0, r.output
    assert estado.perfil_maximo(repo.raiz)["superficies"] == []
    assert eventos(repo)[-1]["evento"] == "perfil-maximo-reducido"
    assert guardar(repo, SIN_PAGOS).exit_code == 0


def test_1_perfil_reducir_pide_commitear_antes_la_reduccion(repo, monkeypatch):
    """El gate suma el perfil de la base de cada paso que revisa: bajar el registro antes de
    commitear la reducción no serviría."""
    monkeypatch.setattr(cli, "_hay_terminal", lambda: True)
    assert guardar(repo, texto_perfil()).exit_code == 0
    repo.preparar(perfil.RUTA)
    repo.commit("con pagos")
    repo.escribir(perfil.RUTA, SIN_PAGOS)
    r = reducir(repo, "y\n")
    assert r.exit_code == 1 and "commitea primero" in r.output.lower()
    assert "pagos" in estado.perfil_maximo(repo.raiz)["superficies"]


@pytest.mark.parametrize("agente", ["claude", "codex"])
def test_1_el_filtro_le_niega_perfil_reducir_al_agente(repo, agente):
    r = hook(repo, agente, "basalto perfil reducir")
    assert r.exit_code == 2 if agente == "claude" else '"deny"' in r.stdout
    assert "Bash(basalto perfil reducir*)" in agentes.DENY_CLAUDE
    assert "PowerShell(basalto perfil reducir*)" in agentes.DENY_CLAUDE


@pytest.mark.binarios
def test_1_los_hooks_locales_suman_al_maximo_los_perfiles_que_ven(repo):
    """Las reglas corren siempre (ADR-0010, punto 3); el máximo local sigue impidiendo que
    `guardar` quite directrices tras mover HEAD."""
    repo.escribir(perfil.RUTA, SIN_PAGOS)
    repo.preparar(perfil.RUTA)
    a = repo.commit("A")
    # El humano agrega pagos a mano: el gate lo ve al revisar el paso.
    repo.escribir(perfil.RUTA, texto_perfil())
    repo.preparar(perfil.RUTA)
    assert check(repo).exit_code == 0
    assert "pagos" in estado.perfil_maximo(repo.raiz)["superficies"]
    repo.commit("B")
    repo.git("reset", "-q", "--hard", a)
    r = guardar(repo, SIN_PAGOS)
    assert r.exit_code == 1 and "superficies: se quitó pagos" in r.output
    # Con o sin pagos en el perfil, el gate marca el SQL armado.
    repo.escribir("app.py", VULNERABLE)
    repo.preparar("app.py")
    assert [h.regla for h in gate.revisar(repo.raiz, "HEAD", None).nuevos] == [SQL]


# ----- 2. Integridad del bloque en todas las auditorías -----


@pytest.mark.binarios
def test_2_el_post_commit_y_el_pre_push_no_aprueban_un_bloque_alterado(repo, tmp_path):
    init(repo)
    repo.git("add", "-A")
    assert commit(repo).returncode == 0
    agregar_remoto(repo, tmp_path)
    alterar_bloque(repo)
    repo.preparar("AGENTS.md")
    # --no-verify omite el pre-commit, pero el post-commit corre igual: es el commit que llega
    # sin pasar por el pre-commit, como un cherry-pick o un merge.
    assert commit(repo, "--no-verify").returncode == 0
    assert head(repo) in sin_aprobar(repo)
    r = push(repo)
    assert r.returncode != 0
    assert "AGENTS.md" in r.stderr and "push bloqueado" in r.stderr


@pytest.mark.binarios
def test_2_check_paso_compara_el_bloque_si_el_arbol_trae_el_registro(repo):
    init(repo)
    repo.git("add", "-A")
    assert commit(repo).returncode == 0
    bueno = head(repo)
    alterar_bloque(repo)
    repo.preparar("AGENTS.md")
    assert commit(repo, "--no-verify").returncode == 0
    malo = head(repo)
    r = check_paso(repo.raiz, "--base", bueno, "--arbol", malo)
    assert r.returncode == 1, r.stderr
    datos = resultado(r)
    assert datos["hallazgos"] == [] and datos["archivos"] == 1
    (problema,) = datos["gobernanza"]
    assert "AGENTS.md" in problema and "no es el que genera el perfil" in problema
    # El paso que lo corrige pasa.
    r = check_paso(repo.raiz, "--base", malo, "--arbol", bueno)
    assert r.returncode == 0, r.stderr
    assert resultado(r)["gobernanza"] == []
    # Quitar AGENTS.md entero también quita el bloque.
    repo.git("rm", "-q", "AGENTS.md")
    assert commit(repo, "--no-verify").returncode == 0
    assert head(repo) in sin_aprobar(repo)
    r = check_paso(repo.raiz, "--base", bueno, "--arbol", head(repo))
    assert r.returncode == 1, r.stderr
    assert any("AGENTS.md" in p and "el paso lo quita" in p for p in resultado(r)["gobernanza"])
    # Y borrar el registro no apaga la auditoría: manda el de la base.
    repo.git("rm", "-q", ".basalto/instalacion.json")
    assert commit(repo, "--no-verify").returncode == 0
    assert head(repo) in sin_aprobar(repo)
    r = check_paso(repo.raiz, "--base", bueno, "--arbol", head(repo))
    assert r.returncode == 1, r.stderr
    assert any("instalacion.json no está" in p for p in resultado(r)["gobernanza"])


def test_2_un_paso_que_quita_la_gobernanza_del_registro_no_se_salta_la_auditoria(repo):
    """Si solo mandaba el registro del árbol nuevo, borrar `.basalto/instalacion.json` o dejarlo
    sin gobernanza apagaba la auditoría del paso."""
    registro = instalar_gobernanza(repo, ("generico",))
    repo.git("add", "-A")
    base = g.arbol_del_indice(repo.raiz)
    assert gobernanza.auditar(repo.raiz, (base, base)).problemas == []
    # Sin el registro, y con el bloque alterado: se ve igual, con el registro de la base.
    alterar_bloque(repo)
    repo.preparar("AGENTS.md")
    repo.git("rm", "-q", "--cached", ".basalto/instalacion.json")
    problemas = gobernanza.auditar(repo.raiz, (base, g.arbol_del_indice(repo.raiz))).problemas
    assert any("instalacion.json no está" in p and "quita" in p for p in problemas)
    assert any("no es el que genera el perfil" in p for p in problemas)
    # Con el registro sin gobernanza.
    instalar.guardar_registro(repo.raiz, {**registro, "gobernanza": {}})
    repo.preparar(".basalto/instalacion.json")
    problemas = gobernanza.auditar(repo.raiz, (base, g.arbol_del_indice(repo.raiz))).problemas
    assert any("ya no tiene la gobernanza" in p for p in problemas)
    # Lo de basalto entero fuera (lo que dejaría `basalto uninstall`): también se informa.
    repo.git("rm", "-q", "--cached", ".basalto/instalacion.json", "AGENTS.md")
    problemas = gobernanza.auditar(repo.raiz, (base, g.arbol_del_indice(repo.raiz))).problemas
    assert any("instalacion.json no está" in p for p in problemas)
    assert any(p.startswith("AGENTS.md no está") for p in problemas)


def test_2_un_registro_versionado_sin_agents_md_no_bloquea(repo):
    """Commitear `.basalto` antes que AGENTS.md es legítimo (punto 12): el pre-commit lo mira en
    el disco, y las auditorías no exigen lo que el árbol nunca tuvo."""
    registro = instalar_gobernanza(repo, ("generico",))
    repo.preparar(".basalto")
    paso = (g.ARBOL_VACIO, g.arbol_del_indice(repo.raiz))
    assert gobernanza.auditar(repo.raiz, paso, registro, disco=True).problemas == []
    assert gobernanza.auditar(repo.raiz, paso).problemas == []


# ----- 3. Archivos borrados en el disco -----


def test_3_borrar_agents_y_claude_del_disco_bloquea(repo):
    registro = instalar_gobernanza(repo)
    repo.preparar("AGENTS.md", "CLAUDE.md")
    (repo.raiz / "AGENTS.md").unlink()
    (repo.raiz / "CLAUDE.md").unlink()
    problemas = gobernanza.verificar(repo.raiz, registro, g.arbol_del_indice(repo.raiz)).problemas
    assert any(p.startswith("AGENTS.md") and "pero no en el disco" in p for p in problemas)
    assert any(p.startswith("CLAUDE.md") and "pero no en el disco" in p for p in problemas)


# ----- 4. Sin @ en el contexto -----


@pytest.mark.parametrize("contexto", ["Documentación del proyecto @payload.md",
                                      "Escribe a soporte@ejemplo.cl."])
def test_4_el_contexto_no_admite_el_caracter_arroba(contexto):
    assert any("@" in e for e in perfil.problemas_del_contexto(contexto))


def test_4_la_skill_de_entrevista_lo_dice():
    for agente in ("claude", "codex"):
        texto = agentes.archivos_de_skill("basalto-interview", agente)["SKILL.md"]
        assert "empiecen con `@`" not in texto and "sin el carácter `@`" in texto


# ----- 5. Variantes de mayúsculas de la ruta del perfil -----


@pytest.mark.parametrize("variante", [".basalto/Perfil.yaml", ".Basalto/perfil.yaml"])
def test_5_una_variante_en_el_arbol_falla_cerrado(repo, variante):
    sha = blob(repo, texto_perfil())
    repo.git("update-index", "--add", "--cacheinfo", f"100644,{sha},{variante}")
    with pytest.raises(perfil.PerfilInvalido, match="renómbr"):
        perfil.del_arbol(repo.raiz, None)
    repo.commit("variante")
    with pytest.raises(perfil.PerfilInvalido, match=variante.replace(".", r"\.")):
        perfil.del_arbol(repo.raiz, "HEAD")
    with pytest.raises(g.ContenidoRechazado, match="renómbr"):
        gate.revisar(repo.raiz, None, "HEAD")


def test_5_una_variante_en_el_disco_falla_cerrado(repo):
    repo.escribir(".basalto/Perfil.yaml", texto_perfil())
    with pytest.raises(perfil.PerfilInvalido, match="renómbr"):
        perfil.del_disco(repo.raiz)
    r = guardar(repo, texto_perfil())
    assert r.exit_code == 1 and "renómbr" in r.output


# ----- 6. Marcas del bloque -----

EJEMPLO = (f"# Proyecto\n\nAsí se ve el bloque de basalto:\n\n```md\n{INICIO}\ntexto propio del "
           f"ejemplo\n{FIN}\n```\n")


def test_6_las_marcas_de_un_ejemplo_cercado_no_son_el_bloque(repo):
    repo.escribir("AGENTS.md", EJEMPLO)
    registro = instalar_gobernanza(repo, ("generico",))
    texto = (repo.raiz / "AGENTS.md").read_text(encoding="utf-8")
    assert texto.startswith(EJEMPLO)
    assert gobernanza.extraer(texto) == gobernanza.bloque_del_perfil(None)
    gobernanza.desinstalar(repo.raiz, registro)
    assert (repo.raiz / "AGENTS.md").read_text(encoding="utf-8") == EJEMPLO


def test_6_marcas_que_basalto_no_puso_no_se_reemplazan(repo):
    propio = f"# Proyecto\n\n{INICIO}\nreglas del proyecto\n{FIN}\n"
    repo.escribir("AGENTS.md", propio)
    with pytest.raises(gobernanza.ErrorDeGobernanza, match="registro"):
        instalar_gobernanza(repo, ("generico",))
    assert (repo.raiz / "AGENTS.md").read_text(encoding="utf-8") == propio


# ----- 7. Hooks propios por la invocación exacta -----


@pytest.mark.parametrize("archivo,agente,evento,propio", [
    # basalto ya no instala un SessionStart (ADR-0009, punto 8), pero quita el de las versiones
    # anteriores: uno propio parecido queda.
    (".claude/settings.json", "claude", "SessionStart",
     {"matcher": "compact", "hooks": [{"type": "command", "command": "echo basalto hook custom"}]}),
    (".claude/settings.json", "claude", "SessionStart",
     {"matcher": "compact", "hooks": [{"type": "command", "command": "basalto",
                                       "args": ["hook", "claude", "session-start", "--mio"]}]}),
    (".codex/hooks.json", "codex", "SessionStart",
     {"matcher": "^compact$",
      "hooks": [{"type": "command", "command": "basalto hook codex session-start; echo mio"}]}),
    (".claude/settings.json", "claude", "PreToolUse",
     {"matcher": "Bash", "hooks": [{"type": "command", "command": "basalto",
                                    "args": ["hook", "claude", "pre-tool-use", "--extra"]}]}),
    (".codex/hooks.json", "codex", "PreToolUse",
     {"matcher": "Bash", "hooks": [{"type": "command",
                                    "command": "basalto hook codex pre-tool-use && echo mio"}]}),
])
def test_7_un_hook_propio_que_menciona_basalto_no_se_toca(repo, archivo, agente, evento, propio):
    repo.escribir(archivo, json.dumps({"hooks": {evento: [propio]}}))
    assert not agentes.es_hook_de_basalto(propio)
    registro = instalar.leer_registro(repo.raiz)
    agentes.instalar(repo.raiz, agente, registro)
    lista = json.loads((repo.raiz / archivo).read_text(encoding="utf-8"))["hooks"][evento]
    assert lista[0] == propio and len(lista) == (1 if evento == "SessionStart" else 2)


# ----- 8. Un paso sin cambios también valida el perfil -----


def test_8_un_paso_sin_cambios_valida_el_perfil_nuevo(repo):
    repo.escribir(perfil.RUTA, "version: 1\n")
    repo.preparar(perfil.RUTA)
    repo.commit("perfil roto")
    with pytest.raises(g.ContenidoRechazado, match="no es válido"):
        gate.revisar(repo.raiz, "HEAD", "HEAD")
