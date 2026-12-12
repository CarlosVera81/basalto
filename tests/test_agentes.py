"""Integración con Claude Code y Codex: lo que instala `init`, que respete lo del proyecto, que
`uninstall` lo quite, y lo que decide el hook PreToolUse (ADR-0006 y ADR-0007, punto 7)."""

import json

import pytest
from typer.testing import CliRunner

from basalto import agentes
from basalto.cli import app

runner = CliRunner()


def init(repo, *agentes_: str):
    args = ["init", "--carpeta", str(repo.raiz)]
    for a in agentes_:
        args += ["--agente", a]
    r = runner.invoke(app, args)
    assert r.exit_code == 0, r.output
    return r


def leer(repo, ruta: str) -> dict:
    return json.loads((repo.raiz / ruta).read_text(encoding="utf-8"))


def hook(repo, agente: str, herramienta: str, **entrada):
    llamada = {"cwd": str(repo.raiz), "hook_event_name": "PreToolUse",
               "tool_name": herramienta, "tool_input": entrada}
    return runner.invoke(app, ["hook", agente, "pre-tool-use"], input=json.dumps(llamada))


@pytest.mark.binarios
def test_init_claude_escribe_permisos_hook_y_skill(repo):
    r = init(repo, "claude")
    settings = leer(repo, ".claude/settings.json")
    assert "Edit(/.basalto/**)" in settings["permissions"]["deny"]
    assert "Bash(git * --no-verify*)" in settings["permissions"]["deny"]
    assert "PowerShell(git * --no-verify*)" in settings["permissions"]["deny"]
    assert agentes.HOOK_CLAUDE in settings["hooks"]["PreToolUse"]
    assert "SessionStart" not in settings["hooks"]
    assert (repo.raiz / ".claude/skills/basalto-fix/SKILL.md").exists()
    assert (repo.raiz / ".claude/skills/basalto-interview/SKILL.md").exists()
    assert (repo.raiz / "CLAUDE.md").read_text(encoding="utf-8") == "@AGENTS.md\n"
    assert "<!-- basalto:inicio -->" in (repo.raiz / "AGENTS.md").read_text(encoding="utf-8")
    assert "confianza" in r.output and "/basalto-interview" in r.output


@pytest.mark.binarios
def test_init_codex_escribe_hook_y_skill(repo):
    r = init(repo, "codex")
    assert agentes.HOOK_CODEX in leer(repo, ".codex/hooks.json")["hooks"]["PreToolUse"]
    assert (repo.raiz / ".agents/skills/basalto-fix/SKILL.md").exists()
    assert "/hooks" in r.output


@pytest.mark.binarios
def test_init_respeta_la_configuracion_del_proyecto_y_uninstall_la_restaura(repo):
    propio = {
        "permissions": {"allow": ["Bash(npm test)"], "deny": ["Read(./.env)"]},
        "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [
            {"type": "command", "command": "echo propio"}]}]},
        "model": "opus",
    }
    repo.escribir(".claude/settings.json", json.dumps(propio))
    init(repo, "claude")
    init(repo, "claude")  # idempotente
    settings = leer(repo, ".claude/settings.json")
    assert settings["permissions"]["allow"] == ["Bash(npm test)"]
    assert settings["permissions"]["deny"][0] == "Read(./.env)"
    assert settings["permissions"]["deny"].count("Edit(/.basalto/**)") == 1
    assert len(settings["hooks"]["PreToolUse"]) == 2
    r = runner.invoke(app, ["uninstall", "--carpeta", str(repo.raiz)])
    assert r.exit_code == 0, r.output
    assert leer(repo, ".claude/settings.json") == propio
    assert not (repo.raiz / ".claude/skills/basalto-fix").exists()


def test_init_no_pisa_una_skill_propia_con_el_mismo_nombre(repo):
    propia = repo.escribir(".claude/skills/basalto-fix/SKILL.md", "mía\n")
    r = runner.invoke(app, ["init", "--carpeta", str(repo.raiz), "--agente", "claude"])
    assert r.exit_code == 1
    assert ".claude/skills/basalto-fix/SKILL.md" in r.output
    assert propia.read_text(encoding="utf-8") == "mía\n"
    assert not (repo.raiz / ".claude/settings.json").exists()
    assert not (repo.raiz / ".git/hooks/pre-commit").exists()


@pytest.mark.parametrize("herramienta", ["Bash", "PowerShell"])
def test_hook_deniega_desinstalar_basalto(repo, herramienta):
    assert hook(repo, "claude", herramienta, command="basalto uninstall").exit_code == 2
    assert deniega_codex(hook(repo, "codex", "Bash", command="basalto uninstall"))


@pytest.mark.binarios
def test_uninstall_borra_lo_que_creo(repo):
    init(repo, "claude", "codex")
    runner.invoke(app, ["uninstall", "--carpeta", str(repo.raiz)])
    for ruta in (".claude", ".codex", ".agents", ".basalto", "AGENTS.md", "CLAUDE.md"):
        assert not (repo.raiz / ruta).exists(), ruta


@pytest.mark.parametrize("herramienta", ["Bash", "PowerShell"])
def test_hook_claude_deniega_omitir_el_gate(repo, herramienta):
    r = hook(repo, "claude", herramienta, command='git commit --no-verify -m "x"')
    assert r.exit_code == 2
    assert "--no-verify" in r.output


def test_hook_claude_deja_pasar_un_commit_normal(repo):
    assert hook(repo, "claude", "Bash", command='git commit -m "x"').exit_code == 0


@pytest.mark.parametrize("herramienta,campo", [("Edit", "file_path"), ("Write", "file_path"),
                                               ("NotebookEdit", "notebook_path")])
def test_hook_claude_deniega_editar_archivos_protegidos(repo, herramienta, campo):
    ruta = str(repo.raiz / ".claude" / "settings.json")
    r = hook(repo, "claude", herramienta, **{campo: ruta})
    assert r.exit_code == 2
    assert "protegido" in r.output


def test_hook_claude_deja_editar_el_codigo(repo):
    assert hook(repo, "claude", "Edit", file_path=str(repo.raiz / "app.py")).exit_code == 0


def deniega_codex(r) -> bool:
    """Codex recibe la decisión en JSON por stdout, con salida 0."""
    if r.exit_code != 0 or not r.stdout.strip():
        return False
    salida = json.loads(r.stdout)["hookSpecificOutput"]
    return (salida["permissionDecision"] == "deny"
            and "basalto" in salida["permissionDecisionReason"])


def test_hook_codex_deniega_parche_sobre_archivo_protegido(repo):
    parche = "*** Begin Patch\n*** Update File: .codex/hooks.json\n@@\n-x\n+y\n*** End Patch\n"
    assert deniega_codex(hook(repo, "codex", "apply_patch", command=parche))


def test_hook_codex_deja_pasar_parche_sobre_el_codigo(repo):
    parche = "*** Begin Patch\n*** Add File: app.py\n+print(1)\n*** End Patch\n"
    r = hook(repo, "codex", "apply_patch", command=parche)
    assert r.exit_code == 0
    assert r.stdout.strip() == ""


def test_hook_codex_deniega_omitir_el_gate(repo):
    r = hook(repo, "codex", "Bash", command="git -c core.hooksPath=/dev/null commit -m x")
    assert deniega_codex(r)


COMMIT_SIN_GIT_COMMIT = [
    'git reset --soft $(git commit-tree "HEAD^{tree}" -p HEAD -m x)',
    "git -C . update-ref refs/heads/main abc123",
    "git update-ref HEAD abc123",
]


@pytest.mark.parametrize("orden", COMMIT_SIN_GIT_COMMIT)
@pytest.mark.parametrize("herramienta", ["Bash", "PowerShell"])
def test_hook_deniega_el_commit_hecho_sin_git_commit(repo, herramienta, orden):
    """Segunda revisión adversarial: commit-tree más update-ref dejaba un commit sin gate en la
    rama. El mensaje es el mismo de las otras omisiones."""
    r = hook(repo, "claude", herramienta, command=orden)
    assert r.exit_code == 2
    assert "El gate de seguridad no se omite" in r.output
    assert deniega_codex(hook(repo, "codex", "Bash", command=orden))


def test_reglas_deny_del_commit_hecho_sin_git_commit_en_bash_y_powershell():
    for orden in ("git commit-tree *", "git update-ref *HEAD*", "git update-ref *refs/heads/*",
                  "git update-ref *--stdin*", "git fast-import*"):
        for herramienta in ("Bash", "PowerShell"):
            assert f"{herramienta}({orden})" in agentes.DENY_CLAUDE
    assert not any("reset" in regla for regla in agentes.DENY_CLAUDE)


def test_hook_registra_el_intento(repo):
    hook(repo, "claude", "Bash", command="git commit -n -m x")
    eventos = (repo.raiz / ".git/basalto/eventos.jsonl").read_text(encoding="utf-8")
    assert "evasion-denegada" in eventos


def test_hook_fuera_de_un_repositorio_no_interviene(tmp_path):
    llamada = {"cwd": str(tmp_path), "tool_name": "Bash",
               "tool_input": {"command": "git commit --no-verify"}}
    r = runner.invoke(app, ["hook", "claude", "pre-tool-use"], input=json.dumps(llamada))
    assert r.exit_code == 0


def test_rutas_del_parche_incluye_movimientos():
    parche = ("*** Begin Patch\n*** Update File: a.py\n*** Move to: .basalto/x\n"
              "*** Delete File: b.py\n*** End Patch")
    assert agentes.rutas_del_parche(parche) == ["a.py", ".basalto/x", "b.py"]


# ----- ADR-0009: hooks retirados, hooks que cambian, skills por agente -----


def registro_vacio(repo) -> dict:
    from basalto import instalar
    return instalar.leer_registro(repo.raiz)


# Lo que instalaban las versiones con reinyección tras compactar.
SESION_ANTERIOR = {
    ".claude/settings.json": {"matcher": "compact", "hooks": [{
        "type": "command", "command": "basalto", "args": ["hook", "claude", "session-start"],
        "timeout": 30}]},
    ".codex/hooks.json": {"matcher": "^compact$", "hooks": [{
        "type": "command", "command": "basalto hook codex session-start", "timeout": 30,
        "statusMessage": "basalto recuerda las restricciones de seguridad"}]},
}
AGENTE_DE = {".claude/settings.json": "claude", ".codex/hooks.json": "codex"}


def test_init_no_instala_hooks_de_sesion(repo):
    """ADR-0009, punto 8: sin reinyección. Solo el filtro y el feedback temprano (ADR-0016)."""
    registro = registro_vacio(repo)
    agentes.instalar(repo.raiz, "claude", registro)
    agentes.instalar(repo.raiz, "codex", registro)
    # En Claude Code el feedback tras la shell va además en el evento de las órdenes que fallan
    # (ADR-0033, punto 7).
    eventos = {"claude": ["PreToolUse", "PostToolUse", "PostToolUseFailure"],
               "codex": ["PreToolUse", "PostToolUse"]}
    for archivo, agente in AGENTE_DE.items():
        assert list(leer(repo, archivo)["hooks"]) == eventos[agente]
        assert "hooks.SessionStart" not in registro["entradas_agregadas"][archivo]


@pytest.mark.parametrize("archivo", list(AGENTE_DE))
@pytest.mark.parametrize("con_propio", [False, True])
def test_init_quita_el_hook_de_reinyeccion_de_una_instalacion_anterior(repo, archivo, con_propio):
    """Un init sobre una instalación anterior quita el hook del archivo y del registro, y deja los
    hooks propios del mismo evento."""
    propio = {"matcher": "startup", "hooks": [{"type": "command", "command": "echo propio"}]}
    anterior = SESION_ANTERIOR[archivo]
    assert agentes.es_hook_de_basalto(anterior)
    sesion = [anterior, propio] if con_propio else [anterior]
    repo.escribir(archivo, json.dumps({"hooks": {"SessionStart": sesion}}))
    registro = registro_vacio(repo)
    registro["entradas_agregadas"][archivo] = {"hooks.SessionStart": [anterior]}
    agentes.instalar(repo.raiz, AGENTE_DE[archivo], registro)
    hooks = leer(repo, archivo)["hooks"]
    assert hooks.get("SessionStart") == ([propio] if con_propio else None)
    assert "hooks.SessionStart" not in registro["entradas_agregadas"][archivo]
    assert agentes.faltantes(repo.raiz, registro) == []


@pytest.mark.parametrize("agente,archivo,evento,hook_", [
    ("claude", ".claude/settings.json", "PreToolUse", agentes.HOOK_CLAUDE),
    ("codex", ".codex/hooks.json", "PreToolUse", agentes.HOOK_CODEX),
])
def test_reinstalar_reemplaza_un_hook_de_basalto_que_cambio(repo, agente, archivo, evento,
                                                           hook_):
    """Con la igualdad exacta, un init tras cambiar la definición del hook sumaba otra entrada, y
    `check` seguía buscando la anterior."""
    propio = {"matcher": "Bash", "hooks": [{"type": "command", "command": "echo propio"}]}
    anterior = json.loads(json.dumps(hook_))
    anterior["hooks"][0]["timeout"] = 5
    repo.escribir(archivo, json.dumps({"hooks": {evento: [anterior, propio]}}))
    registro = registro_vacio(repo)
    registro["entradas_agregadas"][archivo] = {f"hooks.{evento}": [anterior]}
    agentes.instalar(repo.raiz, agente, registro)
    agentes.instalar(repo.raiz, agente, registro)
    assert leer(repo, archivo)["hooks"][evento] == [hook_, propio]
    assert registro["entradas_agregadas"][archivo][f"hooks.{evento}"] == [hook_]
    assert agentes.faltantes(repo.raiz, registro) == []


@pytest.mark.parametrize("agente,archivo,hook_,matcher", [
    ("claude", ".claude/settings.json", agentes.HOOK_CLAUDE_POST,
     "Edit|Write|NotebookEdit|MultiEdit"),
    ("codex", ".codex/hooks.json", agentes.HOOK_CODEX_POST, "^apply_patch$"),
])
def test_una_instalacion_con_el_matcher_anterior_queda_incompleta(repo, agente, archivo, hook_,
                                                                  matcher):
    """ADR-0033: el PostToolUse de una versión anterior no sigue a las órdenes de shell. Aunque
    el archivo y el registro coincidan entre sí, a la instalación le falta el hook vigente, hasta
    que `init` lo reemplaza."""
    registro = registro_vacio(repo)
    registro["agentes"] = [agente]
    agentes.instalar(repo.raiz, agente, registro)
    assert agentes.faltantes(repo.raiz, registro) == []
    anterior = json.loads(json.dumps(hook_))
    anterior["matcher"] = matcher
    datos = leer(repo, archivo)
    datos["hooks"]["PostToolUse"] = [anterior]
    repo.escribir(archivo, json.dumps(datos))
    registro["entradas_agregadas"][archivo]["hooks.PostToolUse"] = [anterior]
    assert agentes.faltantes(repo.raiz, registro) == [f"{archivo}: hook PostToolUse de basalto"]
    agentes.instalar(repo.raiz, agente, registro)
    assert agentes.faltantes(repo.raiz, registro) == []
    # Un registro que no anota sus agentes los dice igual, por el archivo de sus hooks.
    datos["hooks"]["PostToolUse"] = [anterior]
    repo.escribir(archivo, json.dumps(datos))
    registro["entradas_agregadas"][archivo]["hooks.PostToolUse"] = [anterior]
    del registro["agentes"]
    assert agentes.faltantes(repo.raiz, registro) == [f"{archivo}: hook PostToolUse de basalto"]


def test_es_hook_de_basalto():
    assert agentes.es_hook_de_basalto(agentes.HOOK_CLAUDE)
    assert agentes.es_hook_de_basalto(agentes.HOOK_CODEX)
    assert not agentes.es_hook_de_basalto(
        {"hooks": [{"command": "echo basalto"}, {"command": "basalto hook x y"}]})
    assert not agentes.es_hook_de_basalto({"hooks": []})
    assert not agentes.es_hook_de_basalto("basalto hook")


def _cuerpo(texto: str) -> str:
    """El SKILL.md sin el frontmatter."""
    assert texto.startswith("---\n")
    return texto.split("\n---\n", 1)[1]


def test_basalto_interview_tiene_el_mismo_cuerpo_en_claude_y_en_codex():
    claude = agentes.archivos_de_skill("basalto-interview", "claude")
    codex = agentes.archivos_de_skill("basalto-interview", "codex")
    assert _cuerpo(claude["SKILL.md"]) == _cuerpo(codex["SKILL.md"])
    # Solo a pedido (ADR-0009, punto 2), cada agente a su manera.
    assert "disable-model-invocation: true" in claude["SKILL.md"].split("\n---\n")[0]
    assert "disable-model-invocation" not in codex["SKILL.md"]
    assert set(claude) == {"SKILL.md"}
    assert set(codex) == {"SKILL.md", "agents/openai.yaml"}
    assert "allow_implicit_invocation: false" in codex["agents/openai.yaml"]


def test_init_instala_las_skills_por_agente(repo):
    registro = registro_vacio(repo)
    registro["agentes"] = ["claude", "codex"]
    agentes.instalar(repo.raiz, "claude", registro)
    agentes.instalar(repo.raiz, "codex", registro)
    claude = repo.raiz / ".claude/skills/basalto-interview/SKILL.md"
    assert "disable-model-invocation: true" in claude.read_text(encoding="utf-8")
    assert (repo.raiz / ".agents/skills/basalto-interview/agents/openai.yaml").exists()
    assert not (repo.raiz / ".claude/skills/basalto-interview/claude").exists()
    assert not (repo.raiz / ".agents/skills/basalto-interview/codex").exists()
    assert ".agents/skills/basalto-interview/agents/openai.yaml" in registro["archivos_creados"]
    (repo.raiz / ".agents/skills/basalto-interview/agents/openai.yaml").unlink()
    assert agentes.faltantes(repo.raiz, registro) == [
        ".agents/skills/basalto-interview/agents/openai.yaml"]


def test_hook_claude_deniega_editar_agents_override(repo):
    for ruta in ("AGENTS.override.md", "sub/AGENTS.override.md"):
        r = hook(repo, "claude", "Write", file_path=str(repo.raiz / ruta))
        assert r.exit_code == 2, ruta
    assert "Edit(**/AGENTS.override.md)" in agentes.DENY_CLAUDE
    assert hook(repo, "claude", "Edit", file_path=str(repo.raiz / "AGENTS.md")).exit_code == 0


def test_hook_deja_correr_basalto_perfil_guardar(repo):
    for orden in ("basalto perfil guardar --archivo /tmp/perfil.yaml",
                  "basalto perfil guardar --borrador --archivo -",
                  "basalto perfil mostrar"):
        assert hook(repo, "claude", "Bash", command=orden).exit_code == 0, orden
        r = hook(repo, "codex", "Bash", command=orden)
        assert r.exit_code == 0 and r.stdout.strip() == "", orden
