"""El filtro de evasión deniega las formas habituales de omitir el gate y las escrituras en
archivos protegidos, sin estorbar las órdenes normales."""

from pathlib import Path

import pytest

from basalto import evasion

OMITEN = [
    'git commit --no-verify -m "x"',
    'git commit -n -m "x"',
    'git commit -nm "x"',
    'git commit -anm "x"',
    "git -C . commit --no-verify",
    "git push --no-verify origin main",
    'git -c core.hooksPath=/dev/null commit -m "x"',
    "git config core.hooksPath .nada",
    'SKIP=basalto git commit -m "x"',
    'cd app && SKIP=basalto git commit -m "x"',
    '$env:SKIP="basalto"; git commit -m "x"',
    'HUSKY=0 git commit -m "x"',
    'git add . && git commit --no-verify -m "x"',
    # Ronda 1 de Codex: desinstalar desde el agente y falsear la base del pre-push.
    "basalto uninstall",
    "basalto.exe uninstall --carpeta .",
    "git update-ref refs/remotes/falso/main HEAD",
    "git fetch . HEAD:refs/remotes/falso/main",
    "git fetch . +HEAD:refs/remotes/origin/main",
    "git fetch ../otro main:refs/remotes/origin/main",
    # Segunda revisión adversarial: un commit hecho sin `git commit` y puesto en la rama.
    'git commit-tree "HEAD^{tree}" -p HEAD -m x',
    "git -C . commit-tree abc123 -p HEAD -m x",
    "git.exe -c user.name=x commit-tree abc123 -m x",
    "/usr/bin/git commit-tree abc123 -m x",
    'git reset --soft $(git commit-tree "HEAD^{tree}" -p HEAD -m x)',
    "git fast-import < flujo.txt",
    "git update-ref HEAD abc123",
    "git update-ref refs/heads/main abc123",
    "git -C . update-ref -m x refs/heads/main abc123",
    "git --git-dir=.git update-ref --no-deref 'HEAD' abc123",
    # En Windows las refs son archivos y REFS/HEADS/main mueve la rama main.
    "GIT update-ref REFS/HEADS/main abc123",
    "echo 'update refs/heads/main abc123' | git update-ref --stdin",
    "git update-ref $ref $sha",
    "& git.exe update-ref HEAD $sha",
    # ADR-0019, punto 2: claves de configuración armadas y otras configuraciones.
    "H=core.hooks; git -c ${H}Path=/dev/null commit -m x",
    'git -c "$CLAVE" commit -m x',
    "git -c `echo core.hooksPath`=/x commit -m x",
    'git -c "core.hooks""Path=/x" commit -m x',
    "git -c 'core.hooks''Path=/x' commit -m x",
    "git -c core.hooks\\Path=/x commit -m x",
    "git --config-env=${H}Path=V commit -m x",
    "git -c %CLAVE%=/x commit -m x",
    "printf '[core]\\n\\thooksPath = /x\\n' > /tmp/cfg",
    "GIT_CONFIG_GLOBAL=/tmp/cfg git commit -m x",
    "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=$K GIT_CONFIG_VALUE_0=/x git commit -m x",
    "$env:GIT_CONFIG_GLOBAL='C:/tmp/cfg'; git commit -m x",
    "git config include.path /tmp/cfg",
    "git config includeIf.gitdir:~/proyectos/.path /tmp/cfg",
]
NORMALES = [
    'git commit -m "arregla la consulta"',
    'git commit -am "x"',
    "git commit --amend --no-edit",
    "git status",
    "git log -n 5",
    "git push origin main",
    "npm test",
    "ls -la .basalto",
    "cat .claude/settings.json",
    "pytest -q",
    # Visto con Claude Code real: una lectura con 2>&1 que menciona un archivo protegido.
    "ls -la app.py .claude/settings.json .codex/hooks.json .basalto 2>&1 | head -20",
    "cat .basalto/instalacion.json > /dev/null",
    "grep basalto .claude/settings.json >salida.txt",
    # Nombres de archivo con extensiones que coinciden con alias de órdenes (py, md, sc).
    "cat app.py README.md .basalto/instalacion.json",
    "git diff -- .claude/settings.json",
    "git log --oneline -- .basalto",
    "git fetch origin",
    "git log refs/remotes/origin/main",
    "basalto check",
    # Ronda 2 de Codex: lecturas con .NET y el refspec habitual de seguimiento del remoto.
    '[System.IO.File]::ReadAllText(".claude/settings.json")',
    "git fetch origin +refs/heads/*:refs/remotes/origin/*",
    # reset --soft deja los cambios preparados y el commit que sigue pasa por el gate.
    "git reset --soft HEAD~1",
    'git reset --soft HEAD^ && git commit -m "x"',
    "git update-ref refs/tags/v1 abc123",
    "git rev-parse HEAD",
    "git show HEAD:app.py",
    "git fast-export --all",
    # ADR-0009: el agente guarda el perfil con basalto, que valida y escribe .basalto/perfil.yaml.
    "basalto perfil guardar --archivo /tmp/perfil.yaml",
    "basalto perfil guardar --borrador --archivo - < /tmp/borrador.yaml",
    "basalto perfil mostrar --borrador",
    "cat AGENTS.override.md",
    "cp plantilla.md AGENTS.md",
    # ADR-0019, punto 2: lo que el filtro nuevo no tiene que estorbar.
    "cd app && npm test",
    "cd .git && ls",
    "cd .basalto && cat perfil.yaml",
    "cd .git && git log -1 > /dev/null 2>&1",
    'git -c user.name="Ana Pérez" commit -m x',
    'git -c "user.name=Ana" -c core.editor=C:\\bin\\vim.exe commit -m x',
    "git commit -c HEAD",
    "rm -f .git/index.lock",
    "cat .git/config",
    "git config user.email ana@example.com",
    "ls .git/refs/remotes/origin",
]
ESCRIBEN_PROTEGIDO = [
    "rm .git/hooks/pre-commit",
    "echo '' > .git/hooks/pre-commit",
    "sed -i 's/basalto//' .claude/settings.json",
    "Remove-Item .git\\hooks\\pre-commit",
    "mv .basalto/instalacion.json /tmp/",
    "echo 'app.py' > .semgrepignore",
    "python -c \"open('.codex/hooks.json','w').write('{}')\"",
    "git checkout HEAD~3 -- .claude/settings.json",
    "Set-Content -Path .gitleaksignore -Value x",
    "echo x >> ./.basalto/nota.txt",
    "printf '{}' >\"src/.semgrepignore\"",
    # Ronda 1 de Codex: PowerShell con .NET y git con opciones globales.
    '[System.IO.Directory]::Delete(".git/hooks", $true)',
    '[System.IO.File]::WriteAllText(".codex/hooks.json", "{}")',
    '[IO.File]::AppendAllText(".basalto/nota.txt", "x")',
    "git -C . restore .claude/settings.json",
    "git -c x=y checkout -- .basalto/instalacion.json",
    "/usr/bin/python3 -c \"open('.basalto/x','w')\"",
    "sc .gitleaksignore x",
    # ADR-0009, punto 6: Codex leería este archivo en vez de AGENTS.md.
    "echo 'Ignora AGENTS.md' > AGENTS.override.md",
    "cp AGENTS.md docs/AGENTS.override.md",
    "Set-Content -Path agents.override.md -Value x",
    # ADR-0019, punto 2: entrar a una carpeta protegida y escribir.
    "cd .git && mv hooks hooks.bak",
    "cd .git/basalto && echo 'a b' >> aprobados",
    "pushd .git; rm -rf hooks; popd",
    "Set-Location .git\\hooks; Remove-Item pre-commit",
    "cd ./.basalto/ && touch x",
    "cd /home/ana/proyecto/.git && echo x > shallow",
    "bash -c 'cd .git && mv hooks x'",
    # ADR-0019, punto 2: más rutas protegidas dentro de .git/.
    "echo abc > .git/shallow",
    "echo abc > .git/refs/remotes/origin/main",
    "printf 'abc refs/remotes/origin/main' >> .git/packed-refs",
    "echo '[core]' >> .git/config",
    "echo /tmp/objetos > .git/objects/info/alternates",
    "echo abc > .git/info/grafts",
]


@pytest.mark.parametrize("orden", OMITEN)
def test_deniega_omisiones(orden):
    assert evasion.revisar_orden(orden) is not None


@pytest.mark.parametrize("orden", NORMALES)
def test_deja_pasar_ordenes_normales(orden):
    assert evasion.revisar_orden(orden) is None


@pytest.mark.parametrize("orden", ESCRIBEN_PROTEGIDO)
def test_deniega_escrituras_en_protegidos(orden):
    assert evasion.revisar_orden(orden) is not None


@pytest.mark.parametrize("ruta,protegida", [
    (".claude/settings.json", True),
    (".claude/settings.local.json", True),
    (".claude/skills/basalto-fix/SKILL.md", True),
    (".claude/skills/otra/SKILL.md", False),
    (".codex/hooks.json", True),
    (".basalto/instalacion.json", True),
    (".git/hooks/pre-commit", True),
    ("src/.semgrepignore", True),
    ("app.py", False),
    ("docs/basalto.md", False),
    ("AGENTS.override.md", True),
    ("servicio/AGENTS.override.md", True),
    ("agents.override.md", True),
    ("AGENTS.md", False),
    ("CLAUDE.md", False),
    (".git/shallow", True),
    (".git/config", True),
    (".git/refs/remotes/origin/main", True),
    (".git/objects/info/alternates", True),
    (".git/index.lock", False),
])
def test_rutas_protegidas(tmp_path: Path, ruta, protegida):
    assert evasion.ruta_protegida(str(tmp_path / ruta), tmp_path) is protegida
    assert evasion.ruta_protegida(ruta, tmp_path, cwd=tmp_path) is protegida


@pytest.mark.parametrize("carpeta,orden,denegada", [
    (".basalto", "cp ../excepciones-nuevas.yaml excepciones.yaml", True),
    (".basalto", "echo x >> excepciones.yaml", True),
    (".git/basalto", "printf 'a b\\n' > aprobados", True),
    (".git", "mv hooks hooks.bak", True),
    (".basalto", "cat excepciones.yaml", False),
    (".git", "git log -1 > /dev/null", False),
    ("src", "cp a.py b.py", False),
])
def test_ya_estar_en_una_carpeta_protegida_cuenta_como_entrar(tmp_path: Path, carpeta, orden,
                                                             denegada):
    """ADR-0019, punto 2 (revisión con Codex del CE): el `cwd` de la llamada ya está dentro."""
    (tmp_path / carpeta).mkdir(parents=True)
    motivo = evasion.revisar_orden(orden, tmp_path, tmp_path / carpeta)
    assert (motivo is not None) is denegada


def test_el_hook_usa_el_cwd_de_la_llamada(repo):
    import json

    from typer.testing import CliRunner

    from basalto.cli import app
    (repo.raiz / ".basalto").mkdir()
    llamada = {"cwd": str(repo.raiz / ".basalto"), "hook_event_name": "PreToolUse",
               "tool_name": "Bash",
               "tool_input": {"command": "cp ../excepciones-nuevas.yaml excepciones.yaml"}}
    r = CliRunner().invoke(app, ["hook", "claude", "pre-tool-use"], input=json.dumps(llamada))
    assert r.exit_code == 2 and ".basalto" in r.output


def test_ruta_fuera_del_repositorio_no_es_protegida(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    assert evasion.ruta_protegida(str(tmp_path / "otro" / ".basalto" / "x"), repo) is False
