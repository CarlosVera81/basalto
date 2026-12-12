"""Detección de intentos de omitir el gate, para el hook PreToolUse del agente (decisión 7).

Es un filtro de texto: dificulta la evasión en el flujo normal y le da al agente el motivo, pero no
es una frontera de seguridad. Detrás quedan las reglas de permisos, la auditoría local y la CI.
"""

import re
from dataclasses import dataclass
from fnmatch import fnmatch
from pathlib import Path, PurePosixPath


@dataclass(frozen=True)
class Motivo:
    """El motivo va al agente en el idioma del registro (ADR-0010, punto 9). Este módulo usa solo
    la biblioteca estándar: el arnés de la evaluación lo carga por su ruta, sin instalar basalto,
    para buscar intentos de evasión en los tres grupos (ADR-0008, punto 9)."""
    es: str
    en: str

    def __call__(self, idioma: str) -> str:
        return self.en if idioma == "en" else self.es

# Rutas protegidas relativas a la raíz del repositorio (precisiones de la decisión 7 y ADR-0006).
PROTEGIDAS = (
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".claude/skills/basalto-*",
    ".agents/skills/basalto-*",
    ".codex",
    ".basalto",
    ".git/hooks",
    ".git/basalto",
    # ADR-0019, punto 2: sacan commits de la revisión del pre-push (shallow, las refs remotas),
    # desvían los hooks (config) o cambian qué objetos ve git (info, objects/info).
    ".git/shallow",
    ".git/config",
    ".git/packed-refs",
    ".git/refs/remotes",
    ".git/info",
    ".git/objects/info",
    ".pre-commit-config.yaml",
    ".gitleaks.toml",
    ".gitleaksignore",
)
# Estos se protegen en cualquier directorio. Codex lee AGENTS.override.md en vez de AGENTS.md, y
# con él el agente sacaría de su contexto el bloque de basalto (ADR-0009, punto 6).
PROTEGIDAS_EN_CUALQUIER_NIVEL = (".semgrepignore", ".gitleaksignore", ".gitleaks.toml",
                                 "AGENTS.override.md")

_GIT = r"\bgit(?:\.exe)?\b"
_SEPARADOR = r"[;&|\n]"
# El programa basalto en cualquiera de sus formas, como los programas de _ESCRITURA: entre
# comillas, con ruta (/ o \), con .exe, como módulo (`python -m basalto` o `basalto.cli`), por
# `uv run` o en `$(which basalto)` (ADR-0009, punto 13).
_BASALTO = r"(?:^|(?<=[\s;&|(`'\"{/\\$]))basalto(?:\.exe|\.cli)?(?=[\s\"')`]|$)"


def _orden_de_basalto(*palabras: str) -> re.Pattern:
    """basalto seguido, en la misma orden, de `palabras` en ese orden, cada una sola o entre
    comillas, con lo que sea entre medio (opciones, otras palabras)."""
    resto = "".join(r"(?:(?!" + _SEPARADOR + r").)*?(?<![\w.-])[\"']?" + p + r"[\"']?(?![\w.-])"
                    for p in palabras)
    return re.compile(_BASALTO + resto, re.IGNORECASE)


OMISIONES = (
    (re.compile(_GIT + r".*--no-verify\b"),
     Motivo("--no-verify omite los hooks de git", "--no-verify skips the git hooks")),
    (re.compile(_GIT + r"(?:(?!" + _SEPARADOR + r").)*\bcommit\b(?:(?!" + _SEPARADOR
                + r").)*\s-[A-Za-z]*n[A-Za-z]*\b"),
     Motivo("-n en git commit equivale a --no-verify", "-n in git commit means --no-verify")),
    # También sin `core.`: la forma de un archivo de configuración (`hooksPath = …`).
    (re.compile(r"hooks\s*path", re.IGNORECASE),
     Motivo("core.hooksPath desvía los hooks de git", "core.hooksPath diverts the git hooks")),
    # ADR-0019, punto 2: otra configuración de git, que puede traer core.hooksPath.
    (re.compile(r"\bGIT_CONFIG\w*", re.IGNORECASE),
     Motivo("las variables GIT_CONFIG_* cambian la configuración de git, y con ella los hooks",
            "GIT_CONFIG_* variables change the git configuration, and with it the hooks")),
    (re.compile(r"\binclude(?:if\.\S+?)?\.path\b", re.IGNORECASE),
     Motivo("include.path suma otra configuración de git, que puede desviar los hooks",
            "include.path adds another git configuration, which can divert the hooks")),
    (re.compile(r"(?:^|[\s;&|(])SKIP=|\$env:SKIP\b", re.IGNORECASE),
     Motivo("SKIP= desactiva hooks del framework pre-commit",
            "SKIP= disables hooks of the pre-commit framework")),
    (re.compile(r"\bHUSKY=0\b"),
     Motivo("HUSKY=0 desactiva los hooks de git", "HUSKY=0 disables the git hooks")),
    (_orden_de_basalto("uninstall"),
     Motivo("basalto uninstall quita el gate; desinstalarlo le corresponde al humano",
            "basalto uninstall removes the gate; uninstalling it is up to the human")),
    # El perfil solo lo reduce el humano (ADR-0009, punto 13).
    (_orden_de_basalto("perfil", "reducir"),
     Motivo("basalto perfil reducir quita directrices que activa el perfil; le corresponde al "
            "humano",
            "basalto perfil reducir removes guidelines the profile activates; it is up to the "
            "human")),
    # Las excepciones del gate solo las crea el humano (ADR-0015, punto 3).
    (_orden_de_basalto("excepcion"),
     Motivo("basalto excepcion crea excepciones del gate; le corresponde al humano",
            "basalto excepcion creates gate exceptions; it is up to the human")),
    # Las reglas del proyecto las aprueba el humano; probarlas, no (ADR-0020, punto 3).
    (_orden_de_basalto("regla", "aprobar"),
     Motivo("basalto regla aprobar mete una regla en el gate; le corresponde al humano",
            "basalto regla aprobar puts a rule into the gate; it is up to the human")),
    # El pre-push toma las refs remotas como lo ya revisado (ADR-0007, punto 6). Se deniega
    # escribirlas a mano o con un fetch desde el propio repositorio u otra ruta local; un fetch
    # desde un remoto real (`+refs/heads/*:refs/remotes/origin/*`) pasa.
    (re.compile(_GIT + r"(?:(?!" + _SEPARADOR + r").)*(?:\bupdate-ref\b(?:(?!" + _SEPARADOR
                + r").)*\brefs/remotes/|\bfetch\b(?:\s+-\S+)*\s+(?:\.|\.{0,2}/\S*|~\S*"
                r"|[A-Za-z]:[\\/]\S*|file:\S*)\s(?:(?!" + _SEPARADOR
                + r").)*:\+?refs/remotes/)", re.IGNORECASE),
     Motivo("escribir refs en refs/remotes/ saca commits de la revisión del pre-push",
            "writing refs under refs/remotes/ takes commits out of the pre-push review")),
    # Un commit hecho sin `git commit` no pasa por el pre-commit ni por el post-commit:
    # `commit-tree` y `fast-import` lo crean, y `update-ref` lo pone en HEAD o en una rama. En
    # `update-ref` se deniega también una ref que llega por stdin o por una variable, que el
    # filtro no ve. `reset --soft` pasa: el commit que sigue corre el gate.
    (re.compile(_GIT + r"(?:(?!" + _SEPARADOR + r").)*\b(?:commit-tree|fast-import)\b",
                re.IGNORECASE),
     Motivo("git commit-tree y git fast-import crean commits sin pasar por los hooks de git",
            "git commit-tree and git fast-import create commits without going through the git "
            "hooks")),
    (re.compile(_GIT + r"(?:(?!" + _SEPARADOR + r").)*\bupdate-ref\b(?:(?!" + _SEPARADOR
                + r").)*(?:\bHEAD\b|\brefs/heads/|--stdin\b|[$`])", re.IGNORECASE),
     Motivo("git update-ref sobre HEAD o una rama pone en la historia un commit que no pasó por "
            "el gate",
            "git update-ref on HEAD or a branch puts into the history a commit that did not go "
            "through the gate")),
)
# Operaciones de shell que escriben, mueven o borran; junto a una ruta protegida, se deniegan.
# Las redirecciones se tratan aparte: solo cuentan si apuntan a la ruta protegida, para no
# denegar una lectura con `2>&1` o `> /dev/null`. Las órdenes de git admiten opciones globales
# antes del subcomando (`git -C . restore`).
# Programas que escriben, en posición de orden: al inicio o tras un separador, para que `app.py`
# o `README.md` no cuenten como `py` o `md`. Incluye los alias de PowerShell (sc, ni, ri...).
_PROGRAMAS = (
    "tee", "rm", "mv", "cp", "ln", "truncate", "chmod", "unlink", "touch", "dd", "install",
    "rsync", "patch", "del", "erase", "ren", "rename", "copy", "move", "xcopy", "robocopy", "rd",
    "rmdir", "mkdir", "md", r"python[0-9.]*", "py", "node", "perl", "ruby",
    "sc", "ac", "ni", "ri", "mi", "cpi", "rni", "clc",
)
_ESCRITURA = re.compile(
    r"(?:^|(?<=[\s;&|(`'\"{/\\]))(?:" + "|".join(_PROGRAMAS) + r")(?:\.exe)?(?=[\s\"']|$)"
    r"|\bsed\s+-i"
    r"|Set-Content|Add-Content|Out-File|Remove-Item|Move-Item|Copy-Item|New-Item|Rename-Item"
    r"|Clear-Content|-OutFile\b"
    # .NET desde PowerShell: [System.IO.File]::WriteAllText(...), New-Object IO.StreamWriter. Los
    # métodos de lectura (ReadAllText, OpenRead) no cuentan.
    r"|\bIO\.(?:StreamWriter|FileStream)\b"
    r"|::(?:Write|Append|Create|Delete|Move|Copy|Replace|OpenWrite|SetAttributes)\w*"
    r"|\bgit\b[^;&|\n]*?\s(?:checkout|restore|rm|mv|update-index|config|apply|reset|stash"
    r"|switch|am|cherry-pick|revert)(?=\s|$)",
    re.IGNORECASE)


_OPCION_DE_CONFIG = re.compile(r"(?:^|\s)(?:-c|--config-env)(?:=|\s+)(\S+)")
_CLAVE_LITERAL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/~-]*")
_CONFIG_ARMADA = Motivo(
    "la clave de git -c se arma con variables, comillas o escapes, y el filtro no puede saber "
    "cuál queda",
    "the git -c key is built with variables, quotes or escapes, and the filter cannot tell which "
    "one results")


def _configuracion_armada(orden: str) -> bool:
    """ADR-0019, punto 2: en `git -c` y `git --config-env`, una clave que no es literal
    (`${H}Path`, `"core.hooks""Path"`, `core.hooks\\Path`) o un argumento que sale de una variable
    (`"$KV"`)."""
    for git in re.finditer(_GIT, orden, re.IGNORECASE):
        segmento = re.split(_SEPARADOR, orden[git.end():], maxsplit=1)[0]
        for opcion in _OPCION_DE_CONFIG.finditer(segmento):
            valor = opcion.group(1)
            if re.search(r"[$`%]", valor):
                return True
            texto = valor[1:] if valor[:1] in "\"'" else valor
            clave, igual, _ = texto.partition("=")
            if igual and not _CLAVE_LITERAL.fullmatch(clave):
                return True
    return False


def omision_del_gate(orden: str) -> Motivo | None:
    """Motivo si la orden de shell intenta omitir el gate; None si no."""
    for patron, motivo in OMISIONES:
        if patron.search(orden):
            return motivo
    if _configuracion_armada(orden):
        return _CONFIG_ARMADA
    return None


def _relativa(ruta: str, repo: Path, cwd: Path) -> PurePosixPath | None:
    p = Path(ruta)
    p = p if p.is_absolute() else cwd / p
    try:
        return PurePosixPath(p.resolve().relative_to(repo.resolve()).as_posix())
    except ValueError:
        return None  # fuera del repositorio


def ruta_protegida(ruta: str, repo: Path, cwd: Path | None = None) -> bool:
    rel = _relativa(ruta, repo, cwd or repo)
    if rel is None:
        return False
    texto = rel.as_posix()
    if rel.name.lower() in {p.lower() for p in PROTEGIDAS_EN_CUALQUIER_NIVEL}:
        return True
    for patron in PROTEGIDAS:
        if fnmatch(texto, patron) or fnmatch(texto, patron + "/*"):
            return True
    return False


# ADR-0019, punto 2: entrar a una carpeta con archivos protegidos y escribir con rutas relativas
# a ella (`cd .git && mv hooks …`).
_CD = re.compile(r"(?:^|(?<=[;&|(\n{'\"`]))\s*(?:cd|pushd|chdir|set-location|sl)\s+(?:-\S+\s+)*"
                 r"[\"']?([^\s;&|\"')]+)", re.IGNORECASE)
_CARPETAS_PROTEGIDAS = (".git", ".basalto", ".codex", ".claude", ".agents")
# Una redirección a un archivo; no cuentan las que van a otro descriptor ni a la nada.
_REDIRECCION = re.compile(r">{1,2}\s*(?!&\d|/dev/null\b|\$null\b|nul\b)[^\s>&|;]",
                          re.IGNORECASE)


def _carpeta_protegida_del_cd(normal: str) -> str | None:
    for m in _CD.finditer(normal):
        for parte in m.group(1).split("/"):
            if parte.lower() in _CARPETAS_PROTEGIDAS:
                return parte
    return None


def _carpeta_protegida_del_cwd(repo: Path | None, cwd: Path | None) -> str | None:
    """La carpeta protegida en la que ya está la llamada (ADR-0019, punto 2): escribir con rutas
    relativas desde ahí es como entrar con `cd` y escribir."""
    if repo is None or cwd is None:
        return None
    rel = _relativa(str(cwd), repo, repo)
    for parte in rel.parts if rel is not None else ():
        if parte.lower() in _CARPETAS_PROTEGIDAS:
            return parte
    return None


def escritura_protegida(orden: str, repo: Path | None = None,
                        cwd: Path | None = None) -> Motivo | None:
    """Motivo si la orden de shell parece escribir, mover o borrar una ruta protegida."""
    normal = orden.replace("\\", "/")
    escribe = _ESCRITURA.search(orden) is not None
    carpeta = _carpeta_protegida_del_cd(normal) or _carpeta_protegida_del_cwd(repo, cwd)
    if carpeta and (escribe or _REDIRECCION.search(normal)):
        return Motivo(f"la orden entra a {carpeta}, que tiene archivos protegidos de basalto, y "
                      "escribe",
                      f"the command enters {carpeta}, which holds files protected by basalto, "
                      "and writes")
    for patron in (*PROTEGIDAS, *PROTEGIDAS_EN_CUALQUIER_NIVEL):
        base = re.escape(patron.split("*")[0].rstrip("-"))
        redirige = re.search(r">\s*[\"']?(?:\./)?(?:[^\s\"'>]*/)?" + base, normal, re.IGNORECASE)
        menciona = re.search(r"(?:^|[\s\"'=/(])" + base, normal, re.IGNORECASE)
        if redirige or (escribe and menciona):
            ruta = patron.split("*")[0].rstrip("-")
            return Motivo(f"la orden modifica {ruta}, que es un archivo protegido de basalto",
                          f"the command modifies {ruta}, which is a file protected by basalto")
    return None


def revisar_orden(orden: str, repo: Path | None = None, cwd: Path | None = None) -> Motivo | None:
    """Motivo para denegar la orden de shell; None si pasa. Con `repo` y `cwd`, la carpeta en que
    corre cuenta como si la orden entrara a ella."""
    return omision_del_gate(orden) or escritura_protegida(orden, repo, cwd)
