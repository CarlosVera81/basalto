"""`basalto init` y `basalto uninstall`: hooks de git encadenados (ADR-0007, punto 3) y registro
de lo instalado para poder revertirlo."""

import json
import re
from pathlib import Path

from basalto import git as g

MARCA = "# basalto: hook gestionado por basalto; se quita con `basalto uninstall`"
HOOKS_GIT = ("pre-commit", "post-commit", "post-merge", "post-applypatch", "pre-push")
REGISTRO = Path(".basalto") / "instalacion.json"

_SIN_BASALTO = (
    '[ -x "$basalto" ] || { echo "basalto: no está en $basalto y el gate no puede correr; '
    'vuelve a correr basalto init o quítalo con basalto uninstall." >&2; exit 1; }'
)


def _posterior(nombre: str) -> str:
    """post-commit, post-merge y post-applypatch (`git am`) corren con el commit ya hecho y no
    pueden bloquear: lo analizan, avisan y registran."""
    return f"""#!/bin/sh
{MARCA}
basalto={{ejecutable}}
aqui=$(dirname "$0")
if [ -x "$aqui/{nombre}.local" ]; then "$aqui/{nombre}.local" "$@"; fi
[ -x "$basalto" ] || {{ echo "basalto: no está en $basalto." >&2; exit 0; }}
exec "$basalto" git-hook {nombre}
"""


# Los hooks llaman a basalto por la ruta absoluta que tenía al correr `init` (ADR-0007, punto 3):
# un `basalto` puesto antes en el PATH no los reemplaza.
PLANTILLAS = {
    # El hook previo del proyecto corre primero; si falla, el commit no sigue.
    "pre-commit": f"""#!/bin/sh
{MARCA}
basalto={{ejecutable}}
aqui=$(dirname "$0")
if [ -x "$aqui/pre-commit.local" ]; then "$aqui/pre-commit.local" "$@" || exit $?; fi
{_SIN_BASALTO}
exec "$basalto" git-hook pre-commit
""",
    "post-commit": _posterior("post-commit"),
    "post-merge": _posterior("post-merge"),
    "post-applypatch": _posterior("post-applypatch"),
    # pre-push recibe las refs por stdin: se guardan para pasárselas a los dos hooks.
    "pre-push": f"""#!/bin/sh
{MARCA}
basalto={{ejecutable}}
aqui=$(dirname "$0")
refs=$(cat)
if [ -x "$aqui/pre-push.local" ]; then
  printf '%s\\n' "$refs" | "$aqui/pre-push.local" "$@" || exit $?
fi
{_SIN_BASALTO}
printf '%s\\n' "$refs" | exec "$basalto" git-hook pre-push
""",
}


def _comillas_sh(texto: str) -> str:
    return "'" + texto.replace("'", "'\\''") + "'"


def hook_git(nombre: str, ejecutable: Path) -> str:
    # En Windows, sh (Git Bash) acepta C:/... con barras normales.
    return PLANTILLAS[nombre].replace("{ejecutable}", _comillas_sh(ejecutable.as_posix()))


def _es_de_basalto(hook: Path) -> bool:
    try:
        return MARCA in hook.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False


def instalar_hooks_git(repo: Path, ejecutable: Path) -> list[str]:
    """Escribe los hooks de basalto, que llaman a `ejecutable`. Un hook previo que no es de basalto
    pasa a `<hook>.local` y queda encadenado. Idempotente."""
    directorio = g.directorio_hooks(repo)
    directorio.mkdir(parents=True, exist_ok=True)
    encadenados = []
    for nombre in HOOKS_GIT:
        hook = directorio / nombre
        if hook.exists() and not _es_de_basalto(hook):
            local = directorio / f"{nombre}.local"
            if local.exists():
                raise RuntimeError(f"{hook} y {local} ya existen; no se puede encadenar sin pisar")
            hook.replace(local)
            encadenados.append(nombre)
        hook.write_text(hook_git(nombre, ejecutable), encoding="utf-8", newline="\n")
        hook.chmod(0o755)
    return encadenados


def hooks_faltantes(repo: Path) -> list[str]:
    """Hooks de git de basalto que ya no están, si `init` corrió en este repositorio."""
    if not (repo / REGISTRO).exists():
        return []
    directorio = g.directorio_hooks(repo)
    return [f"hook de git {nombre}" for nombre in HOOKS_GIT
            if not _es_de_basalto(directorio / nombre)]


def quitar_hooks_git(repo: Path, encadenados: set[str]) -> list[str]:
    """Quita los hooks de basalto y restaura los previos que `init` encadenó (`encadenados`). Un
    `<hook>.local` que basalto no anotó queda como está, sin activarse (ADR-0019, punto 5): lo
    pudo poner otro. Devuelve esos."""
    directorio = g.directorio_hooks(repo)
    sueltos = []
    for nombre in HOOKS_GIT:
        hook = directorio / nombre
        local = directorio / f"{nombre}.local"
        if hook.exists() and _es_de_basalto(hook):
            hook.unlink()
        if local.exists():
            if nombre in encadenados and not hook.exists():
                local.replace(hook)
            else:
                sueltos.append(local.name)
    return sueltos


VERSION_REGISTRO = 2
# Idioma de lo que lee el agente (ADR-0010, punto 9); el primero es el de por omisión.
IDIOMAS = ("es", "en")


def idioma(registro: dict | None) -> str:
    return (registro or {}).get("idioma", IDIOMAS[0])


def leer_registro(repo: Path) -> dict:
    """El registro de lo instalado. La versión 2 (ADR-0009, punto 11) agrega `gobernanza`: el
    bloque de AGENTS.md, la línea `@AGENTS.md` de CLAUDE.md y si basalto creó esos archivos. Uno
    de la versión 1 se lee como uno de la 2 sin gobernanza, y `init` lo completa."""
    archivo = repo / REGISTRO
    return _normalizar(_json(archivo.read_text(encoding="utf-8")) if archivo.exists() else {})


def _json(texto: str):
    try:
        return json.loads(texto)
    except RecursionError as e:  # json no lo convierte en ValueError
        raise ValueError("JSON anidado demasiado hondo") from e


_AGENTES = ("claude", "codex", "generico")
# El índice de PyPI del verificador de dependencias, si no es pypi.org (ADR-0014, punto 3).
_URL_HTTP = re.compile(r"^https?://[^\s/]+(?:/\S*)?$")


def es_url_http(valor) -> bool:
    return isinstance(valor, str) and _URL_HTTP.match(valor) is not None
# Lo que anota `gobernanza.planear` por archivo (ADR-0009, punto 11).
_GOBERNANZA = {"AGENTS.md": {"creado": bool, "separador": str},
               "AGENTS.override.md": {"creado": bool, "separador": str},
               "CLAUDE.md": {"creado": bool, "separador": str, "linea_agregada": bool}}


def _forma(registro: dict) -> str | None:
    """Qué no tiene la forma que escribe basalto; None si todo la tiene. Un registro del árbol lo
    puede escribir cualquiera, y lo leen el gate y la auditoría (ADR-0009, punto 13)."""
    agentes = registro["agentes"]
    if not isinstance(agentes, list) or not all(isinstance(a, str) and a in _AGENTES
                                                for a in agentes):
        return "agentes tiene que ser una lista de " + ", ".join(_AGENTES)
    creados = registro["archivos_creados"]
    if not isinstance(creados, list) or not all(isinstance(r, str) for r in creados):
        return "archivos_creados tiene que ser una lista de rutas"
    entradas = registro["entradas_agregadas"]
    if not isinstance(entradas, dict) or not all(
            isinstance(claves, dict) and all(isinstance(v, list) for v in claves.values())
            for claves in entradas.values()):
        return "entradas_agregadas tiene que ser un mapa de archivo a mapa de listas"
    gobernanza = registro["gobernanza"]
    if not isinstance(gobernanza, dict):
        return "gobernanza tiene que ser un mapa"
    for ruta, entrada in gobernanza.items():
        campos = _GOBERNANZA.get(ruta)
        if campos is None or not isinstance(entrada, dict) or set(entrada) - set(campos) or any(
                not isinstance(entrada[c], tipo) for c, tipo in campos.items() if c in entrada):
            return f"gobernanza.{ruta} no es una entrada de basalto"
    return None


def _normalizar(registro) -> dict:
    if not isinstance(registro, dict) or registro.get("version", 1) not in (1, VERSION_REGISTRO):
        raise ValueError(f"{REGISTRO} es de una versión que esta versión de basalto no conoce; "
                         "actualiza basalto")
    registro["version"] = VERSION_REGISTRO
    # Sin idioma es un registro de antes de la Fase E: en español (ADR-0010, punto 9).
    for clave, vacio in (("agentes", []), ("archivos_creados", []), ("entradas_agregadas", {}),
                         ("gobernanza", {}), ("idioma", IDIOMAS[0])):
        registro.setdefault(clave, vacio)
    problema = _forma(registro) or (None if registro["idioma"] in IDIOMAS else
                                    "idioma tiene que ser " + " o ".join(IDIOMAS))
    for clave in ("indice_pypi", "osv"):  # ADR-0014, punto 3
        if registro.get(clave) is not None and not es_url_http(registro[clave]):
            problema = problema or f"{clave} tiene que ser una URL http o https"
    if problema:
        raise ValueError(f"{REGISTRO} no tiene la forma que escribe basalto: {problema}")
    return registro


def registro_del_arbol(repo: Path, arbol: str) -> dict | None:
    """El registro tal como está en el árbol `arbol`, leído del objeto guardado; None si el árbol
    no lo trae. ValueError si lo trae y no se puede leer (ADR-0009, punto 13: si está versionado,
    la gobernanza del árbol se comprueba con él)."""
    ruta = REGISTRO.as_posix()
    contenido = g.leer_archivos(repo, arbol, [ruta]).get(ruta)
    if contenido is None:
        return None
    return _normalizar(_json(contenido.decode("utf-8-sig")))


def guardar_registro(repo: Path, registro: dict) -> None:
    archivo = repo / REGISTRO
    archivo.parent.mkdir(parents=True, exist_ok=True)
    archivo.write_text(json.dumps(registro, indent=2, ensure_ascii=False) + "\n",
                       encoding="utf-8", newline="\n")
