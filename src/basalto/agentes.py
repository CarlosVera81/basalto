"""Integración con cada agente: hooks, reglas de permisos y skills (decisiones 1, 7 y 8;
ADR-0006, ADR-0007, punto 7, y ADR-0009, puntos 8 y 11).

Formatos según la documentación oficial leída el 2026-10-20 (fichas `anthropic2026claudecode` y
`openai2026codex`). Lo que basalto agrega a un archivo existente queda anotado en el registro
para quitarlo sin tocar lo del proyecto.
"""

import json
import re
from importlib import resources
from importlib.resources.abc import Traversable
from pathlib import Path

CLAUDE_SETTINGS = ".claude/settings.json"
CODEX_HOOKS = ".codex/hooks.json"
SKILLS = {"claude": ".claude/skills", "codex": ".agents/skills"}
NOMBRES_SKILLS = ("basalto-fix", "basalto-interview", "basalto-rule")

# Claude Code: forma exec (sin shell), así no depende de Git Bash en Windows; onFailure "block"
# hace que un hook que falla o vence bloquee la llamada (v2.1.295 o superior).
HOOK_CLAUDE = {
    "matcher": "Bash|PowerShell|Edit|Write|NotebookEdit|MultiEdit",
    "hooks": [{
        "type": "command",
        "command": "basalto",
        "args": ["hook", "claude", "pre-tool-use"],
        "timeout": 30,
        "onFailure": "block",
    }],
}
# Codex: el matcher es una expresión regular; el comando corre en una shell.
HOOK_CODEX = {
    "matcher": "^(Bash|apply_patch)$",
    "hooks": [{
        "type": "command",
        "command": "basalto hook codex pre-tool-use",
        "timeout": 30,
        "statusMessage": "basalto revisa la orden",
    }],
}
# Feedback temprano sobre lo editado (ADR-0016) y sobre lo que cambia una orden de shell
# (ADR-0033): nunca bloquea, así que sin onFailure.
HOOK_CLAUDE_POST = {
    "matcher": "Bash|PowerShell|Edit|Write|NotebookEdit|MultiEdit",
    "hooks": [{
        "type": "command",
        "command": "basalto",
        "args": ["hook", "claude", "post-tool-use"],
        "timeout": 60,
    }],
}
# Claude Code corre PostToolUse solo si la llamada termina bien; una orden de shell que sale con
# error también pudo escribir archivos, y su evento es este (ADR-0033, punto 7).
HOOK_CLAUDE_FALLA = {
    "matcher": "Bash|PowerShell",
    "hooks": [{
        "type": "command",
        "command": "basalto",
        "args": ["hook", "claude", "post-tool-use"],
        "timeout": 60,
    }],
}
HOOK_CODEX_POST = {
    "matcher": "^(Bash|apply_patch)$",
    "hooks": [{
        "type": "command",
        "command": "basalto hook codex post-tool-use",
        "timeout": 60,
        "statusMessage": "basalto revisa lo editado",
    }],
}
# Hooks que instalaron versiones anteriores y que `init` quita: la reinyección tras compactar
# (ADR-0009, punto 8). Archivo → (evento, invocación).
RETIRADOS = {
    CLAUDE_SETTINGS: ("SessionStart", (("basalto", ("hook", "claude", "session-start")),)),
    CODEX_HOOKS: ("SessionStart", (("basalto hook codex session-start", None),)),
}
# Los hooks que esta versión instala en cada agente, y en qué archivo.
_ARCHIVO_DE_HOOKS = {"claude": CLAUDE_SETTINGS, "codex": CODEX_HOOKS}
_HOOKS = {"claude": (("PreToolUse", HOOK_CLAUDE), ("PostToolUse", HOOK_CLAUDE_POST),
                     ("PostToolUseFailure", HOOK_CLAUDE_FALLA)),
          "codex": (("PreToolUse", HOOK_CODEX), ("PostToolUse", HOOK_CODEX_POST))}

# Reglas deny de Claude Code (ADR-0006). Las de Edit cubren también las redirecciones de la
# shell. Cada regla de Bash lleva su gemela de PowerShell: en Windows, un deny de Bash sin ella
# apaga la herramienta PowerShell. SKIP= no va aquí: el comparador de permisos descarta las
# asignaciones iniciales, así que lo cubre el hook. Las de `commit-tree`, `fast-import` y
# `update-ref` sobre HEAD o una rama cierran el commit hecho sin `git commit`; con opciones
# globales (`git -C . commit-tree`) no coinciden, y eso también lo cubre el hook.
_ORDENES_DENEGADAS = ("git * --no-verify*", "git commit -n *", "* core.hooksPath*",
                      "basalto uninstall*", "basalto perfil reducir*",
                      # Con comillas, ruta, .exe, `python -m` o `uv run` (ADR-0009, punto 13).
                      "*basalto* uninstall*", "*basalto* perfil reducir*",
                      "git update-ref *refs/remotes/*",
                      "git commit-tree *", "git fast-import*", "git update-ref *HEAD*",
                      "git update-ref *refs/heads/*", "git update-ref *--stdin*")
DENY_CLAUDE = [
    "Edit(/.claude/settings.json)",
    "Edit(/.claude/settings.local.json)",
    "Edit(/.claude/skills/basalto-*/**)",
    "Edit(/.agents/skills/basalto-*/**)",
    "Edit(/.codex/**)",
    "Edit(/.basalto/**)",
    "Edit(/.git/hooks/**)",
    "Edit(/.git/basalto/**)",
    "Edit(/.pre-commit-config.yaml)",
    "Edit(**/.gitleaks.toml)",
    "Edit(**/.gitleaksignore)",
    "Edit(**/.semgrepignore)",
    # Codex lee este archivo en vez de AGENTS.md (ADR-0009, punto 6).
    "Edit(**/AGENTS.override.md)",
    *[f"{herramienta}({orden})" for orden in _ORDENES_DENEGADAS
      for herramienta in ("Bash", "PowerShell")],
]


def _leer_json(archivo: Path) -> dict:
    if not archivo.exists():
        return {}
    texto = archivo.read_text(encoding="utf-8").strip()
    return json.loads(texto) if texto else {}


def _escribir_json(archivo: Path, datos: dict) -> None:
    archivo.parent.mkdir(parents=True, exist_ok=True)
    archivo.write_text(json.dumps(datos, indent=2, ensure_ascii=False) + "\n", encoding="utf-8",
                       newline="\n")


def _anotar(registro: dict, archivo: str, clave: str, valor) -> None:
    entradas = registro["entradas_agregadas"].setdefault(archivo, {}).setdefault(clave, [])
    if valor not in entradas:
        entradas.append(valor)


def _crear(repo: Path, ruta: str, registro: dict) -> Path:
    archivo = repo / ruta
    if not archivo.exists() and ruta not in registro["archivos_creados"]:
        registro["archivos_creados"].append(ruta)
    return archivo


def _invocacion(entrada) -> tuple | None:
    """Las órdenes de una entrada de hook, cada una como (command, args); None si la entrada no
    tiene la forma de un hook."""
    hooks = entrada.get("hooks") if isinstance(entrada, dict) else None
    if not isinstance(hooks, list) or not hooks or not all(isinstance(h, dict) for h in hooks):
        return None
    return tuple((h.get("command"), tuple(h["args"]) if isinstance(h.get("args"), list) else None)
                 for h in hooks)


# Lo que basalto escribe en cada versión: `basalto` con args en la forma exec de Claude Code, y la
# orden entera en la shell de Codex. Entre versiones cambian el matcher, el timeout y los mensajes.
_INVOCACIONES = ({_invocacion(e) for e in (HOOK_CLAUDE, HOOK_CODEX, HOOK_CLAUDE_POST,
                                            HOOK_CODEX_POST)}
                 | {invocacion for _, invocacion in RETIRADOS.values()})


def es_hook_de_basalto(entrada) -> bool:
    """Una entrada de hook es de basalto si su invocación es exactamente una de las que escribe
    basalto (ADR-0009, punto 13): una orden propia que nombra `basalto hook` no lo es."""
    return _invocacion(entrada) in _INVOCACIONES


def _agregar_hook(datos: dict, evento: str, entrada: dict) -> bool:
    """Deja `entrada` como la única entrada de basalto del evento: las que tienen su misma
    invocación son versiones anteriores de basalto, con otro matcher o timeout, y un `init`
    posterior las reemplaza en su lugar, en vez de sumar otra."""
    lista = datos.setdefault("hooks", {}).setdefault(evento, [])
    propias = [i for i, e in enumerate(lista) if _invocacion(e) == _invocacion(entrada)]
    if [lista[i] for i in propias] == [entrada]:
        return False
    posicion = propias[0] if propias else len(lista)
    for i in reversed(propias):
        del lista[i]
    lista.insert(min(posicion, len(lista)), entrada)
    return True


def _instalar_hook(datos: dict, registro: dict, archivo: str, evento: str, entrada: dict) -> None:
    """Agrega el hook y lo anota. Si reemplazó una versión anterior, el registro también la
    cambia: `check` buscaría la anterior y bloquearía."""
    clave = f"hooks.{evento}"
    anotadas = registro["entradas_agregadas"].get(archivo, {}).get(clave)
    if _agregar_hook(datos, evento, entrada) or anotadas:
        lista = registro["entradas_agregadas"].setdefault(archivo, {}).setdefault(clave, [])
        lista[:] = [e for e in lista if _invocacion(e) != _invocacion(entrada)] + [entrada]


def _retirar_hook(datos: dict, registro: dict, archivo: str) -> None:
    """Quita del archivo y del registro el hook que basalto ya no instala; lo que el proyecto
    agregó al mismo evento queda."""
    evento, invocacion = RETIRADOS[archivo]
    hooks = datos.get("hooks")
    lista = hooks.get(evento) if isinstance(hooks, dict) else None
    if isinstance(lista, list):
        quedan = [e for e in lista if _invocacion(e) != invocacion]
        if len(quedan) < len(lista):
            lista[:] = quedan
            if not lista:
                del hooks[evento]
    registro["entradas_agregadas"].get(archivo, {}).pop(f"hooks.{evento}", None)


def _plantillas() -> Traversable:
    return resources.files("basalto") / "plantillas" / "skills"


def _archivos(carpeta: Traversable, prefijo: str = "") -> dict[str, str]:
    salida = {}
    for hijo in carpeta.iterdir():
        if hijo.name.startswith((".", "__")):
            continue
        ruta = f"{prefijo}{hijo.name}"
        if hijo.is_dir():
            salida |= _archivos(hijo, ruta + "/")
        else:
            salida[ruta] = hijo.read_text(encoding="utf-8")
    return salida


def archivos_de_skill(nombre: str, agente: str, idioma: str = "es") -> dict[str, str]:
    """Ruta relativa → texto de la skill para `agente`. `plantillas/skills/<nombre>/<idioma>/`
    tiene el texto, en el idioma del registro (ADR-0010, punto 9); las carpetas `claude/` y
    `codex/` agregan archivos para ese agente, y su `frontmatter.yaml` se suma al del SKILL.md
    (ADR-0009, punto 2: la entrevista se invoca solo a pedido, y cada agente lo declara a su
    manera)."""
    carpeta = _plantillas() / nombre
    textos = _archivos(carpeta / idioma)
    propias = _archivos(carpeta / agente) if (carpeta / agente).is_dir() else {}
    extra = propias.pop("frontmatter.yaml", "")
    if not textos.get("SKILL.md", "").startswith("---\n"):
        raise FileNotFoundError(f"la plantilla de la skill {nombre} en {idioma} no tiene SKILL.md")
    if extra:
        cabecera, cuerpo = textos["SKILL.md"].split("\n---\n", 1)
        textos["SKILL.md"] = f"{cabecera}\n{extra.rstrip()}\n---\n{cuerpo}"
    return textos | propias


def _skills(agente: str, idioma: str = "es") -> dict[str, str]:
    """Ruta en el repositorio → texto, de todas las skills de basalto para `agente`."""
    if agente not in SKILLS:
        return {}
    return {f"{SKILLS[agente]}/{nombre}/{ruta}": texto for nombre in NOMBRES_SKILLS
            for ruta, texto in sorted(archivos_de_skill(nombre, agente, idioma).items())}


def _rutas_de_skills(agente: str) -> list[str]:
    return list(_skills(agente))


def rutas_de_adopcion(agente: str) -> list[str]:
    """Lo que `init` escribe para `agente`, con cada skill como carpeta: va al commit de
    adopción."""
    configuracion = {"claude": [CLAUDE_SETTINGS], "codex": [CODEX_HOOKS]}.get(agente, [])
    skills = [f"{SKILLS[agente]}/{nombre}" for nombre in NOMBRES_SKILLS] if agente in SKILLS else []
    return configuracion + skills


def conflictos(repo: Path, agente: str, registro: dict) -> list[str]:
    """Skills con el nombre de las de basalto que ya existen y no las puso basalto."""
    salida = []
    for ruta, texto in _skills(agente, _idioma(registro)).items():
        archivo = repo / ruta
        if (archivo.exists() and ruta not in registro["archivos_creados"]
                and archivo.read_text(encoding="utf-8", errors="replace") != texto):
            salida.append(ruta)
    return salida


def _idioma(registro: dict) -> str:
    return registro.get("idioma", "es")


def _instalar_skills(repo: Path, agente: str, registro: dict) -> None:
    for ruta, texto in _skills(agente, _idioma(registro)).items():
        archivo = _crear(repo, ruta, registro)
        archivo.parent.mkdir(parents=True, exist_ok=True)
        archivo.write_text(texto, encoding="utf-8", newline="\n")


def _instalar_claude(repo: Path, registro: dict) -> None:
    archivo = _crear(repo, CLAUDE_SETTINGS, registro)
    datos = _leer_json(archivo)
    deny = datos.setdefault("permissions", {}).setdefault("deny", [])
    for regla in DENY_CLAUDE:
        if regla not in deny:
            deny.append(regla)
            _anotar(registro, CLAUDE_SETTINGS, "permissions.deny", regla)
    for evento, entrada in _HOOKS["claude"]:
        _instalar_hook(datos, registro, CLAUDE_SETTINGS, evento, entrada)
    _retirar_hook(datos, registro, CLAUDE_SETTINGS)
    _escribir_json(archivo, datos)
    _instalar_skills(repo, "claude", registro)


def _instalar_codex(repo: Path, registro: dict) -> None:
    archivo = _crear(repo, CODEX_HOOKS, registro)
    datos = _leer_json(archivo)
    _instalar_hook(datos, registro, CODEX_HOOKS, "PreToolUse", HOOK_CODEX)
    _instalar_hook(datos, registro, CODEX_HOOKS, "PostToolUse", HOOK_CODEX_POST)
    _retirar_hook(datos, registro, CODEX_HOOKS)
    _escribir_json(archivo, datos)
    _instalar_skills(repo, "codex", registro)


def instalar(repo: Path, agente: str, registro: dict) -> None:
    """Instala la integración del agente y anota en `registro` lo que crea o agrega."""
    if agente == "claude":
        _instalar_claude(repo, registro)
    elif agente == "codex":
        _instalar_codex(repo, registro)


def _lista(datos, seccion: str, clave: str) -> list:
    """`datos[seccion][clave]` si es una lista; vacía si el archivo tiene otra forma."""
    valor = datos.get(seccion) if isinstance(datos, dict) else None
    valor = valor.get(clave) if isinstance(valor, dict) else None
    return valor if isinstance(valor, list) else []


def faltantes(repo: Path, registro: dict) -> list[str]:
    """Lo que el registro dice que basalto instaló para los agentes y ya no está (ADR-0006: `check`
    verifica que las reglas sigan; ADR-0007, punto 11)."""
    salida = []
    for ruta, claves in registro.get("entradas_agregadas", {}).items():
        archivo = repo / ruta
        try:
            datos = _leer_json(archivo)
        except (OSError, ValueError):
            datos = {}
        deny = _lista(datos, "permissions", "deny")
        salida += [f"{ruta}: regla deny {regla}" for regla in claves.get("permissions.deny", [])
                   if regla not in deny]
        for clave, entradas in claves.items():
            if not clave.startswith("hooks."):
                continue
            evento = clave.removeprefix("hooks.")
            hooks = _lista(datos, "hooks", evento)
            salida += [f"{ruta}: hook {evento} de basalto" for entrada in entradas
                       if entrada not in hooks]
    anotados = list(registro.get("agentes", []))
    for agente in anotados:
        salida += [ruta for ruta in _rutas_de_skills(agente) if not (repo / ruta).exists()]
    # Un registro sin `agentes` (o al que le falta uno) también dice a quién se le instalaron
    # hooks: por el archivo en que quedaron.
    con_hooks = [agente for agente, ruta in _ARCHIVO_DE_HOOKS.items()
                 if any(clave.startswith("hooks.")
                        for clave in registro.get("entradas_agregadas", {}).get(ruta, {}))]
    for agente in dict.fromkeys(anotados + con_hooks):
        # Los hooks que esta versión instala, aunque el registro anote los de una anterior: con
        # otro matcher, una instalación vieja no cubre lo que cubre la actual (ADR-0033).
        ruta = _ARCHIVO_DE_HOOKS.get(agente)
        if ruta is None:
            continue
        try:
            datos = _leer_json(repo / ruta)
        except (OSError, ValueError):
            datos = {}
        salida += [f"{ruta}: hook {evento} de basalto" for evento, entrada in _HOOKS[agente]
                   if entrada not in _lista(datos, "hooks", evento)]
    return list(dict.fromkeys(salida))


def _vacio(valor) -> bool:
    if isinstance(valor, dict):
        return all(_vacio(v) for v in valor.values())
    if isinstance(valor, list):
        return all(_vacio(v) for v in valor)
    return False


def desinstalar(repo: Path, registro: dict) -> None:
    """Quita lo que basalto agregó; lo que ya era del proyecto, o lo que el proyecto agregó después
    a un archivo creado por basalto, queda."""
    vacios = set()
    for ruta, claves in registro.get("entradas_agregadas", {}).items():
        archivo = repo / ruta
        if not archivo.exists():
            continue
        datos = _leer_json(archivo)
        for clave, entradas in claves.items():
            seccion, _, nombre = clave.partition(".")
            contenedor = datos.get(seccion)
            lista = contenedor.get(nombre) if isinstance(contenedor, dict) else None
            if not isinstance(lista, list):
                continue
            quitadas = [e for e in entradas if e in lista]
            for entrada in quitadas:
                lista.remove(entrada)
            # Lo que basalto dejó vacío al quitar lo suyo se borra, para devolver el archivo como
            # estaba (la sección de un evento o hooks que agregó él).
            if quitadas and not lista:
                del contenedor[nombre]
                if not contenedor:
                    del datos[seccion]
        _escribir_json(archivo, datos)
        if _vacio(datos):
            vacios.add(ruta)
    for ruta in registro.get("archivos_creados", []):
        if ruta in registro.get("entradas_agregadas", {}) and ruta not in vacios:
            continue  # el proyecto agregó contenido propio después
        archivo = repo / ruta
        archivo.unlink(missing_ok=True)
        # Borra los directorios que quedan vacíos hasta la raíz del repositorio.
        padre = archivo.parent
        while padre != repo and padre.exists() and not any(padre.iterdir()):
            padre.rmdir()
            padre = padre.parent


def avisos(agentes: list[str]) -> list[str]:
    salida = []
    if "claude" in agentes:
        salida.append("Claude Code: acepta el diálogo de confianza del proyecto; los hooks no "
                      "corren antes. El hook necesita Claude Code v2.1.295 o superior "
                      "(onFailure).")
    if "codex" in agentes:
        salida.append("Codex: marca el proyecto como de confianza y revisa y confía los hooks de "
                      "basalto (PreToolUse y PostToolUse) con /hooks; sin eso, Codex no los "
                      "ejecuta. Un hook nuevo o cambiado se vuelve a confiar, porque Codex los "
                      "confía por hash.")
    return salida


# ----- Lectura de las llamadas que reciben los hooks -----

_ARCHIVO_DEL_PARCHE = re.compile(
    r"^\*\*\* (?:Add|Update|Delete) File: (.+)$|^\*\*\* Move to: (.+)$", re.MULTILINE)


def rutas_del_parche(parche: str) -> list[str]:
    """Rutas que toca un apply_patch de Codex."""
    return [(a or b).strip() for a, b in _ARCHIVO_DEL_PARCHE.findall(parche)]


def leer_llamada(agente: str, datos: dict) -> tuple[str | None, list[str]]:
    """Orden de shell y rutas de archivo de una llamada PreToolUse."""
    herramienta = datos.get("tool_name", "")
    entrada = datos.get("tool_input") or {}
    if agente == "codex" and herramienta == "apply_patch":
        return None, rutas_del_parche(str(entrada.get("command", "")))
    if herramienta in ("Bash", "PowerShell", "exec_command", "shell"):
        orden = entrada.get("command", "")
        if isinstance(orden, list):
            orden = " ".join(map(str, orden))
        return str(orden), []
    rutas = [entrada[c] for c in ("file_path", "notebook_path") if isinstance(entrada.get(c), str)]
    rutas += [e["file_path"] for e in entrada.get("edits", []) if isinstance(e, dict)
              and isinstance(e.get("file_path"), str)]
    return None, rutas
