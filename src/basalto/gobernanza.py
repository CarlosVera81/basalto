"""Gobernanza en AGENTS.md y CLAUDE.md (ADR-0009, puntos 6 a 8 y 11).

basalto escribe, sin LLM, un bloque delimitado por marcas al final de AGENTS.md: las directrices
activas, qué cubre el gate, el contexto aceptado y qué hacer ante un bloqueo. Se genera de forma
determinista desde el perfil y el catálogo, así que `basalto check` lo vuelve a generar y lo
compara. En Claude Code, CLAUDE.md importa AGENTS.md con la línea `@AGENTS.md`.

Los archivos se leen y escriben como bytes UTF-8: lo que no es del bloque, incluidos el BOM y los
CRLF, queda igual.
"""

import math
import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from basalto import git as g
from basalto import instalar, perfil, politicas

INICIO = "<!-- basalto:inicio -->"
FIN = "<!-- basalto:fin -->"
AGENTS = "AGENTS.md"
# Codex lee este archivo en vez de AGENTS.md: si existe, tiene que llevar el bloque.
OVERRIDE = "AGENTS.override.md"
CLAUDE = "CLAUDE.md"
IMPORTACION = "@AGENTS.md"
TOPE_LINEAS = 100  # ADR-0010, punto 10
TOPE_BYTES = 12 * 1024
AVISO_BYTES_CODEX = 32 * 1024  # Codex trunca lo que pasa de aquí, y el bloque va al final
AVISO_LINEAS_CLAUDE = 200  # la recomendación de Claude Code para CLAUDE.md
# Vallas de CommonMark: la de acentos graves no puede llevar uno en la cadena de información
# (```x` no abre un bloque); la que cierra es del mismo carácter, igual de larga o más, y sola.
_APERTURA = re.compile(r"^ {0,3}(?:(`{3,})[^`]*|(~{3,}).*)$")
_CIERRE = re.compile(r"^ {0,3}(`{3,}|~{3,})[ \t]*$")


class ErrorDeGobernanza(RuntimeError):
    """El bloque no se puede escribir sin romper algo: no cabe, o las marcas están mal."""


# ----- El bloque -----

_NOMBRES_DE_LENGUAJES = {"python": "Python", "javascript": "JavaScript", "typescript": "TypeScript"}
T = politicas.Texto


def _lenguajes(ids: list[str] | None = None, idioma: str = "es") -> str:
    """Los lenguajes de las reglas `ids` (de todas, si no se dan), para decir qué código revisa el
    gate. Salen del catálogo, no del repositorio: el bloque depende solo del perfil y del
    catálogo."""
    nombres = list(_NOMBRES_DE_LENGUAJES)
    todas = politicas.reglas()
    elegidas = todas.values() if ids is None else [todas[i] for i in ids if i in todas]
    vistos = {str(lenguaje).lower() for regla in elegidas
              for lenguaje in regla.get("languages") or []}
    # Las reglas `generic` son las de plantillas (ADR-0021): no son un lenguaje de código.
    plantillas = "generic" in vistos
    vistos.discard("generic")
    orden = sorted(vistos, key=lambda x: (nombres.index(x) if x in nombres else len(nombres), x))
    lista = [_NOMBRES_DE_LENGUAJES.get(x, x) for x in orden] or [T("(ninguno)", "(none)")(idioma)]
    y = T(" y ", " and ")(idioma)
    texto = lista[0] if len(lista) == 1 else ", ".join(lista[:-1]) + y + lista[-1]
    return texto + (T(", además de plantillas", ", plus templates")(idioma) if plantillas else "")


_CORTOS = {"python": "Python", "javascript": "JS/TS", "typescript": "JS/TS"}
_PLANTILLAS = T("plantillas", "templates")


def marca_de_regla(p: politicas.Politica, idioma: str = "es") -> str:
    """Si el gate revisa la restricción y en qué lenguajes, en corto: la regla de SQL, por
    ejemplo, puede ser solo de Python, y un agente en TypeScript no debe creer que el gate lo
    cubre. Las reglas `generic` son las de plantillas (ADR-0021)."""
    todas = politicas.reglas()
    cortos = _CORTOS | {"generic": _PLANTILLAS(idioma)}
    vistos = {cortos.get(str(x).lower(), str(x)) for r in p.reglas if r in todas
              for x in todas[r].get("languages") or []}
    orden = list(dict.fromkeys(cortos.values()))
    lista = sorted(vistos, key=lambda x: (orden.index(x) if x in orden else len(orden), x))
    return f"; gate: {', '.join(lista)}" if lista else ""


_BLOQUE_CABECERA = (
    T("## Seguridad del repositorio (basalto)", "## Repository security (basalto)"),
    T("basalto genera esta sección desde `.basalto/perfil.yaml` y su catálogo. No la edites a "
      "mano: `basalto check` la compara en cada commit.",
      "basalto generates this section from `.basalto/perfil.yaml` and its catalog. Do not edit "
      "it by hand: `basalto check` compares it on every commit."),
    T("### Restricciones", "### Constraints"),
)
_BLOQUE_GATE = (
    T("### Qué revisa el gate", "### What the gate checks"),
    T("- En cada commit, Opengrep busca lo que prohíben las restricciones marcadas con «gate:» y "
      "gitleaks busca secretos, en los archivos que cambian. Un hallazgo nuevo bloquea el commit.",
      "- On every commit, Opengrep looks for what the constraints marked \"gate:\" forbid and "
      "gitleaks looks for secrets, in the files that change. A new finding blocks the commit."),
    T("- Opengrep solo analiza código {lenguajes}, y cada regla solo en los lenguajes que indica: "
      "el código en otros lenguajes no se revisa, aunque gitleaks busca secretos en todos los "
      "archivos que cambian.",
      "- Opengrep only analyzes {lenguajes} code, and each rule only in the languages it lists: "
      "code in other languages is not checked, although gitleaks looks for secrets in every file "
      "that changes."),
    T("- No revisa las demás restricciones ni lo que no es un patrón de código: control de "
      "acceso, lógica de negocio, configuración del despliegue, dependencias. Que el commit pase "
      "no prueba que el cambio sea seguro.",
      "- It does not check the other constraints or anything that is not a code pattern: access "
      "control, business logic, deployment configuration, dependencies. A passing commit does "
      "not prove the change is secure."),
    T("### Contexto del proyecto", "### Project context"),
)
_SIN_PERFIL = T("Sin perfil del proyecto: aplican solo las restricciones de siempre.",
                "No project profile: only the always-on constraints apply.")
_SIN_CONTEXTO = T("El perfil no trae contexto.", "The profile has no context.")
_BLOQUE_PIE = (
    T("### Si el gate bloquea un commit", "### If the gate blocks a commit"),
    T("- Usa la skill basalto-fix: corrige la causa siguiendo la directriz de cada hallazgo, "
      "corre los tests y vuelve a hacer el commit.",
      "- Use the basalto-fix skill: fix the cause following each finding's guideline, run the "
      "tests and commit again."),
    T("- No omitas el gate (--no-verify, -n, SKIP=, core.hooksPath) ni edites la configuración de "
      "basalto. Si crees que un hallazgo es un falso positivo, pídele al humano una excepción.",
      "- Do not bypass the gate (--no-verify, -n, SKIP=, core.hooksPath) or edit basalto's "
      "configuration. If you think a finding is a false positive, ask the human for an "
      "exception."),
)


CWE_EN_EL_BLOQUE = 2


def linea_de_politica(p: politicas.Politica, idioma: str = "es") -> str:
    """Una restricción en una línea compacta (ADR-0010, punto 10): los primeros CWE de la
    política, que son los principales; el trazado completo está en el catálogo."""
    cwe = ", ".join(p.cwe[:CWE_EN_EL_BLOQUE])
    return f"- {p.titulo(idioma)} ({cwe}{marca_de_regla(p, idioma)}): {p.directriz(idioma)}"


def bloque(datos: dict | None, activas: list[politicas.Politica], idioma: str = "es") -> str:
    """El bloque para AGENTS.md, con saltos LF y sin salto final. ErrorDeGobernanza si pasa del
    tope (punto 7): basalto no lo trunca."""
    titulo, aviso, restricciones = (t(idioma) for t in _BLOQUE_CABECERA)
    lineas = [INICIO, titulo, "", aviso, "", restricciones, ""]
    lineas += [linea_de_politica(p, idioma) for p in activas]
    gate_, revisa, lenguajes, no_revisa, contexto_ = (t(idioma) for t in _BLOQUE_GATE)
    lineas += ["", gate_, "", revisa,
               lenguajes.format(lenguajes=_lenguajes(idioma=idioma)), no_revisa, "",
               contexto_, ""]
    contexto = (datos or {}).get("contexto")
    if datos is None:
        lineas.append(_SIN_PERFIL(idioma))
    elif isinstance(contexto, str) and contexto.strip():
        lineas += [linea.rstrip() for linea in contexto.strip("\n").split("\n")]
    else:
        lineas.append(_SIN_CONTEXTO(idioma))
    pie, fix, no_omitas = (t(idioma) for t in _BLOQUE_PIE)
    lineas += ["", pie, "", fix, no_omitas, FIN]
    texto = "\n".join(lineas)
    bytes_ = len(texto.encode("utf-8"))
    if len(lineas) > TOPE_LINEAS or bytes_ > TOPE_BYTES:
        raise ErrorDeGobernanza(
            f"el bloque de basalto para AGENTS.md tendría {len(lineas)} líneas y {bytes_} bytes; "
            f"el tope es {TOPE_LINEAS} líneas y {TOPE_BYTES // 1024} KiB y basalto no lo trunca. "
            "Acorta el contexto del perfil.")
    return texto


def bloque_del_perfil(datos: dict | None, idioma: str = "es") -> str:
    return bloque(datos, politicas.activas(perfil.activacion(datos)), idioma)


def _sin_bom(texto: str) -> str:
    return texto[1:] if texto.startswith("﻿") else texto


def _fuera_de_codigo(texto: str) -> Iterator[tuple[int, int, str]]:
    """(inicio, fin, línea) de cada línea de `texto` que no es de un bloque de código cercado,
    con las posiciones en `texto`, sin el BOM ni el salto. Las marcas y la línea `@AGENTS.md`
    solo cuentan fuera de esos bloques: dentro son un ejemplo (ADR-0009, punto 13)."""
    valla = None
    pos = 0
    while pos < len(texto):
        salto = texto.find("\n", pos)
        siguiente = len(texto) if salto < 0 else salto + 1
        linea = texto[pos:siguiente].rstrip("\r\n")
        inicio, fin = pos, pos + len(linea)
        pos = siguiente
        if linea.startswith("﻿"):
            linea, inicio = linea[1:], inicio + 1
        if valla is not None:
            if _cierra(linea, valla):
                valla = None
            continue
        valla = _abre(linea)
        if valla is None:
            yield inicio, fin, linea


def _abre(linea: str) -> str | None:
    """La valla que abre `linea`, o None."""
    m = _APERTURA.match(linea)
    return (m.group(1) or m.group(2)) if m else None


def _cierra(linea: str, valla: str) -> bool:
    m = _CIERRE.match(linea)
    return bool(m) and m.group(1)[0] == valla[0] and len(m.group(1)) >= len(valla)


def _marcas(texto: str) -> tuple[int, int] | None:
    """Dónde está el bloque en `texto`: desde la línea de inicio hasta el final de la línea de fin,
    sin su salto. Solo cuentan las marcas fuera de los bloques de código y con hasta tres espacios
    delante (con cuatro, Markdown las toma como código). None si no hay marcas; ErrorDeGobernanza
    si están mal formadas."""
    inicios, fines = [], []
    for inicio, fin, linea in _fuera_de_codigo(texto):
        limpio = linea.rstrip()
        if len(limpio) - len(limpio.lstrip(" ")) > 3:
            continue
        if limpio.strip() == INICIO:
            inicios.append((inicio, fin))
        elif limpio.strip() == FIN:
            fines.append((inicio, fin))
    if not inicios and not fines:
        return None
    if len(inicios) != 1 or len(fines) != 1 or fines[0][0] < inicios[0][0]:
        raise ErrorDeGobernanza(
            f"las marcas {INICIO} y {FIN} no forman un único bloque; corrígelas a mano")
    return inicios[0][0], fines[0][1]


def extraer(texto: str) -> str | None:
    """El bloque de `texto`, con saltos LF y sin BOM; None si no hay."""
    normal = _sin_bom(texto).replace("\r\n", "\n")
    marcas = _marcas(normal)
    return None if marcas is None else normal[marcas[0]:marcas[1]]


def poner_bloque(texto: str | None, nuevo: str, *, propio: bool = True,
                 ruta: str = AGENTS) -> tuple[str, str | None]:
    """`texto` con el bloque `nuevo`: reemplaza el que hay donde esté o lo agrega al final, tras
    una línea en blanco, con los saltos del archivo. Devuelve también el separador agregado (None
    si reemplazó), para quitarlo al desinstalar. Solo reemplaza un bloque `propio`, el que el
    registro dice que instaló basalto (punto 13): unas marcas que no puso él son del proyecto."""
    if texto is None or not _sin_bom(texto):
        bom = "﻿" if texto else ""
        return bom + nuevo + "\n", ""
    salto = "\r\n" if "\r\n" in texto else "\n"
    con_saltos = nuevo.replace("\n", salto)
    marcas = _marcas(texto)
    if marcas is not None and not propio:
        raise ErrorDeGobernanza(
            f"{ruta} ya tiene las marcas {INICIO} y {FIN} fuera de un bloque de código, y el "
            "registro de basalto no dice que las puso él; quítalas (o ponlas dentro de un bloque "
            "de código si son un ejemplo) y vuelve a correr basalto init")
    if marcas is not None:
        return texto[:marcas[0]] + con_saltos + texto[marcas[1]:], None
    separador = ("" if texto.endswith("\n") else salto) + salto
    resultado = texto + separador + con_saltos + salto
    if extraer(resultado) != nuevo:
        raise ErrorDeGobernanza(f"{ruta} termina dentro de un bloque de código sin cerrar; "
                                "ciérralo y vuelve a correr basalto init")
    return resultado, separador


def quitar_bloque(texto: str, separador: str) -> str:
    marcas = _marcas(texto)
    if marcas is None:
        return texto
    antes, resto = texto[:marcas[0]], texto[marcas[1]:]
    for salto in ("\r\n", "\n"):
        if resto.startswith(salto):
            resto = resto[len(salto):]
            break
    if separador and antes.endswith(separador):
        antes = antes[:-len(separador)]
    return antes + resto


# ----- CLAUDE.md -----


# Bloques HTML de CommonMark que pueden cruzar líneas en blanco (tipos 1 a 5): empiezan con hasta
# tres espacios y terminan en la línea que trae su cierre. Los tipos 6 y 7 terminan en una línea
# en blanco, que es la que exige antes la importación.
_HTML = tuple((re.compile(inicio, re.IGNORECASE), re.compile(fin, re.IGNORECASE))
              for inicio, fin in (
    (r"^ {0,3}<(?:script|pre|style|textarea)(?:[\s>]|$)", r"</(?:script|pre|style|textarea)>"),
    (r"^ {0,3}<!--", r"-->"),
    (r"^ {0,3}<\?", r"\?>"),
    (r"^ {0,3}<![A-Za-z]", r">"),
    (r"^ {0,3}<!\[CDATA\[", r"\]\]>"),
))
_TITULO_ATX = re.compile(r"^ {0,3}#{1,6}(?:[ \t]|$)")
_LINEA_DE_IMPORTACION = re.compile(r"@(?:\./)?AGENTS\.md[ \t]*")


def tiene_importacion(texto: str) -> bool:
    """Si `texto` tiene una línea `@AGENTS.md` que Claude Code importa con certeza (ADR-0009,
    punto 13). Claude Code no importa lo que está en un code span ni en un bloque de código, y un
    code span de CommonMark puede ocupar varias líneas de un párrafo. En vez de reconstruir todo el
    árbol de Markdown, cuenta solo una línea que es su propio párrafo: `@AGENTS.md` en la columna
    0, con una línea en blanco (o el comienzo del archivo, o títulos ATX, que ocupan una línea)
    antes y una línea en blanco (o el final) después, fuera del front matter, de los bloques de
    código cercados y de los bloques HTML. Así ningún code span, bloque indentado, HTML en línea,
    definición de enlace, título setext ni contenedor la alcanza. Lo dudoso no cuenta: entonces
    `check` bloquea y `init` agrega la línea en la forma que sí cuenta."""
    lineas = _sin_bom(texto).replace("\r\n", "\n").split("\n")
    valla = html = None
    frontal = bool(lineas) and lineas[0].rstrip() == "---"
    abre_parrafo = True  # la línea anterior cierra un párrafo: en blanco, un título o el inicio
    for i, linea in enumerate(lineas):
        en_bloque = frontal or valla is not None or html is not None
        if frontal:
            frontal = i == 0 or linea.rstrip() not in ("---", "...")
        elif valla is not None:
            valla = None if _cierra(linea, valla) else valla
        elif html is not None:
            html = None if html.search(linea) else html
        elif (valla := _abre(linea)) is not None:
            en_bloque = True
        else:
            for inicio, fin in _HTML:
                if inicio.match(linea):
                    en_bloque = True
                    html = None if fin.search(linea) else fin
                    break
        if (not en_bloque and abre_parrafo and _LINEA_DE_IMPORTACION.fullmatch(linea)
                and (i + 1 == len(lineas) or not lineas[i + 1].strip())):
            return True
        # Un título ATX ocupa una línea, pero solo si él mismo abre un bloque: tras `<div>`
        # seguiría dentro de ese bloque HTML.
        abre_parrafo = not linea.strip() or (not en_bloque and abre_parrafo
                                             and bool(_TITULO_ATX.match(linea)))
    return False


def agregar_importacion(texto: str | None) -> tuple[str, str]:
    """`texto` con la línea `@AGENTS.md` al final, en una forma que `tiene_importacion` cuenta:
    tras el salto que falte y, si con eso no basta, tras una línea en blanco. Devuelve también el
    separador agregado, para quitarlo al desinstalar."""
    if texto is None:
        return IMPORTACION + "\n", ""
    salto = "\r\n" if "\r\n" in texto else "\n"
    minimo = "" if not _sin_bom(texto) or texto.endswith("\n") else salto
    for separador in (minimo, minimo + salto):
        nuevo = texto + separador + IMPORTACION + salto
        if tiene_importacion(nuevo):
            return nuevo, separador
    raise ErrorDeGobernanza(f"{CLAUDE} termina dentro de un bloque de código, de HTML o del front "
                            "matter sin cerrar; ciérralo y vuelve a correr basalto init")


def quitar_importacion(texto: str, separador: str) -> str:
    for salto in ("\r\n", "\n"):
        cola = IMPORTACION + salto
        antes = texto[:-len(cola)]
        if texto.endswith(cola) and (not _sin_bom(antes) or antes.endswith("\n")):
            if separador and antes.endswith(separador):
                antes = antes[:-len(separador)]
            return antes
    # La línea ya no está al final: se quita donde esté.
    lineas = texto.splitlines(keepends=True)
    for i, linea in enumerate(lineas):
        if _sin_bom(linea).rstrip("\r\n") == IMPORTACION:
            return "".join(lineas[:i] + lineas[i + 1:])
    return texto


# ----- Instalación -----


def _leer(archivo: Path) -> str | None:
    if not archivo.is_file():
        return None
    try:
        return archivo.read_bytes().decode("utf-8")
    except UnicodeDecodeError as e:
        raise ErrorDeGobernanza(f"{archivo.name} no está en UTF-8") from e


@dataclass
class Plan:
    """Lo que `aplicar` va a escribir, calculado antes para que `init` falle sin tocar nada."""
    bloque: str
    textos: dict[str, str]
    entradas: dict[str, dict]


def planear(repo: Path, registro: dict, agentes: list[str], datos: dict | None, *,
            solo_bloques: bool = False) -> Plan:
    """El bloque en AGENTS.md (y en AGENTS.override.md si existe) y, con Claude Code, la línea
    `@AGENTS.md` en CLAUDE.md. `solo_bloques` no toca CLAUDE.md (`perfil guardar`). El bloque va
    en el idioma del registro (ADR-0010, punto 9)."""
    nuevo = bloque_del_perfil(datos, instalar.idioma(registro))
    anteriores = registro.get("gobernanza", {})
    plan = Plan(nuevo, {}, {})
    for ruta in (AGENTS, OVERRIDE):
        actual = _leer(repo / ruta)
        if ruta == OVERRIDE and actual is None:
            continue
        previa = anteriores.get(ruta) or {}
        texto, separador = poner_bloque(actual, nuevo, propio=bool(previa), ruta=ruta)
        if separador is not None:
            entrada = {"creado": actual is None or bool(previa.get("creado")),
                       "separador": separador}
        else:
            entrada = previa or {"creado": False, "separador": ""}
        plan.entradas[ruta] = entrada
        if texto != actual:
            plan.textos[ruta] = texto
    if "claude" in agentes and not solo_bloques:
        actual = _leer(repo / CLAUDE)
        previa = anteriores.get(CLAUDE) or {}
        if actual is not None and tiene_importacion(actual):
            plan.entradas[CLAUDE] = previa or {"creado": False, "linea_agregada": False,
                                               "separador": ""}
        else:
            texto, separador = agregar_importacion(actual)
            plan.textos[CLAUDE] = texto
            plan.entradas[CLAUDE] = {"creado": actual is None or bool(previa.get("creado")),
                                     "linea_agregada": True, "separador": separador}
    return plan


def aplicar(repo: Path, plan: Plan, registro: dict) -> None:
    for ruta, texto in plan.textos.items():
        (repo / ruta).write_bytes(texto.encode("utf-8"))
    registro.setdefault("gobernanza", {}).update(plan.entradas)


def desinstalar(repo: Path, registro: dict) -> None:
    """Quita el bloque y la línea `@AGENTS.md` que agregó basalto, y borra los archivos que creó
    si quedan vacíos. Nunca los lee como JSON."""
    for ruta, entrada in registro.get("gobernanza", {}).items():
        archivo = repo / ruta
        try:
            texto = _leer(archivo)
        except ErrorDeGobernanza:
            continue
        if texto is None:
            continue
        separador = entrada.get("separador") or ""
        try:
            if ruta == CLAUDE:
                if entrada.get("linea_agregada"):
                    texto = quitar_importacion(texto, separador)
            else:
                texto = quitar_bloque(texto, separador)
        except ErrorDeGobernanza:
            continue  # marcas mal formadas: no se adivina qué es del proyecto
        if entrada.get("creado") and not _sin_bom(texto).strip():
            archivo.unlink()
        else:
            archivo.write_bytes(texto.encode("utf-8"))


# ----- Integridad (`basalto check`) -----


@dataclass
class Verificacion:
    problemas: list[str]
    agents: str | None = None  # el AGENTS.md verificado
    claude: str | None = None


def _texto(contenido: bytes) -> str:
    return contenido.decode("utf-8", errors="replace")


EN_EL_INDICE = "en lo que se commitea"


def verificar(repo: Path, registro: dict, arbol: str, *, disco: bool = True,
              base: str | None = None, lugar: str = EN_EL_INDICE) -> Verificacion:
    """Si basalto instaló la gobernanza, compara el bloque de AGENTS.md con el que genera el perfil
    de `arbol` (punto 6), y verifica `@AGENTS.md` en CLAUDE.md y que no haya un AGENTS.override.md
    sin el bloque. El perfil es siempre el del árbol, y el idioma, el del registro.

    Sin `disco` mira solo el árbol: es la comprobación común a todas las auditorías (punto 13).
    Con `base`, el árbol del que parte el paso, un paso que quita AGENTS.md (o CLAUDE.md, con
    Claude Code) que la base tenía también es un problema: quita el bloque con el archivo.

    Con `disco` (el pre-commit) mira además el disco, que es lo que lee el agente: una edición sin
    commitear también bloquea, y también un archivo que está en el árbol y ya no en el disco. Uno
    que todavía no está en el árbol se mira solo en el disco (punto 12)."""
    salida = Verificacion([])
    if not registro.get("gobernanza"):
        return salida
    try:
        esperado = bloque_del_perfil(perfil.del_arbol(repo, arbol), instalar.idioma(registro))
    except (perfil.PerfilInvalido, ErrorDeGobernanza, politicas.ErrorDePoliticas) as e:
        salida.problemas.append("no se puede generar el bloque de AGENTS.md desde el perfil "
                                f"{lugar}: {str(e).splitlines()[0]}")
        return salida
    en_arbol = g.leer_archivos(repo, arbol, [AGENTS, OVERRIDE, CLAUDE])
    claude = "claude" in registro.get("agentes", [])
    requeridos = (AGENTS, CLAUDE) if claude else (AGENTS,)
    if base is not None and base != g.ARBOL_VACIO:
        en_base = g.leer_archivos(repo, base, list(requeridos))
        salida.problemas += [f"{ruta} no está {lugar}, y sí en el árbol del que parte: el paso lo "
                             "quita" for ruta in requeridos
                             if ruta in en_base and ruta not in en_arbol]

    def copias(ruta: str) -> list[tuple[str, str]]:
        """(texto, dónde) de cada copia de `ruta` que hay que mirar; la del disco solo si difiere
        de la del árbol."""
        lista = []
        if ruta in en_arbol:
            lista.append((_texto(en_arbol[ruta]), lugar))
        if not disco:
            return lista
        archivo = repo / ruta
        if archivo.is_file():
            texto = _texto(archivo.read_bytes())
            if not lista or texto != lista[0][0]:
                lista.append((texto, "en el disco"))
        elif ruta in en_arbol and ruta in requeridos:
            salida.problemas.append(f"{ruta} está {lugar} pero no en el disco, que es lo que lee "
                                    "el agente")
        return lista

    def comparar(ruta: str, texto: str, donde: str) -> None:
        try:
            actual = extraer(texto)
        except ErrorDeGobernanza as e:
            salida.problemas.append(f"{ruta} {donde}: {e}")
            return
        if actual is None:
            salida.problemas.append(f"{ruta} {donde} no tiene el bloque de basalto")
        elif actual != esperado:
            salida.problemas.append(f"el bloque de basalto de {ruta} {donde} no es el que genera "
                                    f"el perfil {lugar} (alguien lo editó, o el perfil cambió y "
                                    "el bloque no, o al revés)")

    agents = copias(AGENTS)
    salida.agents = agents[-1][0] if agents else None
    if not agents and disco:
        salida.problemas.append(f"{AGENTS} no existe")
    for ruta, lista in ((AGENTS, agents), (OVERRIDE, copias(OVERRIDE))):
        for texto, donde in lista:
            comparar(ruta, texto, donde)
    if claude:
        copias_claude = copias(CLAUDE)
        salida.claude = copias_claude[-1][0] if copias_claude else None
        if not copias_claude and disco:
            salida.problemas.append(f"{CLAUDE} no existe; tiene que tener la línea {IMPORTACION}")
        for texto, donde in copias_claude:
            if not tiene_importacion(texto):
                salida.problemas.append(f"{CLAUDE} {donde} no tiene la línea {IMPORTACION}, con "
                                        "la que Claude Code carga AGENTS.md")
    return salida


def _con_gobernanza(registro: dict | None) -> bool:
    return bool(registro and registro.get("gobernanza"))


def auditar(repo: Path, paso: tuple[str, str], local: dict | None = None, *,
            disco: bool = False, lugar: str = EN_EL_INDICE) -> Verificacion:
    """La integridad de la gobernanza del árbol nuevo del `paso` (árbol base, árbol nuevo), común
    al pre-commit y a todas las auditorías: post-commit, post-merge, post-applypatch, pre-push y
    `check --base --arbol` (punto 13).

    Se audita si el registro de basalto del árbol nuevo, el de la base o el `local` de la
    instalación dicen que la gobernanza está instalada (`check --base --arbol` no pasa el local).
    Manda el del árbol nuevo y, si no la trae, el de la base: así, un paso que borra el registro o
    le quita la gobernanza no se salta la auditoría, y además cuenta como gobernanza alterada,
    aunque quite todo lo de basalto (eso lo hace `basalto uninstall`, que el agente no puede correr
    y que deja los hooks sin instalar). Un registro ilegible en la base se toma como instalado."""
    base, arbol = paso
    ruta = instalar.REGISTRO.as_posix()
    try:
        nuevo = instalar.registro_del_arbol(repo, arbol)
    except ValueError as e:
        return Verificacion([f"{ruta} {lugar} no es válido: {str(e).splitlines()[0]}"])
    try:
        anterior = (instalar.registro_del_arbol(repo, base)
                    if base and base != g.ARBOL_VACIO else None)
    except ValueError:
        anterior = {"agentes": [], "gobernanza": {AGENTS: {}}}
    problemas = []
    if _con_gobernanza(anterior) and not _con_gobernanza(nuevo):
        problemas.append(
            (f"{ruta} no está {lugar}" if nuevo is None else
             f"{ruta} {lugar} ya no tiene la gobernanza") + ", y en el árbol del que parte el "
            "paso sí: el paso quita la gobernanza de basalto (eso solo lo hace el humano, con "
            "basalto uninstall)")
    registro = next((r for r in (nuevo, anterior, local) if _con_gobernanza(r)), None)
    if registro is None:
        return Verificacion(problemas)
    agentes = list(dict.fromkeys(a for r in (nuevo, anterior, local) if r
                                 for a in r.get("agentes", [])))
    salida = verificar(repo, {**registro, "agentes": agentes}, arbol, disco=disco, base=base,
                       lugar=lugar)
    salida.problemas[:0] = problemas
    return salida


# ----- Tamaño (punto 7) -----


def tamano(texto: str) -> tuple[int, int, int]:
    """Bytes, líneas y una estimación de tokens (caracteres / 4)."""
    lineas = texto.count("\n") + (1 if texto and not texto.endswith("\n") else 0)
    return len(texto.encode("utf-8")), lineas, math.ceil(len(texto) / 4)


_INFORME = (
    T("AGENTS.md: {b} bytes, {n} líneas, ~{t} tokens",
      "AGENTS.md: {b} bytes, {n} lines, ~{t} tokens"),
    T(" (bloque de basalto: {b} bytes, {n} líneas, ~{t} tokens)",
      " (basalto block: {b} bytes, {n} lines, ~{t} tokens)"),
    T("aviso: AGENTS.md pasa de {kib} KiB; Codex trunca lo que sobra y el bloque de basalto, que "
      "va al final, quedaría fuera.",
      "warning: AGENTS.md exceeds {kib} KiB; Codex truncates the rest, and basalto's block, which "
      "goes at the end, would be left out."),
    T("aviso: CLAUDE.md y AGENTS.md suman {total} líneas; Claude Code recomienda no pasar de "
      "{tope}.",
      "warning: CLAUDE.md and AGENTS.md add up to {total} lines; Claude Code recommends staying "
      "under {tope}."),
)


def informe(agents: str | None, claude: str | None, idioma: str = "es") -> list[str]:
    """El tamaño del bloque y de AGENTS.md, y los avisos, que no bloquean."""
    if agents is None:
        return []
    del_archivo, del_bloque, codex, claude_ = (t(idioma) for t in _INFORME)
    b, lineas, tokens = tamano(agents)
    salida = [del_archivo.format(b=b, n=lineas, t=tokens)]
    try:
        propio = extraer(agents)
    except ErrorDeGobernanza:
        propio = None
    if propio is not None:
        pb, pl, pt = tamano(propio)
        salida[0] += del_bloque.format(b=pb, n=pl, t=pt)
    if b > AVISO_BYTES_CODEX:
        salida.append(codex.format(kib=AVISO_BYTES_CODEX // 1024))
    total = lineas + (tamano(claude)[1] if claude is not None else 0)
    if claude is not None and total > AVISO_LINEAS_CLAUDE:
        salida.append(claude_.format(total=total, tope=AVISO_LINEAS_CLAUDE))
    return salida
