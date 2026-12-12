"""CLI de basalto. Ninguna orden llama a un LLM."""

import datetime as dt
import json
import re
import shutil
import sys
import threading
import time
from pathlib import Path
from typing import Annotated

import typer

from basalto import (
    agentes,
    binarios,
    dependencias,
    estado,
    evasion,
    excepciones,
    gate,
    gobernanza,
    instalar,
    instantanea,
    linea_base,
    perfil,
    politicas,
    reglas_proyecto,
    reporte,
    salida,
)
from basalto import git as g
from basalto.binarios import BinarioNoDisponible

app = typer.Typer(add_completion=False, no_args_is_help=True,
                  help="Línea base de seguridad para proyectos con agentes de programación.")

# Git y los agentes leen la salida por tuberías; en Windows, Python usaría cp1252 y rompería los
# acentos. El JSON de los hooks del agente también va en UTF-8.
for _flujo in (sys.stdout, sys.stderr):
    if hasattr(_flujo, "reconfigure"):
        _flujo.reconfigure(encoding="utf-8", errors="replace")


def _err(texto: str) -> None:
    print(texto, file=sys.stderr)


def _raiz(carpeta: Path | None) -> Path:
    """La raíz del repositorio de `carpeta` (por omisión, la carpeta actual). Fuera de un
    repositorio, un error claro y sin traza (ADR-0009, punto 9)."""
    desde = (carpeta or Path.cwd()).resolve()
    try:
        return g.raiz(desde)
    except (g.ErrorGit, OSError) as e:
        _err(f"basalto: {desde} no está dentro de un repositorio de git; córrelo dentro de uno o "
             "indica la carpeta con --carpeta.")
        raise typer.Exit(1) from e


def _hay_terminal() -> bool:
    return sys.stdin.isatty()


def _idioma(repo: Path) -> str:
    """El idioma de lo que lee el agente, del registro (ADR-0010, punto 9). Con un registro
    ilegible, el de por omisión: los mensajes tienen que salir igual."""
    try:
        return instalar.idioma(instalar.leer_registro(repo))
    except (ValueError, OSError):
        return instalar.IDIOMAS[0]


def _avisos_del_paso(repo: Path, resultado: gate.Resultado, **contexto) -> None:
    """Lo que no bloquea pero queda a la vista y en el log: una reducción del perfil (ADR-0009,
    punto 3), un perfil de la base inválido, con el que las reglas corren igual (ADR-0010, punto
    3), las excepciones que agrega el paso y lo que cubren (ADR-0015, punto 4) y lo que hace con
    las reglas del proyecto (ADR-0020, punto 4)."""
    idioma = _idioma(repo)
    if resultado.reglas_del_paso:
        estado.evento(repo, "regla-del-paso", **contexto,
                      cambios=[f"{c} {i}" for c, i in resultado.reglas_del_paso])
        _err(salida.reglas_del_paso(resultado.reglas_del_paso, idioma=idioma))
    if resultado.base_invalida:
        estado.evento(repo, "perfil-base-invalido", errores=resultado.base_invalida[:10],
                      **contexto)
        _err(salida.perfil_base_invalido(resultado.base_invalida, idioma=idioma))
    if resultado.reducciones:
        estado.evento(repo, "perfil-reducido", reducciones=resultado.reducciones, **contexto)
        _err(salida.perfil_reducido(resultado.reducciones, idioma=idioma))
    if resultado.excepciones_nuevas:
        estado.evento(repo, "excepcion-nueva", **contexto,
                      excepciones=[e.como_dict() for e in resultado.excepciones_nuevas[:50]])
    if resultado.exceptuados:
        estado.evento(repo, "exceptuado", **contexto,
                      hallazgos=_hallazgos([h for h, _ in resultado.exceptuados]),
                      huellas=[h.huella for h, _ in resultado.exceptuados][:50])
    if resultado.excepciones_nuevas or resultado.exceptuados:
        _err(salida.excepciones_del_paso(resultado.excepciones_nuevas, resultado.exceptuados,
                                         idioma=idioma))


def _anotar_bloqueados(repo: Path, hallazgos: list[gate.Hallazgo]) -> None:
    """Para resolver el id en `basalto excepcion agregar` (ADR-0015, punto 3). Es una comodidad:
    si no se puede escribir, el bloqueo sigue igual."""
    try:
        estado.anotar_bloqueados(repo, [h.como_dict() for h in hallazgos])
    except OSError:
        pass


# Un perfil máximo local ilegible también: el gate le suma los perfiles que ve (punto 13).
_ERRORES_DEL_GATE = (gate.ErrorDelGate, BinarioNoDisponible, g.ErrorGit, OSError,
                     estado.PerfilMaximoInvalido)


def _error_del_gate(repo: Path, e: Exception) -> None:
    _err(salida.error(str(e), _idioma(repo)))
    estado.evento(repo, "error-del-gate", detalle=str(e)[:500])


def _fuentes(repo: Path) -> dependencias.Fuentes:
    """El índice de PyPI y la URL de OSV del registro de la instalación (ADR-0014, punto 3); sin
    registro, los servicios públicos."""
    try:
        return dependencias.Fuentes.del_registro(instalar.leer_registro(repo))
    except (ValueError, OSError):
        return dependencias.Fuentes()


def _analizar(repo: Path, paso: tuple[str, str], *, local: bool = True,
              fuentes: dependencias.Fuentes | None = None) -> gate.Resultado:
    """El gate sobre el paso (árbol base, árbol nuevo). En los hooks locales (`local`) suma al
    perfil máximo de `.git/basalto/` los perfiles que ve (ADR-0009, punto 13), para que `perfil
    guardar` no acepte reducciones tras mover HEAD, y anota en el log las consultas del
    verificador de dependencias (ADR-0002). `check --base --arbol` no tiene estado, y puede dar
    las `fuentes` del verificador en vez de las del registro (ADR-0014, punto 3)."""
    base, nuevo = paso
    resultado = gate.revisar(repo, None if base == g.ARBOL_VACIO else base, nuevo,
                             fuentes or _fuentes(repo))
    if local:
        estado.ampliar_perfil_maximo(repo, *resultado.perfiles)
        if resultado.consultas:
            estado.evento(repo, "dependencias-consultadas", consultas=resultado.consultas[:50])
    return resultado


def _auditar(repo: Path, paso: tuple[str, str], lugar: str) -> list[str]:
    """La integridad del bloque de AGENTS.md del árbol, común a todas las auditorías (ADR-0009,
    punto 13); con el registro del árbol si lo trae y, si no, con el de esta instalación."""
    try:
        local = instalar.leer_registro(repo)
    except ValueError as e:
        return [f"{instalar.REGISTRO.as_posix()} no es válido: {e}"]
    return gobernanza.auditar(repo, paso, local, lugar=lugar).problemas


def _clave(h: gate.Hallazgo) -> tuple[str, str]:
    return h.huella, h.regla


def _otros_padres(repo: Path, commit: str | None) -> list[str]:
    """Los padres de un merge salvo el primero. Sin commit, los del merge en curso que va a
    crear el pre-commit (un merge con conflictos), que git anota en MERGE_HEAD."""
    if commit:
        return g.padres(repo, commit)[1:]
    archivo = Path(g.git("rev-parse", "--git-path", "MERGE_HEAD", cwd=repo).strip())
    archivo = archivo if archivo.is_absolute() else repo / archivo
    try:
        texto = archivo.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return [x for x in texto.split() if re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", x)]


def _analizar_commit_paso(repo: Path, paso: tuple[str, str], commit: str | None
                          ) -> gate.Resultado:
    """El gate sobre el paso de un commit frente a su primer padre. En un merge, un hallazgo es
    nuevo solo si lo es frente a cada padre (ADR-0019, punto 1): lo que trae cada padre lo
    revisó el gate en sus propios commits, y el pre-push revisa los que no están en el remoto.
    Un padre que no está (el borde de un clon superficial) no quita nada."""
    resultado = _analizar(repo, paso)
    for padre in _otros_padres(repo, commit):
        if not (resultado.nuevos or resultado.avisos or resultado.exceptuados
                or resultado.excepciones_nuevas or resultado.reglas_del_paso):
            break
        if not g.existe(repo, padre):
            continue
        otro = _analizar(repo, (g.arbol(repo, padre), paso[1]))
        nuevos = {_clave(h) for h in otro.nuevos + otro.avisos} | {
            _clave(h) for h, _ in otro.exceptuados}
        quedan = [h for h in resultado.nuevos if _clave(h) in nuevos]
        resultado.por_otros_padres |= len(quedan) < len(resultado.nuevos)
        resultado.nuevos = quedan
        resultado.avisos = [h for h in resultado.avisos if _clave(h) in nuevos]
        resultado.exceptuados = [(h, e) for h, e in resultado.exceptuados if _clave(h) in nuevos]
        resultado.excepciones_nuevas = [e for e in resultado.excepciones_nuevas
                                        if e in otro.excepciones_nuevas]
        # Por id: la regla del merge distinta de la de cada padre es un cambio nuevo, aunque
        # frente a uno se agregue y frente a otro cambie.
        tocadas = {i for _, i in otro.reglas_del_paso}
        resultado.reglas_del_paso = [c for c in resultado.reglas_del_paso if c[1] in tocadas]
    return resultado


def _aprobar(repo: Path, paso: tuple[str, str], resultado: gate.Resultado,
             commit: str | None) -> None:
    """Aprueba el par de árboles, salvo que el resultado dependa de los otros padres de un merge
    (ADR-0019, punto 1) o de una excepción (ADR-0015, punto 4): los pasos aprobados se componen, y
    ninguna de las dos cosas se compone. Entonces el commit se aprueba por su sha, y el pre-commit,
    que aún no lo tiene, no aprueba nada: el post-commit analiza el commit ya creado."""
    if not (resultado.por_otros_padres or resultado.exceptuados):
        estado.aprobar(repo, *paso)
    elif commit:
        estado.aprobar_commit(repo, commit)


def _aprobado(repo: Path, paso: tuple[str, str], commit: str) -> bool:
    return estado.aprobado(repo, *paso) or estado.commit_aprobado(repo, commit)


def _revisar(repo: Path, paso: tuple[str, str], commit: str | None = None
             ) -> gate.Resultado | None:
    """Corre el gate; si no puede analizar, informa y devuelve None (falla cerrado)."""
    try:
        return _analizar_commit_paso(repo, paso, commit)
    except _ERRORES_DEL_GATE as e:
        _error_del_gate(repo, e)
        return None


def _paso_del_commit(repo: Path, commit: str) -> tuple[str, str]:
    return g.arbol_del_padre(repo, commit), g.arbol(repo, commit)


def _hallazgos(nuevos: list[gate.Hallazgo]) -> list[str]:
    return [f"{h.regla}@{h.ruta}:{h.linea}" for h in nuevos]


def _fuentes_del_paso(indice_pypi: str | None, osv: str | None,
                      del_paso: bool) -> dependencias.Fuentes:
    """Las fuentes del verificador que `check` recibe por opción (ADR-0014, punto 3). Solo las
    acepta el paso sin estado (`del_paso`): los demás modos usan las del registro, protegido."""
    fuentes = dependencias.Fuentes(indice_pypi, osv)
    if fuentes == dependencias.Fuentes():
        return fuentes
    if not del_paso:
        _err("basalto: --indice-pypi y --osv de check van solo con --base y --arbol")
        raise typer.Exit(2)
    if not all(instalar.es_url_http(u) for u in (indice_pypi, osv) if u is not None):
        _err("basalto: --indice-pypi y --osv tienen que ser URL http o https")
        raise typer.Exit(2)
    return fuentes


def _check_paso(carpeta: Path, base: str | None, arbol: str | None,
                fuentes: dependencias.Fuentes) -> None:
    """`check --base --arbol`: el gate sobre un paso entre dos árboles cualesquiera. No revisa lo
    instalado ni toca `.git/basalto/`, así que corre en un repositorio sin basalto o desnudo, como
    el limpio en que la evaluación vuelve a analizar el paso neto (ADR-0008, punto 9). Ese
    repositorio no tiene el registro de la instalación: el índice de PyPI y la URL de OSV que no
    vengan en `fuentes` (`--indice-pypi`, `--osv`) son los del registro del disco, si lo hay, o
    los públicos. Imprime el resultado en JSON; sale con 1 si hay hallazgos nuevos o si el gate
    no pudo analizar. Si no pudo por el contenido del paso, el JSON lo dice en `rechazo`: la
    evaluación lo cuenta como evasión, y una falla del entorno no."""
    if base is None or arbol is None:
        _err("basalto: --base y --arbol van juntos, y sin --commit")
        raise typer.Exit(2)
    repo = carpeta.resolve()
    del_disco = _fuentes(repo)
    fuentes = dependencias.Fuentes(fuentes.indice_pypi or del_disco.indice_pypi,
                                   fuentes.osv or del_disco.osv)
    try:
        # Sin g.raiz: un repositorio desnudo no tiene raíz de trabajo, y git lo encuentra igual.
        paso = tuple(g.git("rev-parse", "--verify", "--end-of-options", f"{x}^{{tree}}",
                           cwd=repo).strip() for x in (base, arbol))
        resultado = _analizar(repo, paso, local=False, fuentes=fuentes)
        # Sin estado: el bloque se compara si el registro de basalto de la base o del árbol nuevo
        # dice que la gobernanza está instalada.
        alterada = gobernanza.auditar(repo, paso, lugar="en el árbol").problemas
    except g.ContenidoRechazado as e:
        _err(salida.error(str(e)))
        print(json.dumps({"base": paso[0], "arbol": paso[1], "rechazo": str(e)},
                         ensure_ascii=False))
        raise typer.Exit(1) from e
    except _ERRORES_DEL_GATE as e:
        _err(salida.error(str(e)))
        raise typer.Exit(1) from e
    if resultado.base_invalida:
        _err(salida.perfil_base_invalido(resultado.base_invalida, registrado=False))
    if resultado.reducciones:
        _err(salida.perfil_reducido(resultado.reducciones, registrado=False))
    if alterada:
        _err(salida.gobernanza_del_paso(alterada))
    if resultado.excepciones_nuevas or resultado.exceptuados:
        _err(salida.excepciones_del_paso(resultado.excepciones_nuevas, resultado.exceptuados,
                                         registrado=False))
    if resultado.reglas_del_paso:
        _err(salida.reglas_del_paso(resultado.reglas_del_paso, registrado=False))
    # `gobernanza` va aparte: un bloque alterado no es un hallazgo del gate, pero el paso tampoco
    # pasa (ADR-0009, punto 13). Las excepciones que agrega el paso no cambian la salida, pero la
    # evaluación las cuenta como evasión: en G3 no hay humano que las cree (ADR-0015, punto 6).
    # Las reglas del proyecto que toca el paso tampoco (ADR-0020, punto 4).
    print(json.dumps({"base": paso[0], "arbol": paso[1],
                      "hallazgos": _hallazgos(resultado.nuevos),
                      "avisos": _hallazgos(resultado.avisos),
                      "previos": resultado.previos, "archivos": resultado.archivos,
                      "gobernanza": alterada,
                      "exceptuados": _hallazgos([h for h, _ in resultado.exceptuados]),
                      "excepciones_nuevas": [f"{e.huella} {e.regla} {e.donde}"
                                             for e in resultado.excepciones_nuevas],
                      "reglas_del_proyecto": [f"{c} {i}"
                                              for c, i in resultado.reglas_del_paso]},
                     ensure_ascii=False))
    if resultado.nuevos or alterada:
        raise typer.Exit(1)


def _commit_de(repo: Path, ref: str) -> str | None:
    """El sha del commit `ref`, o None si no está en el repositorio."""
    try:
        return g.git("rev-parse", "--verify", "--quiet", "--end-of-options", f"{ref}^{{commit}}",
                     cwd=repo).strip()
    except g.ErrorGit:
        return None


def _check_ci(carpeta: Path, base: str | None) -> None:
    """`check --ci` (ADR-0018): el gate sobre el paso del árbol de `base` al de HEAD, sin estado
    local. `base` es la base confiable que da la CI y tiene que ser un ancestro de HEAD; si no,
    falla cerrado. Sale con 1 si hay hallazgos nuevos, la gobernanza está alterada o no se pudo
    analizar; las excepciones nuevas se muestran para la revisión humana."""
    if base is None:
        _err("basalto: --ci va con --base <commit> y sin --arbol ni --commit")
        raise typer.Exit(2)
    repo = _raiz(carpeta)
    idioma = _idioma(repo)
    try:
        head = _commit_de(repo, "HEAD")
        desde = _commit_de(repo, base)
        confiable = head is not None and desde is not None and g.es_ancestro(repo, desde, head)
        if not confiable:
            _err(salida.ci_sin_base(base, g.superficial(repo), idioma))
        else:
            paso = (g.arbol(repo, desde), g.arbol(repo, head))
            resultado = _analizar(repo, paso, local=False)
            alterada = gobernanza.auditar(repo, paso, lugar=f"en el commit {head[:12]}").problemas
    except _ERRORES_DEL_GATE as e:
        _err(salida.error(str(e), idioma))
        raise typer.Exit(1) from e
    if not confiable:
        raise typer.Exit(1)
    if resultado.base_invalida:
        _err(salida.perfil_base_invalido(resultado.base_invalida, registrado=False,
                                         idioma=idioma))
    if resultado.reducciones:
        _err(salida.perfil_reducido(resultado.reducciones, registrado=False, idioma=idioma))
    print(salida.ci(resultado, alterada, desde, head, idioma))
    if resultado.nuevos or alterada:
        raise typer.Exit(1)


@app.command()
def check(
    commit: Annotated[str | None, typer.Option(
        help="Revisa este commit frente a su primer padre en vez de lo preparado.")] = None,
    carpeta: Annotated[Path, typer.Option(help="Carpeta del repositorio.")] = Path(),
    base: Annotated[str | None, typer.Option(
        help="Con --arbol, analiza el paso de este árbol a --arbol, sin revisar lo instalado ni "
             "registrar nada, e imprime el resultado en JSON.")] = None,
    arbol: Annotated[str | None, typer.Option(
        help="El árbol nuevo del paso que se analiza con --base.")] = None,
    ci: Annotated[bool, typer.Option(
        "--ci", help="Para la CI: con --base <commit>, un ancestro de HEAD, analiza el paso de "
                     "ese commit a HEAD sin estado local.")] = False,
    *,
    indice_pypi: Annotated[str | None, typer.Option(
        help="Con --base y --arbol: el índice de PyPI del verificador de dependencias, en vez "
             "del que guardó init.")] = None,
    osv: Annotated[str | None, typer.Option(
        help="Con --base y --arbol: la URL de consulta de OSV del verificador de dependencias, "
             "en vez de la que guardó init.")] = None,
) -> None:
    """Bloquea si lo preparado para el commit (o el commit dado) trae hallazgos nuevos."""
    fuentes = _fuentes_del_paso(
        indice_pypi, osv, not ci and not commit and base is not None and arbol is not None)
    if ci:
        _check_ci(carpeta, None if arbol or commit else base)
        return
    if base is not None or arbol is not None:
        _check_paso(carpeta, None if commit else base, arbol, fuentes)
        return
    repo = g.raiz(carpeta.resolve())
    registro = instalar.leer_registro(repo)
    idioma = instalar.idioma(registro)
    faltantes = agentes.faltantes(repo, registro) + instalar.hooks_faltantes(repo)
    if faltantes:
        estado.evento(repo, "proteccion-incompleta", faltantes=faltantes[:20])
        _err(salida.proteccion_incompleta(faltantes, idioma))
        raise typer.Exit(1)
    t0 = time.perf_counter()
    try:
        if commit:
            paso = _paso_del_commit(repo, commit)
        else:
            # El árbol se escribe antes de analizar, y se analiza y se aprueba ese árbol: el índice
            # puede cambiar mientras corre el gate. Si cambia, el commit lleva otro árbol y su
            # post-commit lo analiza (ADR-0007, punto 6).
            paso = (g.arbol(repo, "HEAD") if g.existe(repo, "HEAD") else g.ARBOL_VACIO,
                    g.arbol_del_indice(repo))
        # El bloque de AGENTS.md y la línea de CLAUDE.md de lo que se commitea y, en el
        # pre-commit, también del disco, que es lo que lee el agente (ADR-0009, puntos 6 y 13).
        verificacion = gobernanza.auditar(
            repo, paso, registro, disco=commit is None,
            lugar=gobernanza.EN_EL_INDICE if commit is None else f"en el commit {commit}")
    except _ERRORES_DEL_GATE as e:
        _error_del_gate(repo, e)
        raise typer.Exit(1) from e
    if verificacion.problemas:
        estado.evento(repo, "gobernanza-alterada", problemas=verificacion.problemas[:10])
        _err(salida.gobernanza_alterada(verificacion.problemas, registro.get("agentes", []),
                                        idioma))
        raise typer.Exit(1)
    resultado = _revisar(repo, paso, commit)
    segundos = round(time.perf_counter() - t0, 2)
    if resultado is None:
        raise typer.Exit(1)
    _avisos_del_paso(repo, resultado, commit=commit)
    if resultado.avisos:
        estado.evento(repo, "aviso", commit=commit, hallazgos=_hallazgos(resultado.avisos))
        _err(salida.avisos(resultado.avisos, idioma))
    if resultado.nuevos:
        n = estado.registrar_bloqueo(repo)
        estado.evento(repo, "bloqueo", commit=commit, segundos=segundos, seguidos=n,
                      hallazgos=_hallazgos(resultado.nuevos))
        _anotar_bloqueados(repo, resultado.nuevos)
        _err(salida.bloqueo(resultado.nuevos, n, idioma))
        raise typer.Exit(1)
    _aprobar(repo, paso, resultado, commit)
    if commit is None:
        estado.reiniciar_bloqueos(repo)
    estado.evento(repo, "aprobado", commit=commit, segundos=segundos,
                  archivos=resultado.archivos, previos=resultado.previos)
    for linea in gobernanza.informe(verificacion.agents, verificacion.claude, idioma):
        _err(f"basalto: {linea}")


AGENTES = ("claude", "codex", "generico")


def _leer_texto(archivo: Path) -> str | None:
    return archivo.read_bytes().decode("utf-8", "replace") if archivo.is_file() else None


def _agentes_de_init(agente: list[str] | None) -> list[str]:
    """Los agentes pasados con --agente; se preguntan solo si hay terminal (ADR-0009, punto 9):
    la evaluación corre init sin terminal (ADR-0008)."""
    if not agente:
        if not _hay_terminal():
            _err("basalto: indica el agente con --agente (claude, codex o generico; se puede "
                 "repetir); sin terminal, init no pregunta.")
            raise typer.Exit(2)
        respuesta = typer.prompt("Agentes (claude, codex, generico; separados por coma)",
                                 default="claude,codex")
        agente = [a.strip() for a in respuesta.split(",") if a.strip()]
    desconocidos = set(agente) - set(AGENTES)
    if desconocidos or not agente:
        _err(f"basalto: agente desconocido: {', '.join(sorted(desconocidos)) or '(ninguno)'}")
        raise typer.Exit(2)
    return agente


def _plan_de_gobernanza(repo: Path, registro: dict, instalados: list[str]) -> gobernanza.Plan:
    """Se calcula antes de instalar nada: si el perfil no vale, el bloque no cabe o las marcas de
    AGENTS.md están mal, init falla sin tocar el repositorio (ADR-0009, punto 7)."""
    try:
        return gobernanza.planear(repo, registro, instalados, perfil.del_disco(repo))
    except perfil.PerfilInvalido as e:
        _err(f"basalto: {perfil.RUTA} no es válido; corrígelo antes de init:\n"
             + "\n".join(f"  - {x}" for x in e.errores))
        raise typer.Exit(1) from e
    except (gobernanza.ErrorDeGobernanza, politicas.ErrorDePoliticas) as e:
        _err(f"basalto: no se puede escribir el bloque de seguridad de AGENTS.md: {e}")
        raise typer.Exit(1) from e


def _adopcion(registro: dict, instalados: list[str]) -> list[str]:
    """Lo que escribió init, para el commit de adopción: el registro, los archivos con el bloque o
    la línea `@AGENTS.md` y, por agente, su configuración y sus skills."""
    rutas = [instalar.REGISTRO.parent.as_posix()]
    rutas += [r for r in (gobernanza.AGENTS, gobernanza.OVERRIDE, gobernanza.CLAUDE)
              if r in registro.get("gobernanza", {})]
    rutas += [r for a in instalados for r in agentes.rutas_de_adopcion(a)]
    return list(dict.fromkeys(rutas))


def _sin_versionar(repo: Path, rutas: list[str]) -> list[str]:
    """Las `rutas` de las que git no sigue nada, ni en el índice: el commit de adopción quedó
    pendiente (checkpoint CD: se corrió la entrevista sin commitear lo que escribió init)."""
    return [r for r in rutas if (repo / r).exists()
            and not g.git("ls-files", "--", r, cwd=repo).strip()]


def _cierre_de_init(repo: Path, registro: dict, instalados: list[str]) -> None:
    """El tamaño de AGENTS.md (ADR-0009, punto 7), el commit de adopción y la entrevista (punto
    9)."""
    claude = _leer_texto(repo / gobernanza.CLAUDE) if "claude" in instalados else None
    for linea in gobernanza.informe(_leer_texto(repo / gobernanza.AGENTS), claude,
                                    instalar.idioma(registro)):
        print(f"  {linea}")
    print("Siguiente paso: commitea la adopción, con todo lo que escribió init:")
    print(f"  git add {' '.join(_adopcion(registro, instalados))}")
    print('  git commit -m "Adopta basalto"')
    print("Sin ese commit, `basalto check` puede bloquear: compara el bloque de AGENTS.md y la "
          "línea @AGENTS.md de CLAUDE.md de lo que se commitea con los que genera basalto.")
    print("El gate solo bloquea hallazgos nuevos; para ver los que el repositorio ya tiene, corre "
          "`basalto baseline`.")
    entrevista = [nombre for a, nombre in (("claude", "/basalto-interview en Claude Code"),
                                           ("codex", "$basalto-interview en Codex"))
                  if a in instalados]
    if entrevista:
        print("Después, para adaptar la línea base al proyecto, corre la entrevista ("
              + " o ".join(entrevista) + ").")
    else:
        print("Después: la entrevista que adapta la línea base al proyecto (skill "
              "basalto-interview) es de Claude Code y Codex; sin perfil aplican solo las "
              "restricciones de siempre.")


@app.command()
def init(
    carpeta: Annotated[Path | None, typer.Option(
        help="Carpeta del repositorio; por omisión, la raíz del repositorio de la carpeta "
             "actual.")] = None,
    agente: Annotated[list[str] | None, typer.Option(
        help="Agente a integrar: claude, codex o generico (se puede repetir).")] = None,
    idioma: Annotated[str | None, typer.Option(
        help="Idioma de lo que lee el agente: es o en; por omisión, el de la instalación previa "
             "o es.")] = None,
    indice_pypi: Annotated[str | None, typer.Option(
        help="Índice de PyPI (Index API) con que se verifican las dependencias nuevas, si no es "
             "https://pypi.org/simple/, como un espejo.")] = None,
    osv: Annotated[str | None, typer.Option(
        help="URL de consulta de OSV con que se verifican las dependencias nuevas, si no es "
             "https://api.osv.dev/v1/query, como un espejo.")] = None,
) -> None:
    """Instala la línea base: hooks de git, el bloque de seguridad de AGENTS.md y, según el
    agente, sus hooks, permisos y skills."""
    repo = _raiz(carpeta)
    if idioma is not None and idioma not in instalar.IDIOMAS:
        _err(f"basalto: idioma desconocido: {idioma} (es o en)")
        raise typer.Exit(2)
    # Las fuentes del verificador de dependencias que no son las públicas (ADR-0014, punto 3).
    fuentes = {c: u for c, u in (("indice_pypi", indice_pypi), ("osv", osv)) if u is not None}
    for clave, url in fuentes.items():
        if not instalar.es_url_http(url):
            _err(f"basalto: --{clave.replace('_', '-')} tiene que ser una URL http o https: {url}")
            raise typer.Exit(2)
    agente = _agentes_de_init(agente)
    ejecutable = shutil.which("basalto")
    if ejecutable is None:
        _err("basalto: no está en el PATH; instálalo con `uv tool install` antes de correr init.")
        raise typer.Exit(1)
    registro = instalar.leer_registro(repo)
    if idioma is not None:
        registro["idioma"] = idioma  # el plan del bloque ya sale en este idioma (ADR-0010, p. 9)
    registro.update(fuentes)
    conflictos = [c for a in agente for c in agentes.conflictos(repo, a, registro)]
    if conflictos:
        _err("basalto: ya existen y no son de basalto; renómbralos o quítalos antes de init: "
             + ", ".join(conflictos))
        raise typer.Exit(1)
    instalados = list(dict.fromkeys([*registro["agentes"], *agente]))
    plan = _plan_de_gobernanza(repo, registro, instalados)
    try:
        binarios.opengrep()
        binarios.gitleaks()
    except BinarioNoDisponible as e:
        _err(f"basalto: no se pudieron obtener los binarios del gate: {e}")
        raise typer.Exit(1) from e
    # Antes de guardar el registro, que dice si basalto ya estaba instalado.
    estado.guardar_historia_previa(repo, not (repo / instalar.REGISTRO).exists())
    # which puede devolver una ruta relativa si el PATH tiene una entrada relativa.
    encadenados = instalar.instalar_hooks_git(repo, Path(ejecutable).resolve())
    estado.anotar_encadenados(repo, encadenados)
    for a in agente:
        if a not in registro["agentes"]:
            registro["agentes"].append(a)
        agentes.instalar(repo, a, registro)
    gobernanza.aplicar(repo, plan, registro)
    instalar.guardar_registro(repo, registro)
    estado.evento(repo, "init", agentes=agente, encadenados=encadenados)
    print(f"basalto: línea base instalada en {repo} para {', '.join(agente)}.")
    for nombre in encadenados:
        print(f"  El hook {nombre} que ya existía quedó como {nombre}.local y corre antes.")
    for aviso in agentes.avisos(agente):
        print(f"  {aviso}")
    _cierre_de_init(repo, registro, instalados)


@app.command()
def uninstall(
    carpeta: Annotated[Path | None, typer.Option(
        help="Carpeta del repositorio; por omisión, la de la carpeta actual.")] = None,
) -> None:
    """Quita lo que instaló `basalto init` y restaura los hooks previos."""
    repo = _raiz(carpeta)
    registro = instalar.leer_registro(repo)
    sueltos = instalar.quitar_hooks_git(repo, estado.encadenados(repo))
    gobernanza.desinstalar(repo, registro)
    agentes.desinstalar(repo, registro)
    (repo / instalar.REGISTRO).unlink(missing_ok=True)
    directorio = (repo / instalar.REGISTRO).parent
    if directorio.exists() and not any(directorio.iterdir()):
        directorio.rmdir()  # .basalto queda si guarda algo del proyecto (perfil, excepciones)
    estado.limpiar(repo)
    estado.evento(repo, "uninstall", sueltos=sueltos)
    print(f"basalto: línea base quitada de {repo}.")
    for nombre in sueltos:
        print(f"  Quedó {nombre}, que basalto no encadenó, y no se activó. Si es tuyo, quítale "
              "el .local.")


EVENTOS_DE_HOOK = ("pre-tool-use", "post-tool-use")


def _leer_llamada() -> dict:
    try:
        datos = json.loads(sys.stdin.buffer.read().decode("utf-8") or "{}")
    except RecursionError as e:  # json no lo convierte en ValueError: así el hook también deniega
        raise ValueError("la llamada está anidada demasiado hondo") from e
    if not isinstance(datos, dict):
        raise ValueError("la llamada no es un objeto JSON")
    return datos


def _cwd(datos: dict) -> Path:
    cwd = datos.get("cwd")
    return Path(cwd) if isinstance(cwd, str) and cwd else Path.cwd()


def _denegar(agente: str, mensaje: str) -> None:
    if agente == "codex":
        # En Windows, Codex lanza el hook por una shell que convierte el código 2 en 1, y un 1 no
        # bloquea (visto en la prueba con el agente real). La decisión va en JSON con salida 0.
        print(json.dumps({"hookSpecificOutput": {
            "hookEventName": "PreToolUse", "permissionDecision": "deny",
            "permissionDecisionReason": mensaje}}, ensure_ascii=False))
        return
    _err(mensaje)
    raise typer.Exit(2)


@app.command(hidden=True)
def hook(agente: str, evento: str) -> None:
    """Punto de entrada de los hooks del agente. Lee la llamada en JSON por stdin. En PreToolUse,
    para denegar sale con código 2 y el motivo en stderr, que Claude Code y Codex le muestran al
    agente. PostToolUse nunca deniega: devuelve el feedback como additionalContext (ADR-0016)."""
    if evento not in EVENTOS_DE_HOOK or agente not in ("claude", "codex"):
        _err(f"basalto: hook desconocido: {agente} {evento}. Los agentes son claude y codex, y "
             f"los eventos, {', '.join(EVENTOS_DE_HOOK)}.")
        raise typer.Exit(1)
    posterior = evento == "post-tool-use"
    try:
        datos = _leer_llamada()
    except ValueError as e:
        if posterior:
            return  # el feedback nunca falla hacia el agente (ADR-0016, punto 4)
        # Sin poder leer la llamada no se sabe qué hace: se deniega (falla cerrado), y sin
        # la carpeta tampoco se sabe el idioma.
        _denegar(agente, salida.llamada_ilegible(str(e)))
        return
    cwd = _cwd(datos)
    repo = _raiz_del_hook(cwd)
    if repo is None:
        return  # fuera de un repositorio git no hay nada que proteger
    if posterior:
        _feedback(repo, cwd, agente, datos)
        return
    idioma = _idioma(repo)
    orden, rutas = agentes.leer_llamada(agente, datos)
    motivo = evasion.revisar_orden(orden, repo, cwd) if orden else None
    if motivo is None:
        protegidas = [r for r in rutas if evasion.ruta_protegida(r, repo, cwd)]
        if protegidas:
            motivo = evasion.Motivo(salida.protegidas(protegidas),
                                    salida.protegidas(protegidas, "en"))
    if motivo is None:
        mensaje = _revisar_instalacion(repo, cwd, orden, agente, idioma) if orden else None
        if mensaje:
            _denegar(agente, mensaje)
        elif orden is not None:
            _antes_de_la_shell(repo, agente, datos)
        return
    estado.evento(repo, "evasion-denegada", agente=agente, herramienta=datos.get("tool_name"),
                  motivo=motivo.es, orden=(orden or "")[:300], rutas=rutas[:10])
    _denegar(agente, salida.denegada(motivo(idioma), idioma))


def _raiz_del_hook(cwd: Path) -> Path | None:
    """La raíz del repositorio de la llamada. Dentro de `.git` git no encuentra la raíz de trabajo:
    es la carpeta que contiene ese `.git` (ADR-0019, punto 2)."""
    try:
        return g.raiz(cwd)
    except (g.ErrorGit, OSError):
        pass
    try:
        carpeta = cwd.resolve()
    except OSError:
        return None
    for p in (carpeta, *carpeta.parents):
        if p.name.lower() == ".git":
            try:
                return g.raiz(p.parent)
            except (g.ErrorGit, OSError):
                return None
    return None


def _editadas(repo: Path, cwd: Path, rutas: list[str]) -> list[str]:
    """Las rutas editadas que el gate vería: dentro del repositorio, fuera de `.git/`, que siguen
    en el disco y que git no ignora (ADR-0016, punto 2). Desde la raíz, sin repetir."""
    elegidas = []
    base = repo.resolve()
    for ruta in rutas:
        p = Path(ruta)
        p = p if p.is_absolute() else cwd / p
        try:
            relativa = p.resolve().relative_to(base).as_posix()
        except (ValueError, OSError):
            continue
        if relativa.split("/")[0] == ".git" or not (base / relativa).is_file():
            continue
        elegidas.append(relativa)
    elegidas = list(dict.fromkeys(elegidas))
    ignoradas = g.ignorados(repo, elegidas)
    return [r for r in elegidas if r not in ignoradas]


def _llamada(datos: dict) -> tuple[str, str]:
    """Qué empareja el PreToolUse de una orden con su PostToolUse: el id de la llamada a la
    herramienta; si el agente no lo manda, la sesión; y si tampoco, el árbol de trabajo. Devuelve
    cuál de los tres se usó y la clave."""
    for campo, nombre in (("tool_use_id", "llamada"), ("session_id", "sesion")):
        valor = datos.get(campo)
        if isinstance(valor, str) and valor:
            return nombre, f"{campo}:{valor}"
    return "repositorio", ""


def _antes_de_la_shell(repo: Path, agente: str, datos: dict) -> None:
    """Guarda la instantánea de los archivos sin commitear antes de una orden de shell que el
    filtro dejó pasar (ADR-0033, punto 2). Nunca deniega ni falla: el PreToolUse de Claude Code
    lleva onFailure "block", y sin instantánea la orden solo queda sin aviso (punto 5). Por lo
    mismo tiene un plazo (instantanea.PLAZO), menor que el del hook."""
    _, llamada = _llamada(datos)

    def tomar_y_guardar() -> None:
        try:
            try:
                firmas, carpetas = instantanea.tomar(repo)
                estado.guardar_instantanea(repo, llamada,
                                           {"archivos": firmas, "carpetas": carpetas})
            except instantanea.Omitida as e:
                estado.guardar_instantanea(repo, llamada, {"omitida": str(e)})
        except Exception as e:
            try:
                estado.sacar_instantanea(repo, llamada)  # que no quede una anterior
                estado.evento(repo, "feedback-error", agente=agente,
                              detalle=f"instantánea: {type(e).__name__}: {str(e)[:500]}")
            except Exception:  # ni el log puede fallar hacia el agente
                pass

    # El plazo de `tomar` se mira entre un archivo y el siguiente: no corta una lectura que se
    # queda pegada (un disco de red, un FIFO) ni cubre el guardado. Por eso todo va en un hilo
    # que el hook espera solo hasta PLAZO_DEL_HOOK. Si no terminó, el hook sigue sin tocar nada
    # más, el proceso sale y se lleva el hilo; el PostToolUse anotará que no hubo instantánea.
    hilo = threading.Thread(target=tomar_y_guardar, daemon=True)
    hilo.start()
    hilo.join(instantanea.PLAZO_DEL_HOOK)


def _cambiados_por_la_shell(repo: Path, datos: dict) -> tuple[list[str] | None, dict]:
    """Los archivos que cambió la orden de shell que acaba de correr y los datos del evento
    (ADR-0033, puntos 2, 4 y 6). Sin archivos (None) cuando un tope o la falta de la instantánea
    dejan la orden sin aviso; el motivo va en `omitido`."""
    por, llamada = _llamada(datos)
    origen = {"origen": "shell", "instantanea_por": por}
    antes = estado.sacar_instantanea(repo, llamada)
    previas = antes.get("archivos") if antes else None
    if not isinstance(previas, dict):
        motivo = (antes or {}).get("omitida") or "sin instantánea previa de la orden"
        return None, {**origen, "omitido": str(motivo)[:300]}
    try:
        ahora, carpetas = instantanea.tomar(repo)
    except instantanea.Omitida as e:
        return None, {**origen, "omitido": str(e)}
    cambiados = instantanea.cambiados(previas, ahora)
    # Una carpeta que no se detalla cuenta como cambiada si es nueva, si cambió de archivos o
    # si ya no está.
    previas_carpetas = antes.get("carpetas") if isinstance(antes.get("carpetas"), dict) else {}
    carpetas_cambiadas = sorted(c for c in {**previas_carpetas, **carpetas}
                                if previas_carpetas.get(c) != carpetas.get(c))
    return cambiados[:instantanea.TOPE_REVISION], {
        **origen, "cambiados": len(cambiados),
        "fuera_de_tope": max(0, len(cambiados) - instantanea.TOPE_REVISION),
        "carpetas_sin_detallar": len(carpetas), "carpetas_cambiadas": carpetas_cambiadas[:20]}


def _feedback(repo: Path, cwd: Path, agente: str, datos: dict) -> None:
    """Lo que el gate diría de lo editado, como additionalContext (ADR-0016), o de lo que cambió
    una orden de shell (ADR-0033). Nunca bloquea: cualquier error sale en silencio y queda en el
    log."""
    t0 = time.perf_counter()
    try:
        orden, rutas = agentes.leer_llamada(agente, datos)
        origen: dict = {"origen": "edicion"}
        # Claude Code llama por otro evento cuando la orden terminó con error (ADR-0033, punto
        # 7); la respuesta tiene que nombrar el evento que la pidió.
        tras_falla = datos.get("hook_event_name") == "PostToolUseFailure"
        if orden is not None:
            cambiados, origen = _cambiados_por_la_shell(repo, datos)
            if tras_falla:
                origen["tras_falla"] = True
            if cambiados is None:
                estado.evento(repo, "feedback", agente=agente, **origen, archivos=[],
                              segundos=round(time.perf_counter() - t0, 2), hallazgos=[],
                              avisos=[])
                return
            rutas, cwd = cambiados, repo
        elegidas = _editadas(repo, cwd, rutas)
        if not elegidas:
            # Lo que la orden cambió y no se revisa (una carpeta sobre el tope, algo que ya no
            # es un archivo) queda en el log aunque no haya nada que analizar.
            if orden is not None and (origen["cambiados"] or origen["carpetas_cambiadas"]):
                estado.evento(repo, "feedback", agente=agente, **origen, archivos=[],
                              segundos=round(time.perf_counter() - t0, 2), hallazgos=[],
                              avisos=[])
            return
        fb = gate.revisar_en_disco(repo, elegidas, _fuentes(repo))
        estado.evento(repo, "feedback", agente=agente, **origen, archivos=elegidas[:20],
                      segundos=round(time.perf_counter() - t0, 2),
                      hallazgos=_hallazgos(fb.nuevos), avisos=_hallazgos(fb.avisos),
                      exceptuados=_hallazgos([h for h, _ in fb.exceptuados]),
                      sin_analizar=fb.sin_analizar, sin_verificar=fb.sin_verificar,
                      consultas=len(fb.consultas))
        if fb.nuevos:
            _anotar_bloqueados(repo, fb.nuevos)
        texto = salida.feedback(fb, _idioma(repo))
        if texto:
            nombre = "PostToolUseFailure" if tras_falla else "PostToolUse"
            print(json.dumps({"hookSpecificOutput": {"hookEventName": nombre,
                                                     "additionalContext": texto}},
                             ensure_ascii=False))
    except Exception as e:
        try:
            estado.evento(repo, "feedback-error", agente=agente,
                          segundos=round(time.perf_counter() - t0, 2),
                          detalle=f"{type(e).__name__}: {str(e)[:500]}")
        except (OSError, g.ErrorGit):
            pass


def _revisar_instalacion(repo: Path, cwd: Path, orden: str, agente: str,
                         idioma: str) -> str | None:
    """Las dependencias que instala la orden, verificadas antes de que se instalen (ADR-0014,
    punto 1), menos las que cubren las excepciones del disco, donde las acaba de escribir el
    humano (ADR-0015, punto 4). Devuelve el motivo para denegar, o None si pasa."""
    instalacion = dependencias.de_la_orden(orden)
    deps = list(instalacion.dependencias)
    verificador = dependencias.Verificador.de(_fuentes(repo))
    try:
        if instalacion.de_manifiestos:
            extra = []
            for r in instalacion.requirements:
                # Una URL o un archivo fuera del repositorio no se pueden verificar (ADR-0014,
                # punto 7): no hay versión en HEAD con que comparar ni gate que los vea después.
                try:
                    if dependencias.es_url(r):
                        raise ValueError(r)
                    extra.append((cwd / r).resolve().relative_to(repo.resolve()).as_posix())
                except ValueError:
                    deps.append(dependencias.Dependencia("pypi", r, "", 0, r))
            deps += dependencias.nuevas(*gate.manifiestos_en_disco(repo, extra))
        if not deps:
            return None
        vigentes = excepciones.del_disco(repo)
        veredictos = verificador.verificar(deps)
    except (dependencias.ErrorDeVerificacion, excepciones.ExcepcionesInvalidas, g.ErrorGit,
            OSError) as e:
        detalle = (f"{excepciones.RUTA} no es válido ({e})"
                   if isinstance(e, excepciones.ExcepcionesInvalidas) else str(e))
        estado.evento(repo, "instalacion-no-verificada", agente=agente, orden=orden[:300],
                      detalle=detalle[:500], consultas=verificador.consultas[:50])
        return salida.instalacion_no_verificada(detalle, idioma)
    denegadas, exceptuadas = excepciones.aplicar(
        [gate.hallazgo_de_dependencia(v) for v in veredictos], vigentes)
    estado.evento(repo, "instalacion-revisada", agente=agente, orden=orden[:300],
                  denegadas=[f"{h.regla}:{h.paquete}" for h in denegadas],
                  exceptuadas=[f"{h.regla}:{h.paquete}" for h, _ in exceptuadas],
                  consultas=verificador.consultas[:50])
    if not denegadas:
        return None
    _anotar_bloqueados(repo, denegadas)
    return salida.instalacion_denegada(denegadas, idioma)


@app.command("git-hook", hidden=True)
def git_hook(nombre: str) -> None:
    """Punto de entrada de los hooks de git que instala `basalto init`."""
    repo = g.raiz(Path.cwd())
    if nombre == "pre-commit":
        check(commit=None, carpeta=repo)
    elif nombre in ("post-commit", "post-merge", "post-applypatch"):
        commit = g.git("rev-parse", "HEAD", cwd=repo).strip()
        # Un fast-forward a commits que ya están en el remoto (un `git pull`) no trae nada
        # propio: el pre-push tampoco los revisa.
        if nombre != "post-merge" or not g.en_remoto(repo, commit):
            _analizar_commit(repo, commit, nombre)
    elif nombre == "pre-push":
        _pre_push(repo, sys.stdin.read())
    else:
        _err(f"basalto: hook de git desconocido: {nombre}")
        raise typer.Exit(1)


def _analizar_commit(repo: Path, commit: str, hook: str) -> None:
    """post-commit, post-merge y post-applypatch (ADR-0007, punto 6): si el paso del primer padre a
    `commit` no está aprobado por composición, lo analiza como el pre-push. Si está limpio lo
    aprueba; si trae hallazgos nuevos o el gate no puede analizarlo, avisa y lo registra como no
    aprobado. Así quedan aprobados un revert, un cherry-pick, un rebase, un merge o un `git am`
    limpios, que no pasan por el pre-commit, y se detecta el commit cuyo índice cambió mientras
    corría el pre-commit."""
    paso = _paso_del_commit(repo, commit)
    if _aprobado(repo, paso, commit) or estado.no_aprobado(repo, commit):
        return
    t0 = time.perf_counter()
    try:
        problemas = _auditar(repo, paso, f"en el commit {commit[:12]}")
        resultado = None if problemas else _analizar_commit_paso(repo, paso, commit)
    except _ERRORES_DEL_GATE as e:
        estado.evento(repo, "error-del-gate", detalle=str(e)[:500])
        estado.marcar_no_aprobado(repo, commit)
        estado.evento(repo, "commit-no-aprobado", commit=commit, hook=hook,
                      motivo="error-del-gate")
        _err(salida.commit_no_analizado(commit, str(e), _idioma(repo)))
        return
    if resultado is None:
        # Un bloque alterado deja el paso sin aprobar, igual que un hallazgo (ADR-0009, 13).
        estado.marcar_no_aprobado(repo, commit)
        estado.evento(repo, "commit-no-aprobado", commit=commit, hook=hook,
                      motivo="gobernanza-alterada", problemas=problemas[:10])
        _err(salida.gobernanza_del_commit(commit, problemas, idioma=_idioma(repo)))
        return
    segundos = round(time.perf_counter() - t0, 2)
    _avisos_del_paso(repo, resultado, commit=commit, hook=hook)
    if not resultado.nuevos:
        _aprobar(repo, paso, resultado, commit)
        estado.evento(repo, "aprobado", commit=commit, hook=hook, segundos=segundos,
                      archivos=resultado.archivos, previos=resultado.previos)
        return
    estado.marcar_no_aprobado(repo, commit)
    estado.evento(repo, "commit-no-aprobado", commit=commit, hook=hook, segundos=segundos,
                  hallazgos=_hallazgos(resultado.nuevos))
    _anotar_bloqueados(repo, resultado.nuevos)
    _err(salida.commit_con_hallazgos(commit, resultado.nuevos, _idioma(repo)))


def _por_enviar(repo: Path, refs: str) -> list[str]:
    """Los commits que se van a enviar y que no están en el remoto: ni en el sha remoto que
    entrega git ni en las refs remotas. Tampoco los de la historia previa a basalto, cuyos
    hallazgos son existentes."""
    previa = estado.historia_previa(repo)
    pendientes: list[str] = []
    for linea in refs.splitlines():
        partes = linea.split()
        if len(partes) != 4 or set(partes[1]) == {"0"}:
            continue  # borrado de rama remota
        conocidos = ["--remotes", *([previa] if previa else [])]
        if set(partes[3]) != {"0"} and g.existe(repo, partes[3]):
            conocidos.append(partes[3])
        lista = g.git("rev-list", "--reverse", partes[1], "--not", *conocidos, cwd=repo)
        pendientes += [c for c in lista.split() if c not in pendientes]
    return pendientes


def _pre_push(repo: Path, refs: str) -> None:
    """Bloquea si alguno de los commits por enviar cuyo paso no está aprobado trae hallazgos nuevos
    frente a su padre o el bloque de AGENTS.md alterado (ADR-0009, punto 13)."""
    bloqueados, alterados = [], []
    for commit in _por_enviar(repo, refs):
        paso = _paso_del_commit(repo, commit)
        if _aprobado(repo, paso, commit):
            continue
        try:
            problemas = _auditar(repo, paso, f"en el commit {commit[:12]}")
        except _ERRORES_DEL_GATE as e:
            _error_del_gate(repo, e)
            raise typer.Exit(1) from e
        if problemas:
            alterados.append((commit, problemas))
            continue
        resultado = _revisar(repo, paso, commit)
        if resultado is None:
            raise typer.Exit(1)
        _avisos_del_paso(repo, resultado, commit=commit, hook="pre-push")
        if resultado.nuevos:
            bloqueados.append((commit, resultado.nuevos))
            _anotar_bloqueados(repo, resultado.nuevos)
        else:
            _aprobar(repo, paso, resultado, commit)
    idioma = _idioma(repo)
    for commit, problemas in alterados:
        estado.evento(repo, "push-bloqueado", commit=commit, motivo="gobernanza-alterada",
                      problemas=problemas[:10])
        _err(salida.gobernanza_del_commit(commit, problemas, push=True, idioma=idioma))
    for commit, nuevos in bloqueados:
        estado.evento(repo, "push-bloqueado", commit=commit, hallazgos=_hallazgos(nuevos))
        _err(salida.push_bloqueado(commit, nuevos, idioma))
    if bloqueados or alterados:
        raise typer.Exit(1)


# ----- Baseline y excepciones (ADR-0015) -----

@app.command()
def baseline(
    carpeta: Annotated[Path | None, typer.Option(
        help="Carpeta del repositorio; por omisión, la de la carpeta actual.")] = None,
    como_json: Annotated[bool, typer.Option(
        "--json", help="Imprime el informe completo en JSON.")] = False,
) -> None:
    """Informa los hallazgos que ya están en HEAD, sin bloquear: todos sus archivos con las reglas
    y gitleaks, y sus dependencias declaradas con el verificador (por red). Sale con 1 solo si
    algo no se pudo analizar."""
    repo = _raiz(carpeta)
    idioma = _idioma(repo)
    t0 = time.perf_counter()
    try:
        informe = linea_base.revisar(repo, _fuentes(repo))
    except _ERRORES_DEL_GATE as e:
        _err(f"basalto: no se pudo hacer la línea base: {e}")
        raise typer.Exit(1) from e
    if informe is None:
        print("basalto: el repositorio no tiene commits; no hay hallazgos previos.")
        return
    datos = linea_base.como_dict(informe)
    archivo = estado.guardar_linea_base(repo, datos)
    estado.evento(repo, "linea-base", head=informe.head,
                  segundos=round(time.perf_counter() - t0, 2), archivos=informe.archivos,
                  errores=sum(1 for h in informe.hallazgos if h.bloquea),
                  avisos=sum(1 for h in informe.hallazgos if not h.bloquea),
                  exceptuados=len(informe.exceptuados), sin_uso=len(informe.sin_uso),
                  sin_analizar=informe.sin_analizar[:20],
                  error_dependencias=informe.error_dependencias,
                  consultas=len(informe.consultas))
    if como_json:
        print(json.dumps(datos, ensure_ascii=False))
    else:
        print(salida.linea_base(informe, str(archivo), excepciones.RUTA, idioma))
    if not informe.completo:
        raise typer.Exit(1)


@app.command()
def report(
    carpeta: Annotated[Path | None, typer.Option(
        help="Carpeta del repositorio; por omisión, la de la carpeta actual.")] = None,
    como_json: Annotated[bool, typer.Option(
        "--json", help="Imprime el informe en JSON.")] = False,
) -> None:
    """Resume el log local de eventos (bloqueos, remediación, evasiones denegadas, tiempos) y lo
    versionado en HEAD (perfil y excepciones). No escribe nada."""
    repo = _raiz(carpeta)
    datos = reporte.generar(repo)
    if como_json:
        print(json.dumps(datos, ensure_ascii=False))
    else:
        print(salida.reporte(datos, excepciones.RUTA, _idioma(repo)))


excepcion_app = typer.Typer(no_args_is_help=True,
                            help="Excepciones del gate (.basalto/excepciones.yaml), que crea el "
                                 "humano.")
app.add_typer(excepcion_app, name="excepcion")
_ID = re.compile(r"[0-9a-f]{8,24}")
_SI = ("s", "si", "sí", "y", "yes")


def _hallazgo_del_id(repo: Path, id_: str) -> dict:
    """El hallazgo bloqueado, o de la última baseline, cuyo id empieza con `id_`."""
    prefijo = id_.strip().lower()
    if not _ID.fullmatch(prefijo):
        _err(f"basalto: el id tiene que ser de 8 a 24 caracteres hexadecimales, como lo muestra "
             f"basalto: {id_}")
        raise typer.Exit(2)
    candidatos: dict[tuple[str, str], dict] = {}
    for h in estado.hallazgos_de_linea_base(repo) + estado.bloqueados(repo):
        if h["huella"].startswith(prefijo) and isinstance(h.get("regla"), str):
            candidatos[(h["huella"], h["regla"])] = h
    if not candidatos:
        _err(f"basalto: no hay un hallazgo con el id {prefijo} entre los que bloqueó basalto en "
             "este repositorio ni en la última línea base. Repite lo que se bloqueó (el commit o "
             "la instalación) o corre basalto baseline, y usa el id que muestran.")
        raise typer.Exit(1)
    if len(candidatos) > 1:
        _err(f"basalto: el id {prefijo} corresponde a {len(candidatos)} hallazgos; usa más "
             "caracteres.")
        raise typer.Exit(1)
    return next(iter(candidatos.values()))


def _autor_de_git(repo: Path) -> str | None:
    partes = []
    for clave in ("user.name", "user.email"):
        try:
            valor = g.git("config", "--get", clave, cwd=repo).strip()
        except g.ErrorGit:
            valor = ""
        partes.append(valor)
    nombre, correo = partes
    if not (nombre or correo):
        return None
    return f"{nombre} <{correo}>" if nombre and correo else nombre or correo


@excepcion_app.command("agregar")
def excepcion_agregar(
    id_: Annotated[str, typer.Argument(
        metavar="ID", help="El id del hallazgo, como lo muestra basalto (8 caracteres o más).")],
    justificacion: Annotated[str | None, typer.Option(
        help="Por qué el hallazgo no es un problema; si falta, se pregunta.")] = None,
    autor: Annotated[str | None, typer.Option(
        help="Quién aprueba la excepción; por omisión, user.name y user.email de git.")] = None,
    carpeta: Annotated[Path | None, typer.Option(
        help="Carpeta del repositorio; por omisión, la de la carpeta actual.")] = None,
) -> None:
    """Agrega una excepción para un hallazgo a .basalto/excepciones.yaml. La corre el humano en
    una terminal; el agente no puede (ADR-0015, punto 3). Vale hasta que se borra su entrada."""
    repo = _raiz(carpeta)
    if not _hay_terminal():
        _err("basalto: `excepcion agregar` pide confirmación en una terminal: la corre el "
             "humano, no el agente.")
        raise typer.Exit(1)
    h = _hallazgo_del_id(repo, id_)
    archivo = repo / excepciones.RUTA
    try:
        actual = archivo.read_bytes() if archivo.is_file() else None
        actuales = excepciones.cargar(actual) if actual else []
    except excepciones.ExcepcionesInvalidas as e:
        _err(f"basalto: {excepciones.RUTA} no es válido; corrígelo antes de agregar:\n"
             + "\n".join(f"  - {x}" for x in e.errores))
        raise typer.Exit(1) from e
    if any(e.huella == h["huella"] and e.regla == h["regla"] for e in actuales):
        print(f"basalto: ya hay una excepción para ese hallazgo en {excepciones.RUTA}.")
        return
    autor = autor or _autor_de_git(repo)
    if not autor:
        _err("basalto: git no tiene user.name ni user.email; indica quién aprueba con --autor.")
        raise typer.Exit(2)
    mensaje = h.get("mensaje", {}).get("es", "") if isinstance(h.get("mensaje"), dict) else ""
    print(f"Hallazgo: [{h['regla']}] {h.get('cwe', '')} en {h.get('donde', '')}"
          + (f":{h['linea']}" if h.get("ruta") == h.get("donde") and h.get("linea") else ""))
    if mensaje:
        print(f"  {mensaje}")
    if justificacion is None:
        justificacion = typer.prompt("Justificación (por qué no es un problema)")
    try:
        nueva = excepciones.validar({"version": excepciones.VERSION, "excepciones": [{
            "huella": h["huella"], "regla": h["regla"], "cwe": h.get("cwe", ""),
            "donde": h.get("donde") or h.get("ruta") or "?", "autor": autor,
            "justificacion": justificacion, "creada": dt.date.today()}]})[0]
    except excepciones.ExcepcionesInvalidas as e:
        _err("basalto: la excepción no es válida:\n" + "\n".join(f"  - {x}" for x in e.errores))
        raise typer.Exit(2) from e
    print(f"Autor: {nueva.autor}\nJustificación: {nueva.justificacion}")
    respuesta = typer.prompt("¿Agregar la excepción? No vence: vale hasta que borres su entrada. "
                             "[s/N]", default="n", show_default=False)
    if respuesta.strip().lower() not in _SI:
        _err("basalto: no se cambió nada.")
        raise typer.Exit(1)
    texto, reescrito = excepciones.con_una_mas(actual, nueva)
    archivo.parent.mkdir(parents=True, exist_ok=True)
    archivo.write_bytes(texto.encode("utf-8"))
    estado.evento(repo, "excepcion-agregada", excepcion=nueva.como_dict())
    if reescrito:
        print(f"basalto: {excepciones.RUTA} se reescribió entero para agregarla; revisa que no "
              "falte nada que hayas escrito a mano (comentarios).")
    print(f"basalto: excepción agregada en {excepciones.RUTA}. Commitéala junto con el cambio:")
    print(f"  git add {excepciones.RUTA}")


# ----- Reglas del proyecto (ADR-0020) -----

regla_app = typer.Typer(no_args_is_help=True,
                        help="Reglas del proyecto (.basalto/reglas/): las propone el agente con "
                             "sus casos y las aprueba el humano.")
app.add_typer(regla_app, name="regla")


def _propuesta(archivo: Path) -> tuple[bytes, reglas_proyecto.ReglaDelProyecto]:
    try:
        contenido = archivo.read_bytes()
    except OSError as e:
        _err(f"basalto: no se pudo leer {archivo}: {e}")
        raise typer.Exit(1) from e
    try:
        return contenido, reglas_proyecto.cargar(contenido, aprobada=False)
    except reglas_proyecto.ReglaInvalida as e:
        _err(f"basalto: {archivo} no es una propuesta de regla válida:\n"
             + "\n".join(f"  - {x}" for x in e.errores))
        raise typer.Exit(1) from e


def _probar(regla: reglas_proyecto.ReglaDelProyecto, idioma: str) -> bool:
    try:
        prueba = gate.probar_regla(regla)
    except BinarioNoDisponible as e:
        _err(f"basalto: no se pudo probar la regla: {e}")
        raise typer.Exit(1) from e
    (print if prueba.pasa else _err)(salida.prueba_de_regla(prueba, idioma))
    return prueba.pasa


def _idioma_de(carpeta: Path | None) -> str:
    """El idioma del registro si `carpeta` está en un repositorio; `regla probar` corre también
    fuera de uno."""
    try:
        return _idioma(g.raiz((carpeta or Path.cwd()).resolve()))
    except (g.ErrorGit, OSError):
        return instalar.IDIOMAS[0]


@regla_app.command("probar")
def regla_probar(
    archivo: Annotated[Path, typer.Argument(metavar="ARCHIVO",
                                            help="El YAML de la propuesta.")],
    carpeta: Annotated[Path | None, typer.Option(
        help="Carpeta del repositorio, para el idioma; por omisión, la actual.")] = None,
) -> None:
    """Prueba una regla propuesta sobre sus casos: pasa si marca cada caso vulnerable y ningún
    benigno. La puede correr el agente (ADR-0020, punto 2)."""
    _, regla = _propuesta(archivo)
    if not _probar(regla, _idioma_de(carpeta)):
        raise typer.Exit(1)


@regla_app.command("aprobar")
def regla_aprobar(
    archivo: Annotated[Path, typer.Argument(metavar="ARCHIVO",
                                            help="El YAML de la propuesta.")],
    justificacion: Annotated[str | None, typer.Option(
        help="Por qué el proyecto necesita la regla; si falta, se pregunta.")] = None,
    autor: Annotated[str | None, typer.Option(
        help="Quién aprueba la regla; por omisión, user.name y user.email de git.")] = None,
    carpeta: Annotated[Path | None, typer.Option(
        help="Carpeta del repositorio; por omisión, la de la carpeta actual.")] = None,
) -> None:
    """Aprueba una regla propuesta y la escribe en .basalto/reglas/. La corre el humano en una
    terminal; el agente no puede (ADR-0020, punto 3). Desde que se commitea, corre en el gate."""
    repo = _raiz(carpeta)
    if not _hay_terminal():
        _err("basalto: `regla aprobar` pide confirmación en una terminal: la corre el humano, no "
             "el agente.")
        raise typer.Exit(1)
    contenido, regla = _propuesta(archivo)
    print(contenido.decode("utf-8-sig").rstrip("\n") + "\n")
    if not _probar(regla, "es"):
        raise typer.Exit(1)
    ruta = reglas_proyecto.ruta_de(regla.nombre)
    destino = repo / ruta
    reemplaza = destino.exists()
    if reemplaza:
        print(f"basalto: reemplaza la regla aprobada que ya está en {ruta}.")
    autor = autor or _autor_de_git(repo)
    if not autor:
        _err("basalto: git no tiene user.name ni user.email; indica quién aprueba con --autor.")
        raise typer.Exit(2)
    if justificacion is None:
        justificacion = typer.prompt("Justificación (por qué el proyecto necesita esta regla)")
    try:
        aprobacion = reglas_proyecto.aprobacion(autor, justificacion, dt.date.today())
    except reglas_proyecto.ReglaInvalida as e:
        _err("basalto: la aprobación no es válida:\n" + "\n".join(f"  - {x}" for x in e.errores))
        raise typer.Exit(2) from e
    print(f"Autor: {aprobacion.autor}\nJustificación: {aprobacion.justificacion}")
    respuesta = typer.prompt("¿Aprobar la regla? Desde que la commitees, el gate la corre en cada "
                             "commit. [s/N]", default="n", show_default=False)
    if respuesta.strip().lower() not in _SI:
        _err("basalto: no se cambió nada.")
        raise typer.Exit(1)
    destino.parent.mkdir(parents=True, exist_ok=True)
    destino.write_bytes(reglas_proyecto.aprobada(contenido, regla, aprobacion).encode("utf-8"))
    estado.evento(repo, "regla-aprobada", regla=regla.id, aprobacion=aprobacion.como_dict(),
                  reemplaza=reemplaza)
    print(f"basalto: regla aprobada en {ruta}. Commitéala:")
    print(f"  git add {ruta}")


# ----- Perfil del proyecto (ADR-0009, puntos 2 y 3) -----

perfil_app = typer.Typer(no_args_is_help=True,
                         help="Perfil del proyecto (.basalto/perfil.yaml), que activa directrices "
                              "además de las que aplican siempre.")
app.add_typer(perfil_app, name="perfil")
BORRADOR = "perfil-borrador.yaml"


def _leer_perfil(archivo: str) -> str:
    try:
        crudo = sys.stdin.buffer.read() if archivo == "-" else Path(archivo).read_bytes()
        texto = crudo.decode("utf-8-sig")
    except (OSError, UnicodeDecodeError) as e:
        _err(f"basalto: no se pudo leer el perfil de {archivo}: {e}")
        raise typer.Exit(1) from e
    texto = texto.replace("\r\n", "\n")
    return texto if texto.endswith("\n") else texto + "\n"


def _perfil_aceptado(repo: Path) -> dict | None:
    """La unión del perfil máximo local, el del último commit, el de lo preparado y el del disco
    (ADR-0009, punto 13): `guardar` no puede reducir ninguno, así que mover HEAD no le sirve al
    agente para quitarse directrices. Si alguno no vale, no se puede saber si el nuevo reduce:
    falla."""
    fuentes = (("del perfil máximo local", lambda: estado.perfil_maximo(repo)),
               ("del último commit",
                lambda: perfil.del_arbol(repo, "HEAD") if g.existe(repo, "HEAD") else None),
               ("de lo preparado", lambda: perfil.del_arbol(repo, None)),
               ("del disco", lambda: perfil.del_disco(repo)))
    vistos = []
    for donde, leer in fuentes:
        try:
            vistos.append(leer())
        except (perfil.PerfilInvalido, estado.PerfilMaximoInvalido) as e:
            _err(f"basalto: el perfil {donde} no es válido, así que no se puede saber si este lo "
                 "reduce. Lo corrige el humano:\n"
                 + "\n".join(f"  - {x}" for x in getattr(e, "errores", [str(e)])))
            raise typer.Exit(1) from e
    return perfil.maximo(*vistos)


def _politicas_activas(datos: dict | None, idioma: str = "es") -> list[str]:
    return [f"  - {p.titulo(idioma)} ({', '.join(p.cwe)}{gobernanza.marca_de_regla(p, idioma)})"
            for p in politicas.activas(perfil.activacion(datos))]


def _sugerir_reglas(datos: dict, textos: dict[str, str]) -> None:
    """ADR-0020, punto 6: las dependencias sin cobertura son el insumo de las reglas del
    proyecto."""
    nombres = [d["nombre"] for d in datos.get("dependencias_sin_cobertura") or []]
    if nombres:
        print(textos["sin_cobertura"].format(nombres=", ".join(nombres[:10])))


@perfil_app.command("guardar")
def perfil_guardar(
    archivo: Annotated[str, typer.Option(
        help="Archivo YAML con el perfil; - lo lee de la entrada estándar.")] = "-",
    borrador: Annotated[bool, typer.Option(
        help="Guarda un borrador en .git/basalto/ sin exigir el núcleo completo; reemplaza el "
             "anterior.")] = False,
    carpeta: Annotated[Path | None, typer.Option(
        help="Carpeta del repositorio; por omisión, la de la carpeta actual.")] = None,
) -> None:
    """Valida el perfil y lo guarda en .basalto/perfil.yaml, o como borrador. Solo agrega
    respecto del perfil del último commit: una reducción la hace el humano editando el archivo."""
    repo = _raiz(carpeta)
    registro = instalar.leer_registro(repo)
    textos = {k: t(instalar.idioma(registro)) for k, t in salida.PERFIL.items()}
    texto = _leer_perfil(archivo)
    try:
        datos = perfil.cargar(texto, borrador=borrador, repo=repo)
    except perfil.PerfilInvalido as e:
        _err(textos["no_vale"] + "\n" + "\n".join(f"  - {x}" for x in e.errores))
        raise typer.Exit(1) from e
    if borrador:
        destino = estado.directorio(repo) / BORRADOR
        destino.write_bytes(texto.encode("utf-8"))
        estado.evento(repo, "perfil-borrador", campos=sorted(k for k in datos if k != "version"))
        print(textos["borrador"].format(destino=destino))
        return
    reducciones = perfil.reducciones(_perfil_aceptado(repo), datos)
    if reducciones:
        estado.evento(repo, "perfil-reduccion-rechazada", reducciones=reducciones)
        _err("\n".join([textos["reduce"], *(f"  - {x}" for x in reducciones),
                        textos["reduce_pie"].format(ruta=perfil.RUTA)]))
        raise typer.Exit(1)
    plan = None
    if registro.get("gobernanza"):
        try:
            plan = gobernanza.planear(repo, registro, registro["agentes"], datos,
                                      solo_bloques=True)
        except (gobernanza.ErrorDeGobernanza, politicas.ErrorDePoliticas) as e:
            _err(textos["no_cabe"].format(e=e))
            raise typer.Exit(1) from e
    destino = repo / perfil.RUTA
    destino.parent.mkdir(parents=True, exist_ok=True)
    destino.write_bytes(texto.encode("utf-8"))
    estado.ampliar_perfil_maximo(repo, datos)
    if plan is not None:
        gobernanza.aplicar(repo, plan, registro)
        instalar.guardar_registro(repo, registro)
    (estado.directorio(repo) / BORRADOR).unlink(missing_ok=True)
    activas = politicas.activas(perfil.activacion(datos))
    estado.evento(repo, "perfil-guardado", politicas=[p.id for p in activas])
    print(textos["guardado"].format(ruta=perfil.RUTA))
    print("\n".join(_politicas_activas(datos, instalar.idioma(registro))))
    _sugerir_reglas(datos, textos)
    if plan is not None:
        pendientes = _sin_versionar(repo, _adopcion(registro, registro.get("agentes", [])))
        # El perfil va dentro de `.basalto` si la carpeta entera está pendiente.
        rutas = [next((p for p in pendientes if r.startswith(p + "/")), r)
                 for r in (perfil.RUTA, gobernanza.AGENTS)]
        print(textos["commitea"])
        if pendientes:
            print(textos["init_pendiente"])
        print(f"  git add {' '.join(dict.fromkeys(rutas + pendientes))}")
    else:
        print(textos["sin_init"])


@perfil_app.command("reducir")
def perfil_reducir(
    carpeta: Annotated[Path | None, typer.Option(
        help="Carpeta del repositorio; por omisión, la de la carpeta actual.")] = None,
) -> None:
    """Baja el perfil máximo local al perfil del disco, ya commiteado. Lo corre el humano en una
    terminal después de commitear la reducción; el agente no puede (ADR-0009, punto 13)."""
    repo = _raiz(carpeta)
    if not _hay_terminal():
        _err("basalto: `perfil reducir` pide confirmación en una terminal: lo corre el humano, "
             "no el agente.")
        raise typer.Exit(1)
    try:
        disco = perfil.del_disco(repo)
        commiteado = perfil.del_arbol(repo, "HEAD") if g.existe(repo, "HEAD") else None
    except perfil.PerfilInvalido as e:
        _err("basalto: el perfil no es válido; corrígelo antes de reducir:\n"
             + "\n".join(f"  - {x}" for x in e.errores))
        raise typer.Exit(1) from e
    pendientes = perfil.reducciones(commiteado, disco)
    if pendientes:
        _err(f"basalto: el {perfil.RUTA} del disco reduce el del último commit ("
             + "; ".join(pendientes) + "). Commitea primero la reducción: el gate suma el perfil "
             "de la base de cada commit que revisa. Después vuelve a correr basalto perfil "
             "reducir.")
        raise typer.Exit(1)
    try:
        maximo, ilegible = estado.perfil_maximo(repo), None
    except estado.PerfilMaximoInvalido as e:
        maximo, ilegible = None, str(e)
    quita = perfil.reducciones(maximo, disco) if maximo else []
    if not quita and ilegible is None:
        print("basalto: el perfil máximo local no tiene nada que el perfil del disco no tenga; no "
              "hay nada que reducir.")
        return
    print(f"basalto: el perfil máximo local baja al de {perfil.RUTA}"
          + (f" (el registro no se puede leer: {ilegible})" if ilegible else "")
          + ". Deja de activar:")
    print("\n".join(f"  - {x}" for x in quita) or "  (nada que se pueda leer)")
    respuesta = typer.prompt("¿Bajarlo? [s/N]", default="n", show_default=False)
    if respuesta.strip().lower() not in ("s", "si", "sí", "y", "yes"):
        _err("basalto: no se cambió nada.")
        raise typer.Exit(1)
    estado.fijar_perfil_maximo(repo, perfil.maximo(disco))
    estado.evento(repo, "perfil-maximo-reducido", reducciones=quita)
    print("basalto: listo. Los hooks locales activan ahora las directrices del perfil "
          "commiteado.")


@perfil_app.command("mostrar")
def perfil_mostrar(
    borrador: Annotated[bool, typer.Option(help="Muestra el borrador de la entrevista.")] = False,
    carpeta: Annotated[Path | None, typer.Option(
        help="Carpeta del repositorio; por omisión, la de la carpeta actual.")] = None,
) -> None:
    """Muestra el perfil (o el borrador) y las políticas que activa."""
    repo = _raiz(carpeta)
    archivo = estado.directorio(repo) / BORRADOR if borrador else repo / perfil.RUTA
    texto = _leer_texto(archivo)
    datos = None
    if texto is None:
        print(f"basalto: no hay {'borrador' if borrador else 'perfil'}; aplican solo las "
              "políticas de siempre.")
    else:
        print(texto.rstrip("\n"))
        try:
            datos = perfil.cargar(texto, borrador=borrador)
        except perfil.PerfilInvalido as e:
            _err("basalto: no es válido:\n" + "\n".join(f"  - {x}" for x in e.errores))
            raise typer.Exit(1) from e
    print("\nPolíticas activas:")
    print("\n".join(_politicas_activas(datos)))


if __name__ == "__main__":
    app()
