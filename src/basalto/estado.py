"""Estado local en `.git/basalto/` (ADR-0007, punto 8): pasos aprobados, commits no aprobados,
historia previa a basalto, contador de bloqueos seguidos, perfil máximo (ADR-0009, punto 13),
hallazgos bloqueados y última baseline (ADR-0015) y log de eventos. No se versiona."""

import hashlib
import json
import os
import re
import shutil
import time
from pathlib import Path

from basalto import git as g
from basalto import perfil

TOPE_BLOQUEOS = 3
HISTORIA_PREVIA = "historia-previa"
PERFIL_MAXIMO = "perfil-maximo.json"
_SHA = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")


def directorio(repo: Path) -> Path:
    d = g.directorio_comun(repo) / "basalto"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _pares(archivo: Path) -> set[str]:
    if not archivo.exists():
        return set()
    return {linea.strip() for linea in archivo.read_text(encoding="utf-8").splitlines()}


def aprobar(repo: Path, base: str, arbol: str) -> None:
    """Anota que el gate pasó en el paso del árbol `base` al árbol `arbol` (ADR-0007, punto 6).
    Se aprueba el paso y no el árbol: un árbol aprobado no dice nada de otro paso que llega a
    él."""
    archivo = directorio(repo) / "aprobados"
    par = f"{base} {arbol}"
    if par not in _pares(archivo):
        with archivo.open("a", encoding="utf-8") as f:
            f.write(par + "\n")


def aprobado(repo: Path, base: str, arbol: str) -> bool:
    """Un paso está aprobado si una cadena de pasos aprobados lleva del árbol `base` al árbol
    `arbol`, o si `arbol` es igual a `base` (ADR-0007, punto 6). Componer es seguro: si ningún paso
    trae hallazgos nuevos, el paso entero tampoco. Así pasa un `--amend` limpio, que el gate
    aprobó desde el commit enmendado y no desde su padre. Lo que no se compone (un revert, un
    cherry-pick, un rebase o un merge) lo analizan el post-commit y el post-merge."""
    if base == arbol:
        return True
    grafo: dict[str, set[str]] = {}
    for par in _pares(directorio(repo) / "aprobados"):
        desde, _, hasta = par.partition(" ")
        if hasta:
            grafo.setdefault(desde, set()).add(hasta)
    alcanzados: set[str] = set()
    pendientes = [base]
    while pendientes:
        for siguiente in grafo.get(pendientes.pop(), ()):
            if siguiente not in alcanzados:
                alcanzados.add(siguiente)
                pendientes.append(siguiente)
    return arbol in alcanzados


def aprobar_commit(repo: Path, commit: str) -> None:
    """Anota un merge que el gate aprobó gracias a sus otros padres (ADR-0019, punto 1). Va por
    sha, que incluye a los padres: el par de árboles lo repite un commit aplanado sin ellos."""
    archivo = directorio(repo) / "aprobados-por-commit"
    if commit not in _pares(archivo):
        with archivo.open("a", encoding="utf-8") as f:
            f.write(commit + "\n")


def commit_aprobado(repo: Path, commit: str) -> bool:
    return commit in _pares(directorio(repo) / "aprobados-por-commit")


def marcar_no_aprobado(repo: Path, commit: str) -> None:
    with (directorio(repo) / "no-aprobados").open("a", encoding="utf-8") as f:
        f.write(commit + "\n")


def no_aprobado(repo: Path, commit: str) -> bool:
    return commit in _pares(directorio(repo) / "no-aprobados")


def guardar_historia_previa(repo: Path, primera_instalacion: bool) -> None:
    """Anota el commit que era HEAD al instalar basalto por primera vez: el pre-push no revisa lo
    que alcanza, porque sus hallazgos son existentes (ADR-0007, punto 6). Un init posterior no lo
    mueve, y por eso se anota vacío si el repositorio aún no tenía commits. Si basalto ya estaba
    instalado sin esta anotación (registro versionado, o una versión anterior de basalto), tampoco
    se toma el HEAD de ahora: sus commits pueden no haber pasado por el gate."""
    archivo = directorio(repo) / HISTORIA_PREVIA
    if archivo.exists():
        return
    head = ""
    if primera_instalacion and g.existe(repo, "HEAD"):
        head = g.git("rev-parse", "--verify", "HEAD^{commit}", cwd=repo).strip()
    archivo.write_text(head + "\n", encoding="utf-8")


def historia_previa(repo: Path) -> str | None:
    """El commit anotado por `guardar_historia_previa`, si sigue en el repositorio. Lo que no es un
    sha (una opción de rev-list escrita a mano, por ejemplo) no se usa."""
    archivo = directorio(repo) / HISTORIA_PREVIA
    if not archivo.exists():
        return None
    texto = archivo.read_text(encoding="utf-8").strip()
    return texto if _SHA.fullmatch(texto) and g.existe(repo, texto) else None


def registrar_bloqueo(repo: Path) -> int:
    """Suma un bloqueo seguido y devuelve cuántos van."""
    archivo = directorio(repo) / "bloqueos-seguidos"
    n = int(archivo.read_text() or 0) + 1 if archivo.exists() else 1
    archivo.write_text(str(n))
    return n


def reiniciar_bloqueos(repo: Path) -> None:
    (directorio(repo) / "bloqueos-seguidos").write_text("0")


class PerfilMaximoInvalido(ValueError):
    """El registro del perfil máximo no se puede leer: los hooks fallan cerrados hasta que el
    humano lo rehace con `basalto perfil reducir`."""


def perfil_maximo(repo: Path) -> dict | None:
    """La unión de todo perfil que guardó `basalto perfil guardar` o que vio el gate en este
    repositorio (ADR-0009, punto 13): sobrevive a mover HEAD, y solo la baja el humano con
    `basalto perfil reducir`. None si no hay."""
    archivo = directorio(repo) / PERFIL_MAXIMO
    if not archivo.exists():
        return None
    try:
        return perfil.validar_maximo(json.loads(archivo.read_text(encoding="utf-8")))
    except (ValueError, UnicodeDecodeError, RecursionError) as e:
        raise PerfilMaximoInvalido(
            f"{archivo} no es válido ({str(e).splitlines()[0]}); lo rehace el humano con "
            "`basalto perfil reducir`") from e


def fijar_perfil_maximo(repo: Path, maximo: dict | None) -> None:
    """Reemplaza el registro; None lo borra. Se escribe aparte y se renombra: un hook que lo lee a
    la vez no ve un archivo a medias."""
    archivo = directorio(repo) / PERFIL_MAXIMO
    if maximo is None:
        archivo.unlink(missing_ok=True)
        return
    temporal = archivo.with_name(f"{PERFIL_MAXIMO}.{os.getpid()}.tmp")
    temporal.write_text(json.dumps(maximo, ensure_ascii=False, sort_keys=True) + "\n",
                        encoding="utf-8")
    os.replace(temporal, archivo)


def ampliar_perfil_maximo(repo: Path, *perfiles: dict | None) -> None:
    """Suma `perfiles` al perfil máximo; nunca lo baja."""
    actual = perfil_maximo(repo)
    nuevo = perfil.maximo(actual, *perfiles)
    if nuevo != actual:
        fijar_perfil_maximo(repo, nuevo)


BLOQUEADOS = "bloqueados.json"
TOPE_BLOQUEADOS = 500
LINEA_BASE = "linea-base.json"


def _leer_json(archivo: Path):
    """Lo guardado en `archivo`, o None si no está o no se puede leer: estos registros son una
    comodidad para resolver ids, no un control."""
    try:
        return json.loads(archivo.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return None


def _escribir_json(archivo: Path, datos) -> None:
    temporal = archivo.with_name(f"{archivo.name}.{os.getpid()}.tmp")
    temporal.write_text(json.dumps(datos, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(temporal, archivo)


def _con_huella(lista) -> list[dict]:
    return [h for h in lista if isinstance(h, dict) and isinstance(h.get("huella"), str)] \
        if isinstance(lista, list) else []


def anotar_bloqueados(repo: Path, hallazgos: list[dict]) -> None:
    """Los hallazgos que bloquearon el gate o el hook de instalación, para resolver el id de
    `basalto excepcion agregar` (ADR-0015, punto 3). Quedan los últimos TOPE_BLOQUEADOS."""
    archivo = directorio(repo) / BLOQUEADOS
    nuevas = {h["huella"] for h in hallazgos}
    previos = [h for h in _con_huella(_leer_json(archivo)) if h["huella"] not in nuevas]
    _escribir_json(archivo, [*previos, *hallazgos][-TOPE_BLOQUEADOS:])


def bloqueados(repo: Path) -> list[dict]:
    return _con_huella(_leer_json(directorio(repo) / BLOQUEADOS))


def guardar_linea_base(repo: Path, informe: dict) -> Path:
    archivo = directorio(repo) / LINEA_BASE
    _escribir_json(archivo, {"t": round(time.time(), 3), **informe})
    return archivo


def hallazgos_de_linea_base(repo: Path) -> list[dict]:
    """Los hallazgos de la última baseline, cubiertos o no por una excepción."""
    datos = _leer_json(directorio(repo) / LINEA_BASE)
    if not isinstance(datos, dict):
        return []
    return _con_huella(datos.get("hallazgos")) + _con_huella(datos.get("exceptuados"))


ANTES_DE_LA_SHELL = "antes-de-la-shell"
VIDA_DE_LA_INSTANTANEA = 3600  # segundos; una más vieja quedó de una llamada que no terminó


def _instantaneas(repo: Path, llamada: str) -> tuple[Path, str]:
    """La carpeta de las instantáneas y el prefijo de las de esa llamada. Hay una por árbol de
    trabajo y por llamada: el directorio de basalto es común a todos los worktrees, y el agente
    puede lanzar dos órdenes a la vez."""
    clave = f"{repo.resolve()}\0{llamada}".encode("utf-8", "surrogateescape")
    carpeta = directorio(repo) / ANTES_DE_LA_SHELL
    carpeta.mkdir(exist_ok=True)
    return carpeta, hashlib.sha256(clave).hexdigest()[:32] + "."


def guardar_instantanea(repo: Path, llamada: str, datos: dict) -> None:
    """Lo que el PreToolUse vio sin commitear antes de una orden de shell (ADR-0033, punto 2):
    `{"archivos": {ruta: firma}, "carpetas": {carpeta: firma}}`, o `{"omitida": motivo}` si un
    tope impidió tomarla. `llamada` identifica la llamada a la herramienta. Cada instantánea va
    en un archivo con nombre propio, que no se vuelve a escribir: así borrar las viejas no puede
    llevarse una recién guardada."""
    carpeta, prefijo = _instantaneas(repo, llamada)
    viejo = time.time() - VIDA_DE_LA_INSTANTANEA
    for otro in carpeta.iterdir():
        try:
            if otro.stat().st_mtime < viejo:
                otro.unlink()
        except OSError:
            pass
    # El nombre lleva la hora, con ancho fijo, para que el orden de los nombres sea el del tiempo.
    archivo = carpeta / f"{prefijo}{time.time_ns():020d}-{os.getpid()}.json"
    temporal = archivo.with_suffix(".tmp")
    # ensure_ascii: una ruta que no es UTF-8 trae sustitutos, que no se pueden escribir en UTF-8.
    temporal.write_text(json.dumps(datos) + "\n", encoding="ascii")
    os.replace(temporal, archivo)


def sacar_instantanea(repo: Path, llamada: str) -> dict | None:
    """La instantánea más reciente de esa llamada, que se usa una sola vez: quien la saca se la
    lleva con un cambio de nombre, que es atómico. Las anteriores de la misma llamada, que nadie
    usó, se borran."""
    carpeta, prefijo = _instantaneas(repo, llamada)
    datos = None
    for n, archivo in enumerate(sorted(carpeta.glob(f"{prefijo}*.json"), reverse=True)):
        mia = archivo.with_suffix(f".{os.getpid()}.leida")
        try:
            os.replace(archivo, mia)
        except OSError:
            continue  # se la llevó otro
        if n == 0:
            datos = _leer_json(mia)
        mia.unlink(missing_ok=True)
    return datos if isinstance(datos, dict) else None


ENCADENADOS = "hooks-encadenados.json"
EVENTOS = "eventos.jsonl"


def anotar_encadenados(repo: Path, nombres: list[str]) -> None:
    """Los hooks previos que `init` pasó a `<hook>.local`: `uninstall` restaura solo esos
    (ADR-0019, punto 5). Se anotan aquí y no en el registro versionado, porque los hooks son de
    cada clon."""
    if nombres:
        _escribir_json(directorio(repo) / ENCADENADOS, sorted(encadenados(repo) | set(nombres)))


def encadenados(repo: Path) -> set[str]:
    datos = _leer_json(directorio(repo) / ENCADENADOS)
    return {x for x in datos if isinstance(x, str)} if isinstance(datos, list) else set()


def limpiar(repo: Path) -> None:
    """`uninstall` borra el estado local salvo el log (ADR-0019, punto 5): un `init` posterior
    toma como historia previa el HEAD de ese momento."""
    for hijo in directorio(repo).iterdir():
        if hijo.name == EVENTOS:
            continue
        if hijo.is_dir() and not hijo.is_symlink():
            shutil.rmtree(hijo)
        else:
            hijo.unlink()


def evento(repo: Path, tipo: str, **datos) -> None:
    """Log de eventos para `basalto report` y para las métricas de fricción (decisión 17)."""
    linea = json.dumps({"t": round(time.time(), 3), "evento": tipo, **datos}, ensure_ascii=False)
    with (directorio(repo) / EVENTOS).open("a", encoding="utf-8") as f:
        f.write(linea + "\n")
