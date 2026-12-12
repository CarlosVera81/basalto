"""Llamadas a git que usan el gate, los hooks y `init`."""

import os
import subprocess
from pathlib import Path

ARBOL_VACIO = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
MODO_SUBMODULO = b"160000"
MODO_ENLACE = b"120000"

# git y basalto leen los objetos y la historia tal como están guardados (ADR-0007, punto 6).
# Sin reemplazos: con `git replace` o GIT_REPLACE_REF_BASE, el gate analizaba un objeto y el commit
# guardaba otro. En git 2.39 core.useReplaceRefs=true de la configuración manda sobre
# --no-replace-objects, así que va también el -c. git lo agrega al final de GIT_CONFIG_PARAMETERS y
# se lee último: después de los archivos, de GIT_CONFIG_COUNT y de un
# `git -c core.useReplaceRefs=true commit` que llega heredado al hook, que sí mandaría sobre
# GIT_CONFIG_COUNT (verificado con git 2.39.5). git pasa las dos a sus hijos.
# Sin grafo de commits: rev-list toma los padres de un commit-graph escrito a mano y deja fuera
# del pre-push commits que sí se envían.
# --literal-pathspecs: las rutas de archivos nunca se interpretan como patrones.
OPCIONES = ("--no-replace-objects", "-c", "core.useReplaceRefs=false",
            "-c", "core.commitGraph=false", "--literal-pathspecs")
# Sin injertos: con `.git/info/grafts` o GIT_GRAFT_FILE, git le inventa padres a un commit y el
# pre-push analizaba un paso falso. La variable apunta dentro de un archivo regular, donde nada
# puede existir: git no encuentra el archivo, no avisa y no lee `.git/info/grafts`.
SIN_INJERTOS = str(Path(__file__).resolve() / "sin-injertos")


class ErrorGit(RuntimeError):
    pass


class ContenidoRechazado(ErrorGit):
    """El gate no puede analizar el paso por lo que contiene, no por el entorno: el mismo paso
    falla igual en cualquier máquina."""


def git(*args: str, cwd: Path, entrada: bytes | None = None, binario: bool = False):
    # El entorno se arma en cada llamada: el resto de las variables de git (GIT_INDEX_FILE en un
    # commit parcial, GIT_DIR en un worktree) tiene que llegar igual.
    r = subprocess.run(["git", *OPCIONES, *args], cwd=cwd, input=entrada, capture_output=True,
                       env={**os.environ, "GIT_GRAFT_FILE": SIN_INJERTOS}, check=False)
    if r.returncode != 0:
        raise ErrorGit(f"git {' '.join(args)}: {r.stderr.decode('utf-8', 'replace').strip()}")
    return r.stdout if binario else r.stdout.decode("utf-8", "replace")


def ignorados(repo: Path, rutas: list[str]) -> set[str]:
    """Las `rutas` (desde la raíz) que git ignora por .gitignore o exclude y que no están
    versionadas: no llegan a un commit sin `git add -f` (ADR-0016, punto 2)."""
    if not rutas:
        return set()
    # check-ignore no admite --literal-pathspecs, y no lo necesita: recibe rutas, no patrones.
    opciones = [o for o in OPCIONES if o != "--literal-pathspecs"]
    r = subprocess.run(["git", *opciones, "check-ignore", "-z", "--stdin"], cwd=repo,
                       input=b"".join(p.encode("utf-8") + b"\0" for p in rutas),
                       capture_output=True, env={**os.environ, "GIT_GRAFT_FILE": SIN_INJERTOS},
                       check=False)
    if r.returncode not in (0, 1):  # 1: ninguna ignorada
        raise ErrorGit(f"git check-ignore: {r.stderr.decode('utf-8', 'replace').strip()}")
    return {p.decode("utf-8", "replace") for p in r.stdout.split(b"\0") if p}


TIEMPO_LISTADO = 10  # segundos por listado en los hooks del agente (ADR-0033, punto 4)


def _listar(repo: Path, *args: str, tiempo: float = TIEMPO_LISTADO) -> list[str]:
    """Las rutas que lista una orden de git con -z. Corre antes y después de cada orden de shell
    del agente (ADR-0033), así que tiene tope de tiempo y no toma el bloqueo del índice, para no
    cruzarse con un git que el agente dejó corriendo. Una ruta que no es UTF-8 conserva sus bytes
    (`surrogateescape`), para que siga nombrando el mismo archivo."""
    tiempo = min(tiempo, TIEMPO_LISTADO)
    try:
        r = subprocess.run(["git", "--no-optional-locks", *OPCIONES, *args], cwd=repo,
                           capture_output=True, timeout=tiempo, check=False,
                           env={**os.environ, "GIT_GRAFT_FILE": SIN_INJERTOS})
    except subprocess.TimeoutExpired as e:
        raise ErrorGit(f"git {args[0]} tardó más de {tiempo:.0f} s") from e
    if r.returncode != 0:
        raise ErrorGit(f"git {args[0]}: {r.stderr.decode('utf-8', 'replace').strip()}")
    return [p.decode("utf-8", "surrogateescape") for p in r.stdout.split(b"\0") if p]


def sin_commitear(repo: Path, tiempo: float = TIEMPO_LISTADO) -> tuple[list[str], list[str]]:
    """Lo que no está commiteado, desde la raíz: (archivos, carpetas). Un archivo entra si difiere
    de HEAD, en el índice o en el disco, o si no está versionado y git no lo ignora. Una carpeta
    en la que nada está versionado va entera, con `/` al final (ADR-0033, punto 2)."""
    entradas = _listar(repo, "status", "--porcelain=v1", "-z", "--untracked-files=normal",
                       "--no-renames", "--ignore-submodules=all", tiempo=tiempo)
    rutas = [e[3:] for e in entradas]  # «XY ruta»
    return ([r for r in rutas if not r.endswith("/")], [r for r in rutas if r.endswith("/")])


def sin_versionar(repo: Path, tiempo: float = TIEMPO_LISTADO) -> list[str]:
    """Los archivos sin versionar que git no ignora, uno por uno."""
    return _listar(repo, "ls-files", "--others", "--exclude-standard", "-z", tiempo=tiempo)


def raiz(cwd: Path) -> Path:
    return Path(git("rev-parse", "--show-toplevel", cwd=cwd).strip())


def es_ancestro(repo: Path, base: str, commit: str) -> bool:
    """Si `base` es `commit` o un ancestro suyo (ADR-0018, punto 2). En un clon superficial, lo
    que queda detrás del borde no cuenta como ancestro."""
    r = subprocess.run(["git", *OPCIONES, "merge-base", "--is-ancestor", base, commit], cwd=repo,
                       capture_output=True, env={**os.environ, "GIT_GRAFT_FILE": SIN_INJERTOS},
                       check=False)
    if r.returncode not in (0, 1):  # 1: no es ancestro
        raise ErrorGit(f"git merge-base: {r.stderr.decode('utf-8', 'replace').strip()}")
    return r.returncode == 0


def superficial(repo: Path) -> bool:
    return git("rev-parse", "--is-shallow-repository", cwd=repo).strip() == "true"


def directorio_comun(repo: Path) -> Path:
    """`.git` del repositorio principal, compartido entre worktrees."""
    p = Path(git("rev-parse", "--git-common-dir", cwd=repo).strip())
    return p if p.is_absolute() else (repo / p).resolve()


def directorio_hooks(repo: Path) -> Path:
    """Donde git busca los hooks, respetando core.hooksPath."""
    p = Path(git("rev-parse", "--git-path", "hooks", cwd=repo).strip())
    return p if p.is_absolute() else (repo / p).resolve()


def existe(repo: Path, ref: str) -> bool:
    try:
        git("rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}", cwd=repo)
        return True
    except ErrorGit:
        return False


def arbol(repo: Path, ref: str) -> str:
    return git("rev-parse", f"{ref}^{{tree}}", cwd=repo).strip()


def padres(repo: Path, commit: str) -> list[str]:
    """Padres de `commit` leídos del objeto guardado. `rev-parse X^` y `rev-list` aplican además
    `.git/shallow`, que deja a un commit sin padres."""
    cabecera = git("cat-file", "commit", commit, cwd=repo).split("\n\n", 1)[0]
    return [linea.removeprefix("parent ") for linea in cabecera.split("\n")
            if linea.startswith("parent ")]


def arbol_del_padre(repo: Path, commit: str) -> str:
    """Árbol del primer padre de `commit`; el árbol vacío si no tiene padre o si el padre no está
    (el borde de un clon superficial): así se analiza el commit entero, con más hallazgos."""
    primeros = padres(repo, commit)[:1]
    return arbol(repo, primeros[0]) if primeros and existe(repo, primeros[0]) else ARBOL_VACIO


def arbol_del_indice(repo: Path) -> str:
    return git("write-tree", cwd=repo).strip()


def en_remoto(repo: Path, commit: str) -> bool:
    """Si alguna ref remota ya contiene `commit`."""
    return not git("rev-list", "-n", "1", commit, "--not", "--remotes", cwd=repo).strip()


def _ruta(cruda: bytes) -> str:
    """Una ruta que no es UTF-8 no se puede analizar sin perderla: el gate falla cerrado."""
    try:
        return cruda.decode("utf-8")
    except UnicodeDecodeError as e:
        raise ContenidoRechazado(
            f"la ruta {cruda!r} no es UTF-8 y basalto no puede analizarla") from e


def cambios(repo: Path, base: str, destino: str | None) -> list[str]:
    """Rutas que cambian entre el árbol `base` y `destino` (None = el índice), desde la raíz.

    `diff-tree` y `diff-index` son plumbing: no leen diff.ignoreSubmodules, con el que `git diff`
    callaba un gitlink interno, ni diff.relative, con el que listaba solo la carpeta actual. Un
    `ignore = all` en `.gitmodules` oculta el gitlink también en el plumbing: lo anula
    --ignore-submodules=none."""
    opciones = ["--name-only", "-z", "--no-renames", "--ignore-submodules=none"]
    if destino is None:
        args = ["diff-index", "--cached", *opciones, base]
    else:
        args = ["diff-tree", "-r", *opciones, base, destino]
    salida = git(*args, cwd=repo, binario=True)
    return [_ruta(p) for p in salida.split(b"\0") if p]


_TOPE_ARGUMENTOS = 8000


def _entradas(repo: Path, ref: str | None,
              rutas: list[str] | None = None) -> tuple[dict[str, str], dict[str, str]]:
    """Ruta → sha de los blobs y, aparte, de las entradas de submódulo (modo 160000) en `ref`
    (None = el índice). Con `rutas`, solo las de esas rutas (o bajo ellas, si son carpetas).

    Muchas rutas no van como argumentos: en Windows la orden tiene un tope de unos 32 mil
    caracteres. Entonces se lista todo y se filtra aquí (revisión con Codex del CE)."""
    if rutas is not None and sum(len(r) + 1 for r in rutas) > _TOPE_ARGUMENTOS:
        buscadas = set(rutas)

        def elegida(ruta: str) -> bool:
            partes = ruta.split("/")
            return any("/".join(partes[:i]) in buscadas for i in range(1, len(partes) + 1))

        blobs, submodulos = _entradas(repo, ref)
        return ({r: s for r, s in blobs.items() if elegida(r)},
                {r: s for r, s in submodulos.items() if elegida(r)})
    filtro = ["--", *rutas] if rutas is not None else []
    if ref is None:
        salida = git("ls-files", "-s", "-z", *filtro, cwd=repo, binario=True)
    else:
        salida = git("ls-tree", "-r", "-z", "--full-tree", ref, *filtro, cwd=repo, binario=True)
    blobs: dict[str, str] = {}
    submodulos: dict[str, str] = {}
    for entrada in salida.split(b"\0"):
        if not entrada:
            continue
        meta, ruta = entrada.split(b"\t", 1)
        campos = meta.split()
        # ls-files -s: modo sha etapa; ls-tree: modo tipo sha.
        sha = (campos[1] if ref is None else campos[2]).decode("ascii")
        (submodulos if campos[0] == MODO_SUBMODULO else blobs)[_ruta(ruta)] = sha
    return blobs, submodulos


def enlaces(repo: Path, ref: str | None) -> set[str]:
    """Las rutas de `ref` (None = el índice) que son enlaces simbólicos (modo 120000): su blob es
    la ruta de destino, no el contenido."""
    if ref is None:
        salida = git("ls-files", "-s", "-z", cwd=repo, binario=True)
    else:
        salida = git("ls-tree", "-r", "-z", "--full-tree", ref, cwd=repo, binario=True)
    return {_ruta(e.split(b"\t", 1)[1]) for e in salida.split(b"\0")
            if e.startswith(MODO_ENLACE + b" ")}


def _existentes(repo: Path, shas: set[str]) -> set[str]:
    """Los `shas` que existen como objeto en este repositorio."""
    if not shas:
        return set()
    entrada = "".join(s + "\n" for s in sorted(shas)).encode("ascii")
    salida = git("cat-file", "--batch-check", cwd=repo, entrada=entrada)
    return {linea.split()[0] for linea in salida.splitlines()
            if linea and not linea.endswith(" missing")}


def _blobs(repo: Path, ref: str | None, rutas: list[str], shas: dict[str, str]) -> list[bytes]:
    """Contenido crudo de los blobs de `rutas`, en orden, con un solo `cat-file --batch`."""
    entrada = "".join(shas[r] + "\n" for r in rutas).encode("ascii")
    salida = git("cat-file", "--batch", cwd=repo, entrada=entrada, binario=True)
    contenidos = []
    pos = 0
    for ruta in rutas:
        fin_cabecera = salida.index(b"\n", pos)
        _, tipo, largo = salida[pos:fin_cabecera].split()
        inicio = fin_cabecera + 1
        contenidos.append(salida[inicio:inicio + int(largo)])
        pos = inicio + int(largo) + 1
        if tipo != b"blob":
            raise ErrorGit(f"{ruta} no es un blob en {ref or 'el índice'}")
    return contenidos


def _hijos(repo: Path, arbol: str) -> list[tuple[bytes, str, str]]:
    """(tipo, sha, nombre) de cada entrada del primer nivel del árbol `arbol`."""
    salida = git("ls-tree", "-z", "--full-tree", arbol, cwd=repo, binario=True)
    hijos = []
    for entrada in salida.split(b"\0"):
        if entrada:
            meta, nombre = entrada.split(b"\t", 1)
            _, tipo, sha = meta.split()
            hijos.append((tipo, sha.decode("ascii"), nombre.decode("utf-8", "replace")))
    return hijos


def variantes(repo: Path, ref: str | None, ruta: str) -> list[str]:
    """Las rutas de `ref` (None = el índice) que son `ruta` salvo mayúsculas, sin `ruta` misma.
    En Windows y macOS el disco las confunde y git no: `.basalto/Perfil.yaml` se leería del disco
    como el perfil y no del árbol (ADR-0009, punto 13)."""
    buscada = ruta.lower()
    if ref is None:
        salida = git("ls-files", "-z", cwd=repo, binario=True)
        rutas = {p.decode("utf-8", "replace") for p in salida.split(b"\0") if p}
        return sorted(r for r in rutas if r.lower() == buscada and r != ruta)
    partes = buscada.split("/")
    actuales = [("", ref)]
    for i, parte in enumerate(partes):
        tipo_buscado = b"blob" if i == len(partes) - 1 else b"tree"
        actuales = [(f"{prefijo}{nombre}" if tipo == b"blob" else f"{prefijo}{nombre}/", sha)
                    for prefijo, arbol_ in actuales for tipo, sha, nombre in _hijos(repo, arbol_)
                    if tipo == tipo_buscado and nombre.lower() == parte]
    return sorted(r for r, _ in actuales if r != ruta)


def leer_archivos(repo: Path, ref: str | None, rutas: list[str]) -> dict[str, bytes]:
    """Contenido crudo de las `rutas` que son archivos en `ref` (None = el índice), leído del
    objeto guardado como en `exportar`: sin filtros ni reemplazos. Las que no están se omiten.
    Así el gate lee el perfil de los árboles que compara, no del disco (ADR-0009, punto 4)."""
    blobs, _ = _entradas(repo, ref, rutas)
    presentes = [r for r in rutas if r in blobs]
    if not presentes:
        return {}
    return dict(zip(presentes, _blobs(repo, ref, presentes, blobs), strict=True))


def leer_carpeta(repo: Path, ref: str | None, carpeta: str) -> tuple[dict[str, bytes], list[str]]:
    """Todo lo que hay bajo `carpeta` en `ref` (None = el índice): el contenido crudo de los
    archivos y, aparte, las entradas de submódulo, que no son archivos. Para las reglas del
    proyecto (ADR-0020, punto 4)."""
    blobs, submodulos = _entradas(repo, ref, [carpeta])
    rutas = sorted(r for r in blobs if r.startswith(carpeta + "/"))
    contenidos = dict(zip(rutas, _blobs(repo, ref, rutas, blobs), strict=True)) if rutas else {}
    return contenidos, sorted(r for r in submodulos if r.startswith(carpeta + "/"))


def exportar(repo: Path, ref: str | None, rutas: list[str], destino: Path, *,
             lado_nuevo: bool = False) -> None:
    """Escribe en `destino` las `rutas` tal como están en `ref` (None = el índice). Las que no
    existen en ese lado se omiten, igual que los submódulos.

    Lee los blobs crudos con `cat-file`: `git archive` y `checkout-index` aplican
    `export-ignore` y los filtros de `.gitattributes`, y lo analizado dejaría de ser lo commiteado.

    En el lado nuevo, una entrada de submódulo que apunta a un objeto de este repositorio hace
    fallar el gate: un submódulo real apunta a un commit de otro repositorio, y uno que apunta a un
    blob propio metería ese contenido sin que nadie lo analice. En el lado base se omite como
    cualquier submódulo: sin él hay menos hallazgos previos, no más.
    """
    destino.mkdir(parents=True, exist_ok=True)
    blobs, submodulos = _entradas(repo, ref)
    if lado_nuevo:
        internos = _existentes(repo, {submodulos[r] for r in rutas if r in submodulos})
        sospechosos = [r for r in rutas if submodulos.get(r) in internos]
        if sospechosos:
            raise ContenidoRechazado(
                f"{', '.join(sospechosos[:5])}: entrada de submódulo (modo 160000) que apunta a un "
                "objeto de este repositorio; basalto no puede analizarla. Un submódulo real apunta "
                "a un commit de otro repositorio.")
    presentes = [r for r in rutas if r in blobs]
    if not presentes:
        return
    raiz_destino = destino.resolve()
    for ruta, contenido in zip(presentes, _blobs(repo, ref, presentes, blobs), strict=True):
        archivo = (destino / ruta).resolve()
        if not archivo.is_relative_to(raiz_destino):
            raise ContenidoRechazado(f"la ruta {ruta} sale del directorio de análisis")
        # El directorio es nuevo: si el archivo ya existe, dos rutas chocan en este sistema de
        # archivos (APP.py y app.py en Windows o macOS) y una taparía a la otra.
        if archivo.exists():
            raise ContenidoRechazado(
                f"{ruta} choca con otra ruta del commit en este sistema de archivos")
        archivo.parent.mkdir(parents=True, exist_ok=True)
        archivo.write_bytes(contenido)
