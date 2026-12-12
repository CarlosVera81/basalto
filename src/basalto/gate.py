"""Gate: hallazgos nuevos de Opengrep y gitleaks entre dos árboles (ADR-0007), y las dependencias
nuevas de los manifiestos, verificadas en los registros (ADR-0014). Lo de Opengrep y gitleaks es
determinista; el verificador de dependencias depende de la red y del momento (ADR-0002).

Se analizan solo los archivos que cambian entre la base y la instantánea: el taint de Opengrep
no cruza archivos, así que uno sin cambios da los mismos hallazgos en los dos lados. Un hallazgo
es nuevo si su huella aparece más veces en la instantánea que en la base.

Corren todas las reglas del catálogo, sin depender del perfil (ADR-0010, punto 3). Las de
severidad ERROR bloquean; las WARNING solo avisan. El perfil de los dos árboles se valida igual,
leído de git y no del disco (ADR-0009, punto 4): un perfil inválido en lo que se analiza falla
cerrado.

Las excepciones del humano se leen del árbol nuevo y sacan de los nuevos los hallazgos que cubren;
las que el paso agrega quedan aparte, a la vista (ADR-0015, punto 4).

Las reglas del proyecto que aprobó el humano también se leen del árbol nuevo y corren con las del
catálogo en los dos lados del paso; las que el paso agrega, cambia o quita quedan a la vista
(ADR-0020, punto 4).
"""

import hashlib
import json
import os
import re
import signal
import subprocess
import tempfile
from collections import Counter
from collections.abc import Collection, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from basalto import binarios, dependencias, excepciones, perfil, politicas, reglas_proyecto
from basalto import git as g
from basalto.carga import volcar_yaml

# Archivos con los que un repositorio podría silenciar al gate; se borran de los árboles exportados.
SILENCIADORES = (".semgrepignore", ".gitleaks.toml", ".gitleaksignore")
LOTE = 200  # rutas por invocación de Opengrep, por el largo máximo de la línea de órdenes
TIEMPO_POR_REGLA = 30  # segundos por regla y archivo; si se agota, el gate falla cerrado
# Opengrep no siempre respeta --timeout (una regla de taint tardó 1.479 s en un archivo
# patológico): la invocación entera tiene tope y, si lo pasa, el gate falla cerrado.
TIEMPO_POR_INVOCACION = 600
# Taint entre funciones del mismo archivo. Apagado hasta que la medición diga si cabe en el
# umbral de tiempo (ADR-0011, punto 7); la medición lo enciende.
TAINT_INTRAFILE = False
ERRORES_TOLERADOS = {"Syntax error", "PartialParsing", "Lexical error"}
# Lenguajes de las reglas del esqueleto (Python y JavaScript, que en Opengrep cubre TypeScript).
# Un archivo cambiado con estas extensiones, o un script con shebang de Python o Node, tiene que
# quedar analizado.
EXTENSIONES_DE_CODIGO = {".py", ".pyi", ".pyw", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx",
                         ".mts", ".cts"}
_INTERPRETES = re.compile(rb"python|pypy|jython|ipython|\bnode|nodejs|deno|\bbun\b|ts-node|tsx")
# Plantillas (ADR-0021): las revisan reglas `generic` que solo avisan, así que no entran en lo que
# el gate tiene que analizar o fallar cerrado; el feedback temprano corre Opengrep al editarlas.
EXTENSIONES_DE_PLANTILLAS = {".html", ".htm", ".jinja", ".jinja2", ".j2", ".ejs", ".hbs",
                             ".handlebars", ".mustache", ".vue", ".pug", ".jade"}
LARGO_DEL_ID = 12  # el inicio de la huella con que el humano pide una excepción (ADR-0015)


class ErrorDelGate(RuntimeError):
    """El gate no pudo analizar: se trata como bloqueo (falla cerrado)."""


@dataclass(frozen=True)
class Hallazgo:
    herramienta: str  # "opengrep" | "gitleaks" | "dependencias"
    regla: str
    ruta: str
    linea: int
    mensaje: politicas.Texto
    cwe: str
    directriz: politicas.Texto
    severidad: str  # "ERROR" bloquea, "WARNING" avisa
    huella: str = field(compare=False)
    # En las dependencias, el paquete ("pypi:nombre" y su origen): la excepción vale en cualquier
    # manifiesto (ADR-0015, punto 1).
    paquete: str = field(default="", compare=False)

    @property
    def bloquea(self) -> bool:
        return self.severidad == "ERROR"

    @property
    def id(self) -> str:
        return self.huella[:LARGO_DEL_ID]

    @property
    def donde(self) -> str:
        return self.paquete or self.ruta

    def como_dict(self) -> dict:
        """Para el registro local de bloqueados y la baseline (ADR-0015, punto 3)."""
        return {"huella": self.huella, "regla": self.regla, "cwe": self.cwe,
                "donde": self.donde, "ruta": self.ruta, "linea": self.linea,
                "severidad": self.severidad, "herramienta": self.herramienta,
                "mensaje": {"es": self.mensaje.es, "en": self.mensaje.en}}


@dataclass
class Resultado:
    nuevos: list[Hallazgo]  # los que bloquean
    previos: int  # hallazgos de la instantánea que ya estaban en la base
    archivos: int
    reglas: list[str] = field(default_factory=list)  # reglas de Opengrep que corrieron
    # Lo que el perfil del árbol nuevo quita respecto del de la base (ADR-0009, punto 3).
    reducciones: list[str] = field(default_factory=list)
    # Por qué no vale el perfil de la base, si no vale.
    base_invalida: list[str] = field(default_factory=list)
    # Los perfiles válidos de la base y del nuevo, para el perfil máximo local (punto 13).
    perfiles: list[dict] = field(default_factory=list)
    avisos: list[Hallazgo] = field(default_factory=list)  # nuevos de reglas WARNING
    # Las consultas del verificador de dependencias, para el log de eventos (ADR-0002).
    consultas: list[dict] = field(default_factory=list)
    # Hallazgos nuevos que cubre una excepción, con ella, y las excepciones que agrega el paso
    # (ADR-0015, punto 4).
    exceptuados: list[tuple[Hallazgo, excepciones.Excepcion]] = field(default_factory=list)
    excepciones_nuevas: list[excepciones.Excepcion] = field(default_factory=list)
    # Lo que el paso hace con las reglas del proyecto: ("agrega" | "cambia" | "quita", id)
    # (ADR-0020, punto 4).
    reglas_del_paso: list[tuple[str, str]] = field(default_factory=list)
    # Si los otros padres de un merge quitaron un hallazgo que bloqueaba frente al primero: el
    # par de árboles no se puede aprobar, porque un commit aplanado lo repite sin esos padres
    # (ADR-0019, punto 1).
    por_otros_padres: bool = False


@contextmanager
def _configuracion(ids: list[str] | None, extra: dict[str, dict] | None = None
                   ) -> Iterator[tuple[Path, dict[str, dict]]]:
    """La configuración de Opengrep con las reglas `ids` del catálogo (None = todas) y las del
    proyecto (`extra`), en un directorio temporal fuera del árbol que se analiza: gitleaks lo
    recorre entero. Da también las reglas elegidas, por id."""
    try:
        todas = politicas.reglas()
    except politicas.ErrorDePoliticas as e:
        raise ErrorDelGate(str(e)) from e
    desconocidas = sorted(set(ids or ()) - set(todas))
    if desconocidas:
        raise ErrorDelGate(f"reglas que no están en el paquete: {', '.join(desconocidas)}")
    chocan = sorted(set(extra or ()) & set(todas))
    if chocan:
        raise ErrorDelGate("reglas del proyecto con el id de una del catálogo: "
                           + ", ".join(chocan))
    elegidas = {i: r for i, r in todas.items() if ids is None or i in ids} | (extra or {})
    with tempfile.TemporaryDirectory(prefix="basalto-reglas-") as tmp:
        archivo = Path(tmp) / "reglas.yaml"
        archivo.write_text(volcar_yaml({"rules": list(elegidas.values())}),
                           encoding="utf-8", newline="\n")
        yield archivo, elegidas


def _id_de_regla(check_id: str, ids: list[str]) -> str:
    """Opengrep antepone al id la ruta del archivo de reglas cuando está fuera del directorio de
    trabajo; se recupera el id declarado, el más largo que calce."""
    for regla in sorted(ids, key=len, reverse=True):
        if check_id == regla or check_id.endswith("." + regla):
            return regla
    return check_id


def _normalizar(texto: str) -> str:
    return re.sub(r"\s+", "", texto)


def _huella(*partes: str) -> str:
    return hashlib.sha256("\0".join(partes).encode("utf-8")).hexdigest()[:24]


def _entorno() -> dict[str, str]:
    """Entorno sin variables con las que el repositorio o la sesión podrían reconfigurar el
    análisis."""
    entorno = {k: v for k, v in os.environ.items()
               if not k.startswith(("SEMGREP_", "OPENGREP_", "GITLEAKS_"))}
    entorno["PYTHONIOENCODING"] = "utf-8"
    return entorno


def _tipo_de_error(error: dict) -> str:
    tipo = error.get("type", "")
    return str(tipo[0] if isinstance(tipo, list) and tipo else tipo)


def _es_codigo(arbol: Path, ruta: str) -> bool:
    """Archivos que las reglas tienen que cubrir: por extensión o por el shebang."""
    if PurePosixPath(ruta).suffix.lower() in EXTENSIONES_DE_CODIGO:
        return True
    try:
        with (arbol / ruta).open("rb") as f:
            primera = f.readline(200)
    except OSError:
        return False
    return primera.startswith(b"#!") and _INTERPRETES.search(primera) is not None


def _es_plantilla(ruta: str) -> bool:
    return PurePosixPath(ruta).suffix.lower() in EXTENSIONES_DE_PLANTILLAS


def _correr_opengrep(arbol: Path, rutas: list[str], forzar: bool, config: Path,
                     tope: float = TIEMPO_POR_INVOCACION) -> tuple[dict, set[str]]:
    """Una invocación de Opengrep, cortada a los `tope` segundos. Devuelve el JSON y las rutas
    que analizó."""
    args = [str(binarios.opengrep()), "scan", "--config", str(config), "--json", "--quiet",
            "--disable-version-check", "--disable-nosem", "--no-git-ignore", "--dataflow-traces",
            "--max-target-bytes=0", f"--timeout={TIEMPO_POR_REGLA}", "--timeout-threshold=0"]
    if TAINT_INTRAFILE:
        args.append("--taint-intrafile")
    if forzar:
        # Opengrep no analiza un archivo de extensión desconocida aunque se lo pasen por nombre.
        args.append("--scan-unknown-extensions")
    try:
        r = _ejecutar([*args, "--", *rutas], arbol, tope)
    except subprocess.TimeoutExpired as e:
        raise ErrorDelGate(f"Opengrep pasó de {tope:g} s analizando {len(rutas)} "
                           "archivo(s)") from e
    try:
        datos = json.loads(r.stdout.decode("utf-8", "replace"))
    except json.JSONDecodeError as e:
        raise ErrorDelGate(
            f"Opengrep no devolvió JSON (código {r.returncode}): "
            f"{r.stderr.decode('utf-8', 'replace')[-800:]}") from e
    # Un archivo que no parsea del todo se analiza igual en lo que se pudo; cualquier otro error
    # (tiempo agotado, memoria) deja un archivo sin analizar, y el gate falla cerrado.
    graves = [e for e in datos.get("errors", []) if _tipo_de_error(e) not in ERRORES_TOLERADOS]
    if r.returncode not in (0, 1) or graves:
        raise ErrorDelGate(f"Opengrep no pudo analizar todo (código {r.returncode}): "
                           f"{[(_tipo_de_error(e), e.get('path')) for e in graves[:3]]}")
    analizadas = {p.replace("\\", "/") for p in datos.get("paths", {}).get("scanned", [])}
    return datos, analizadas


def _ejecutar(args: list[str], cwd: Path, tope: float) -> subprocess.CompletedProcess:
    """Como `subprocess.run` con `timeout`, pero al agotarse el tope mata el árbol de procesos
    entero. Opengrep lanza hijos que heredan la salida: `run` mata solo al primero y se queda
    esperando que los demás la cierren (en Windows, una invocación siguió 95 min pasado el
    tope)."""
    aparte = {} if os.name == "nt" else {"process_group": 0}
    p = subprocess.Popen(args, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         env=_entorno(), **aparte)
    try:
        salida, errores = p.communicate(timeout=tope)
    except BaseException:  # el tope, o un Ctrl+C durante el commit
        _matar_arbol(p)
        raise
    return subprocess.CompletedProcess(args, p.returncode, salida, errores)


def _matar_arbol(p: subprocess.Popen) -> None:
    if os.name == "nt":
        taskkill = Path(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "taskkill.exe")
        subprocess.run([str(taskkill), "/F", "/T", "/PID", str(p.pid)], capture_output=True,
                       check=False)
    else:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    p.kill()
    try:
        p.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        pass  # un proceso que se salió del árbol: no se le espera


def _resultados_opengrep(arbol: Path, rutas: list[str], ids: list[str] | None,
                         tope: float, extra: dict[str, dict] | None = None
                         ) -> tuple[list[dict], dict[str, dict]]:
    """Los resultados crudos de las reglas `ids` (None = todas) y las del proyecto (`extra`) en
    `rutas`, y esas reglas."""
    resultados = []
    with _configuracion(ids, extra) as (config, config_de):
        if not config_de:
            return [], {}
        for i in range(0, len(rutas), LOTE):
            lote = rutas[i:i + LOTE]
            datos, analizadas = _correr_opengrep(arbol, lote, False, config, tope)
            resultados += datos.get("results", [])
            sin_analizar = [r for r in lote if r not in analizadas and _es_codigo(arbol, r)]
            if sin_analizar:
                datos, analizadas = _correr_opengrep(arbol, sin_analizar, True, config, tope)
                resultados += datos.get("results", [])
                faltan = [r for r in sin_analizar if r not in analizadas]
                if faltan:
                    raise ErrorDelGate(f"Opengrep no analizó {', '.join(faltan[:5])}")
    return resultados, config_de


def _ruta_de(res: dict) -> str:
    return res["path"].replace("\\", "/")


def _de_opengrep(arbol: Path, res: dict, config_de: dict[str, dict], ruta: str) -> Hallazgo:
    """El hallazgo de un resultado de Opengrep, con `ruta` como su ruta en el repositorio (la del
    archivo analizado, salvo en el feedback, que analiza dos versiones a la vez)."""
    contenido = (arbol / _ruta_de(res)).read_bytes()
    marcado = contenido[res["start"]["offset"]:res["end"]["offset"]].decode("utf-8", "replace")
    fuente = ""
    traza = res["extra"].get("dataflow_trace") or {}
    if traza.get("taint_source"):
        fuente = str(traza["taint_source"][1][1])
    regla = _id_de_regla(res["check_id"], list(config_de))
    # Lo que se devuelve al agente sale del catálogo, ya validado, no de lo que repite Opengrep.
    meta = config_de[regla]["metadata"]
    return Hallazgo(
        "opengrep", regla, ruta, res["start"]["line"],
        politicas.Texto(**meta["mensaje"]), meta["cwe"],
        politicas.Texto(**meta["directriz"]), config_de[regla]["severity"],
        _huella("opengrep", regla, ruta, _normalizar(marcado), _normalizar(fuente)))


def _opengrep(arbol: Path, rutas: list[str], ids: list[str] | None = None,
              tope: float = TIEMPO_POR_INVOCACION,
              extra: dict[str, dict] | None = None) -> list[Hallazgo]:
    """Hallazgos de las reglas `ids` (None = todas) y las del proyecto (`extra`) en `rutas`."""
    resultados, config_de = _resultados_opengrep(arbol, rutas, ids, tope, extra)
    return [_de_opengrep(arbol, res, config_de, _ruta_de(res)) for res in resultados]


def _resultados_gitleaks(arbol: Path) -> list[dict]:
    """Lo que encuentra gitleaks en `arbol`, con la ruta de cada hallazgo relativa a `arbol`."""
    exe = binarios.gitleaks()
    with tempfile.TemporaryDirectory() as vacio:
        reporte = Path(vacio) / "reporte.json"
        r = subprocess.run(
            [str(exe), "dir", ".", "--report-format", "json", "--report-path", str(reporte),
             "--no-banner", "--exit-code", "0", "--log-level", "error",
             "--ignore-gitleaks-allow", "--gitleaks-ignore-path", vacio],
            cwd=arbol, capture_output=True, env=_entorno(), check=False)
        if r.returncode != 0 or not reporte.exists():
            raise ErrorDelGate(
                f"gitleaks falló (código {r.returncode}): "
                f"{r.stderr.decode('utf-8', 'replace')[-800:]}")
        datos = json.loads(reporte.read_text(encoding="utf-8") or "[]")
    for f in datos:
        ruta = Path(f["File"])
        f["File"] = (ruta.relative_to(arbol) if ruta.is_absolute() else ruta).as_posix()
    return datos


def _de_gitleaks(f: dict, ruta: str) -> Hallazgo:
    secreto = hashlib.sha256(f.get("Secret", "").encode("utf-8")).hexdigest()
    descripcion = f.get("Description") or f["RuleID"]
    return Hallazgo(
        "gitleaks", f"gitleaks.{f['RuleID']}", ruta, f["StartLine"],
        politicas.Texto(f"Posible secreto en el código ({descripcion}).",
                        f"Possible secret in the code ({descripcion})."),
        "CWE-798", _DIRECTRIZ_SECRETOS, "ERROR",
        _huella("gitleaks", f["RuleID"], ruta, secreto))


def _gitleaks(arbol: Path) -> list[Hallazgo]:
    return [_de_gitleaks(f, f["File"]) for f in _resultados_gitleaks(arbol)]


_DIRECTRIZ_SECRETOS = politicas.Texto(
    "Saca el secreto del código: léelo de una variable de entorno o de un gestor de secretos, y "
    "rota el valor si ya se publicó.",
    "Take the secret out of the code: read it from an environment variable or a secrets manager, "
    "and rotate the value if it was already published.")


def _presentes(arbol: Path, rutas: list[str]) -> list[str]:
    for silenciador in SILENCIADORES:
        for p in arbol.rglob(silenciador):
            p.unlink()
    return [r for r in rutas if (arbol / r).is_file()]


def analizar_arbol(arbol: Path, rutas: list[str], ids: list[str] | None = None,
                   extra: dict[str, dict] | None = None,
                   excluir: Collection[str] = ()) -> list[Hallazgo]:
    """Hallazgos de `rutas` en `arbol` con las reglas `ids` de Opengrep (None = todas), las del
    proyecto (`extra`) y gitleaks, que corre siempre. Opengrep no analiza `excluir`: los archivos
    de las reglas del proyecto, cuyos casos son vulnerables a propósito (ADR-0020, punto 4)."""
    presentes = _presentes(arbol, rutas)
    if not presentes:
        return []
    codigo = [r for r in presentes if r not in excluir]
    return (_opengrep(arbol, codigo, ids, extra=extra) if codigo else []) + _gitleaks(arbol)


def _opengrep_tolerante(arbol: Path, rutas: list[str], ids: list[str] | None,
                        sin_analizar: list[str],
                        extra: dict[str, dict] | None = None) -> list[Hallazgo]:
    """Opengrep sobre `rutas`; si falla, parte el lote en dos hasta aislar los archivos que no
    puede analizar, que van a `sin_analizar`."""
    try:
        return _opengrep(arbol, rutas, ids, extra=extra)
    except ErrorDelGate:
        if len(rutas) == 1:
            sin_analizar.append(rutas[0])
            return []
        mitad = len(rutas) // 2
        return (_opengrep_tolerante(arbol, rutas[:mitad], ids, sin_analizar, extra)
                + _opengrep_tolerante(arbol, rutas[mitad:], ids, sin_analizar, extra))


def analizar_todo(arbol: Path, rutas: list[str], ids: list[str] | None = None,
                  extra: dict[str, dict] | None = None,
                  excluir: Collection[str] = ()) -> tuple[list[Hallazgo], list[str]]:
    """Para la baseline (ADR-0015, punto 5): como `analizar_arbol`, pero un archivo que Opengrep
    no puede analizar no detiene el informe: se devuelve aparte. El gate, en cambio, falla
    cerrado, porque es una barrera y el informe no."""
    presentes = _presentes(arbol, rutas)
    if not presentes:
        return [], []
    codigo = [r for r in presentes if r not in excluir]
    hallazgos: list[Hallazgo] = []
    sin_analizar: list[str] = []
    for i in range(0, len(codigo), LOTE):
        hallazgos += _opengrep_tolerante(arbol, codigo[i:i + LOTE], ids, sin_analizar, extra)
    return hallazgos + _gitleaks(arbol), sin_analizar


def comparar(base: list[Hallazgo], instantanea: list[Hallazgo]) -> tuple[list[Hallazgo], int]:
    restantes = Counter(h.huella for h in base)
    nuevos, previos = [], 0
    for h in instantanea:
        if restantes[h.huella] > 0:
            restantes[h.huella] -= 1
            previos += 1
        else:
            nuevos.append(h)
    return nuevos, previos


def _perfil(repo: Path, ref: str | None, lado: str) -> dict | None:
    """El perfil del árbol `ref`. Si no vale, el gate falla cerrado (ADR-0009, punto 4): es el
    contenido del paso, no el entorno."""
    try:
        return perfil.del_arbol(repo, ref)
    except perfil.PerfilInvalido as e:
        errores = "\n".join(f"  - {x}" for x in e.errores[:10])
        raise g.ContenidoRechazado(
            f"{perfil.RUTA} de {lado} no es válido. Lo corrige el humano:\n{errores}") from e


def perfiles_del_paso(repo: Path, base: str | None, destino: str | None
                      ) -> tuple[list[str], list[str], list[dict]]:
    """Lo que el perfil de `destino` (None = el índice) quita respecto del de `base` (None =
    árbol vacío), por qué no vale el de la base si no vale, y los perfiles válidos de los dos,
    para el perfil máximo local (punto 13).

    Un perfil inválido en el árbol nuevo hace fallar el gate cerrado. En la base no, para que
    pueda pasar el commit que lo corrige, que tiene esa base."""
    base_invalida: list[str] = []
    anterior = None
    if base:
        try:
            anterior = perfil.del_arbol(repo, base)
        except perfil.PerfilInvalido as e:
            base_invalida = e.errores
    nuevo = _perfil(repo, destino, "lo que se analiza")
    vistos = [p for p in (anterior, nuevo) if p is not None]
    return perfil.reducciones(anterior, nuevo), base_invalida, vistos


def hallazgo_de_dependencia(v: dependencias.Veredicto) -> Hallazgo:
    """La huella es la del paquete y no la del manifiesto: la misma en el gate y en el hook de
    instalación, para que una excepción valga en los dos (ADR-0015, punto 1)."""
    d = v.dependencia
    regla = f"basalto.dependencias.{v.regla}"
    paquete = f"{d.ecosistema}:{d.nombre}" + (f" {d.origen}" if d.origen else "")
    return Hallazgo("dependencias", regla, d.ruta, d.linea, v.mensaje, dependencias.CWE[v.regla],
                    v.directriz, "ERROR",
                    _huella("dependencias", regla, *d.clave), paquete)


def _dependencias(repo: Path, base: str | None, destino: str | None, rutas: list[str],
                  verificador: dependencias.Verificador) -> list[Hallazgo]:
    """Las dependencias que el paso agrega en los manifiestos, verificadas (ADR-0014). Todas son
    nuevas: no se comparan huellas con la base. Sin poder verificar, falla cerrado.

    Un requirements entra si cambia él o alguno de los archivos que incluye con `-r` o `-c`, y
    entra con todos ellos, en los dos lados (ADR-0014, punto 7)."""
    try:
        nuevo = _manifiestos_del_paso(repo, destino, rutas)
        if not nuevo:
            return []
        anteriores: dict[str, bytes] = {}
        if base:
            # En la base, desde los mismos manifiestos y con lo que incluían ellos: un archivo
            # que la base tenía pero no incluía trae dependencias nuevas al incluirse.
            directos = [r for r in nuevo if _manifiesto_sin_inclusiones(r)]
            raices = [r for r in nuevo if r not in directos
                      and dependencias.ecosistema_del_manifiesto(r)]
            anteriores = g.leer_archivos(repo, base, directos) if directos else {}
            lector = _Lector(repo, base)
            anteriores |= dependencias.con_inclusiones(lector(raices) if raices else {}, lector)
        veredictos = verificador.verificar(dependencias.nuevas(anteriores, nuevo))
    except dependencias.ErrorDeVerificacion as e:
        raise ErrorDelGate(f"no se pudieron verificar las dependencias nuevas: {e}") from e
    return [hallazgo_de_dependencia(v) for v in veredictos]


def _manifiesto_sin_inclusiones(ruta: str) -> bool:
    return PurePosixPath(ruta).name in ("package.json", "pyproject.toml")


class _Lector:
    """Lee requirements de `ref` (None = el índice) como los abriría pip en el checkout (ADR-0014,
    punto 7): sigue los enlaces simbólicos dentro del árbol (uno que sale falla cerrado) y, si la
    ruta exacta no está, la busca sin distinguir mayúsculas, como en Windows o macOS. Devuelve el
    contenido bajo la ruta real, y anota en `recorridas` las rutas que llevaron a ella."""

    def __init__(self, repo: Path, ref: str | None):
        self.repo, self.ref = repo, ref
        self.blobs, _ = g._entradas(repo, ref)
        self.enlaces = g.enlaces(repo, ref)
        self.minusculas: dict[str, list[str]] = {}
        for r in self.blobs:
            self.minusculas.setdefault(r.lower(), []).append(r)
        self.contenidos: dict[str, bytes] = {}
        self.recorridas: dict[str, set[str]] = {}

    def _leer(self, rutas: list[str]) -> None:
        faltan = [r for r in rutas if r not in self.contenidos]
        if faltan:
            self.contenidos.update(g.leer_archivos(self.repo, self.ref, faltan))

    def real(self, ruta: str) -> str | None:
        vistas = [ruta]
        for _ in range(20):
            if ruta not in self.blobs:
                candidatas = self.minusculas.get(ruta.lower(), [])
                if len(candidatas) > 1:
                    raise dependencias.ErrorDeVerificacion(
                        f"{ruta} es ambigua: el árbol tiene {', '.join(sorted(candidatas))}")
                if not candidatas:
                    return None
                ruta = candidatas[0]
            if ruta not in self.enlaces:
                self.recorridas.setdefault(ruta, set()).update(vistas)
                return ruta
            self._leer([ruta])
            destino = self.contenidos[ruta].decode("utf-8", "replace")
            siguiente = dependencias.ruta_incluida(ruta, destino)
            if siguiente is None:
                raise dependencias.ErrorDeVerificacion(
                    f"{vistas[0]} es un enlace simbólico que sale del repositorio ({destino[:80]})")
            ruta = siguiente
            vistas.append(ruta)
        raise dependencias.ErrorDeVerificacion(f"{vistas[0]}: demasiados enlaces simbólicos")

    def __call__(self, rutas: list[str]) -> dict[str, bytes]:
        reales = [x for x in dict.fromkeys(self.real(r) for r in rutas) if x]
        self._leer(reales)
        return {r: self.contenidos[r] for r in reales if r in self.contenidos}


def _manifiestos_del_paso(repo: Path, destino: str | None, rutas: list[str]) -> dict[str, bytes]:
    """Los manifiestos de `destino` que el paso toca, con su contenido: los que cambian y cada
    requirements que cambia o incluye (transitivamente) un archivo que cambia, junto con todo lo
    que incluye (ADR-0014, punto 7)."""
    cambiadas = set(rutas)
    directos = [r for r in rutas if _manifiesto_sin_inclusiones(r)
                and dependencias.ecosistema_del_manifiesto(r)]
    salida = g.leer_archivos(repo, destino, directos) if directos else {}
    lector = _Lector(repo, destino)
    requirements = sorted(r for r in set(lector.blobs) - lector.enlaces
                          if dependencias.ecosistema_del_manifiesto(r)
                          and not _manifiesto_sin_inclusiones(r))
    # Un requirements que es un enlace se lee por su destino, que también es un requirements
    # por su nombre o lo incluye otro; un enlace que cambia cuenta por las rutas recorridas.
    requirements += sorted(r for r in lector.enlaces if dependencias.ecosistema_del_manifiesto(r)
                           and not _manifiesto_sin_inclusiones(r))
    if not requirements:
        return salida
    for raiz in requirements:
        grupo = dependencias.con_inclusiones(lector([raiz]), lector)
        tocadas = set(grupo).union(*(lector.recorridas.get(r, set()) for r in grupo))
        if cambiadas & tocadas:
            salida |= grupo
    return salida


def manifiestos_en_disco(repo: Path, extra: list[str]) -> tuple[dict[str, bytes],
                                                                 dict[str, bytes]]:
    """Los manifiestos que en el disco difieren de `HEAD` o no están versionados, más los
    archivos `extra` (rutas desde la raíz, como los -r de pip): (contenido en HEAD, en disco).
    Para el hook de instalación (ADR-0014, punto 1)."""
    salida = g.git("status", "--porcelain=v1", "-z", "--untracked-files=all",
                   "--no-renames", cwd=repo, binario=True)
    rutas = {g._ruta(e[3:]) for e in salida.split(b"\0") if len(e) > 3}
    elegidas = sorted({r for r in rutas if dependencias.ecosistema_del_manifiesto(r)}
                      | {r for r in extra if (repo / r).is_file()})

    def del_disco(faltan: list[str]) -> dict[str, bytes]:
        return {r: (repo / r).read_bytes() for r in faltan if (repo / r).is_file()}

    # Con lo que incluyen con -r o -c, del disco y de HEAD (ADR-0014, punto 7).
    en_disco = dependencias.con_inclusiones(del_disco(elegidas), del_disco)
    anteriores: dict[str, bytes] = {}
    if en_disco and g.existe(repo, "HEAD"):
        anteriores = dependencias.con_inclusiones(
            g.leer_archivos(repo, "HEAD", elegidas),
            lambda faltan: g.leer_archivos(repo, "HEAD", faltan))
    return anteriores, en_disco


def excepciones_del_paso(repo: Path, base: str | None, destino: str | None
                         ) -> tuple[list[excepciones.Excepcion], list[excepciones.Excepcion]]:
    """Las excepciones de `destino` (None = el índice), que son las que valen, y las que el paso
    agrega respecto de `base` (ADR-0015, punto 4). Un archivo inválido en `destino` hace fallar el
    gate cerrado, como contenido del paso; en la base no importa: todas cuentan como nuevas."""
    try:
        vigentes = excepciones.del_arbol(repo, destino)
    except excepciones.ExcepcionesInvalidas as e:
        errores = "\n".join(f"  - {x}" for x in e.errores[:10])
        raise g.ContenidoRechazado(
            f"{excepciones.RUTA} de lo que se analiza no es válido. Lo corrige el humano:\n"
            f"{errores}") from e
    try:
        anteriores = excepciones.del_arbol(repo, base) if base else []
    except excepciones.ExcepcionesInvalidas:
        anteriores = []
    return vigentes, excepciones.nuevas(anteriores, vigentes)


def reglas_del_paso(repo: Path, base: str | None, destino: str | None
                    ) -> tuple[list[reglas_proyecto.ReglaDelProyecto], list[tuple[str, str]]]:
    """Las reglas del proyecto de `destino` (None = el índice), que son las que corren, y lo que
    el paso hace con ellas respecto de `base` (ADR-0020, punto 4). Un archivo inválido en
    `.basalto/reglas/` de `destino` hace fallar el gate cerrado, como contenido del paso; en la
    base no importa: todas cuentan como agregadas."""
    try:
        vigentes = reglas_proyecto.del_arbol(repo, destino)
    except reglas_proyecto.ReglaInvalida as e:
        errores = "\n".join(f"  - {x}" for x in e.errores[:10])
        raise g.ContenidoRechazado(
            f"{reglas_proyecto.CARPETA}/ de lo que se analiza no es válida. La corrige el "
            f"humano:\n{errores}") from e
    try:
        anteriores = reglas_proyecto.del_arbol(repo, base) if base else []
    except reglas_proyecto.ReglaInvalida:
        anteriores = []
    return vigentes, reglas_proyecto.cambios(anteriores, vigentes)


def revisar(repo: Path, base: str | None, destino: str | None,
            fuentes: dependencias.Fuentes | None = None) -> Resultado:
    """Hallazgos nuevos de `destino` (None = el índice) frente a `base` (None = árbol vacío), con
    todas las reglas del catálogo, las del proyecto de `destino` y el verificador de
    dependencias, menos los que cubren las excepciones de `destino`. El perfil, las excepciones y
    las reglas del proyecto nuevos se validan aunque el paso no cambie nada (punto 13)."""
    base_arbol = base or g.ARBOL_VACIO
    reducciones, base_invalida, vistos = perfiles_del_paso(repo, base, destino)
    vigentes, agregadas = excepciones_del_paso(repo, base, destino)
    del_proyecto, cambios_de_reglas = reglas_del_paso(repo, base, destino)
    try:
        ids = politicas.todas_las_reglas()
    except politicas.ErrorDePoliticas as e:
        raise ErrorDelGate(str(e)) from e
    extra = reglas_proyecto.configuracion(del_proyecto)
    excluir = {r.ruta for r in del_proyecto}
    rutas = g.cambios(repo, base_arbol, destino)
    if not rutas:
        return Resultado([], 0, 0, ids + list(extra), reducciones, base_invalida, vistos,
                         reglas_del_paso=cambios_de_reglas)
    with tempfile.TemporaryDirectory(prefix="basalto-") as tmp:
        lado_base, lado_nuevo = Path(tmp) / "base", Path(tmp) / "nuevo"
        g.exportar(repo, base, rutas, lado_base) if base else lado_base.mkdir()
        g.exportar(repo, destino, rutas, lado_nuevo, lado_nuevo=True)
        # Las reglas del proyecto de `destino` corren también en la base: si no, una recién
        # aprobada marcaría como nuevo lo que ya estaba en los archivos que cambian.
        hallazgos_base = analizar_arbol(lado_base, rutas, ids, extra, excluir)
        hallazgos_nuevos = analizar_arbol(lado_nuevo, rutas, ids, extra, excluir)
    nuevos, previos = comparar(hallazgos_base, hallazgos_nuevos)
    verificador = dependencias.Verificador.de(fuentes)
    nuevos += _dependencias(repo, base, destino, rutas, verificador)
    nuevos, exceptuados = excepciones.aplicar(nuevos, vigentes)
    return Resultado([h for h in nuevos if h.bloquea], previos, len(rutas), ids + list(extra),
                     reducciones, base_invalida, vistos, [h for h in nuevos if not h.bloquea],
                     verificador.consultas, exceptuados, agregadas, cambios_de_reglas)


# ----- Prueba de una regla del proyecto (ADR-0020, punto 2) -----

@dataclass
class Prueba:
    regla: str
    sin_marcar: list[str]  # casos vulnerables que la regla no marca
    marcados: list[str]  # casos benignos que la regla marca
    sin_analizar: list[str]  # casos que Opengrep no analizó, o no entero
    error: str | None = None  # por qué Opengrep no corrió la regla
    vulnerables: int = 0  # cuántos casos de cada tipo trae
    benignos: int = 0

    @property
    def pasa(self) -> bool:
        return not (self.sin_marcar or self.marcados or self.sin_analizar or self.error)


def probar_regla(regla: reglas_proyecto.ReglaDelProyecto) -> Prueba:
    """Corre la regla sola sobre sus casos, cada uno en su carpeta de un árbol temporal. Sin
    `--scan-unknown-extensions`: un caso que no es de los lenguajes de la regla no prueba nada, y
    queda en `sin_analizar`. BinarioNoDisponible si no hay Opengrep."""
    casos = ([(f"vulnerables/{i}/{c.archivo}", True) for i, c in enumerate(regla.vulnerables, 1)]
             + [(f"benignos/{i}/{c.archivo}", False) for i, c in enumerate(regla.benignos, 1)])
    codigos = dict(zip([r for r, _ in casos], [*regla.vulnerables, *regla.benignos], strict=True))
    with (tempfile.TemporaryDirectory(prefix="basalto-prueba-") as tmp,
          tempfile.TemporaryDirectory(prefix="basalto-reglas-") as cfg):
        arbol = Path(tmp)
        for ruta, caso in codigos.items():
            (arbol / ruta).parent.mkdir(parents=True)
            (arbol / ruta).write_text(caso.codigo, encoding="utf-8", newline="\n")
        config = Path(cfg) / "regla.yaml"
        config.write_text(volcar_yaml({"rules": [regla.regla]}), encoding="utf-8", newline="\n")
        cuantos = {"vulnerables": len(regla.vulnerables), "benignos": len(regla.benignos)}
        try:
            datos, analizadas = _correr_opengrep(arbol, list(codigos), False, config)
        except ErrorDelGate as e:
            return Prueba(regla.id, [], [], [], str(e), **cuantos)
    marcadas = {_ruta_de(res) for res in datos.get("results", [])}
    con_errores = {str(e.get("path", "")).replace("\\", "/") for e in datos.get("errors", [])}
    sin_analizar = [r for r, _ in casos if r not in analizadas or r in con_errores]
    return Prueba(regla.id,
                  [r for r, vulnerable in casos if vulnerable and r not in marcadas
                   and r not in sin_analizar],
                  [r for r, vulnerable in casos if not vulnerable and r in marcadas],
                  sin_analizar, **cuantos)


# ----- Feedback temprano en PostToolUse (ADR-0016) -----

TIEMPO_FEEDBACK = 45  # segundos por invocación de Opengrep en el hook (ADR-0016, punto 4)


@dataclass
class Feedback:
    nuevos: list[Hallazgo]  # los que el gate bloquearía
    avisos: list[Hallazgo]  # nuevos de reglas WARNING
    exceptuados: list[tuple[Hallazgo, excepciones.Excepcion]]
    sin_analizar: str | None = None  # por qué Opengrep o gitleaks no pudieron analizar
    sin_verificar: str | None = None  # por qué no se verificaron las dependencias nuevas
    consultas: list[dict] = field(default_factory=list)


def _volcar(destino: Path, contenidos: dict[str, bytes]) -> None:
    destino.mkdir(parents=True, exist_ok=True)
    for ruta, contenido in contenidos.items():
        archivo = destino / ruta
        archivo.parent.mkdir(parents=True, exist_ok=True)
        archivo.write_bytes(contenido)


def revisar_en_disco(repo: Path, rutas: list[str],
                     fuentes: dependencias.Fuentes | None = None) -> Feedback:
    """Lo que el gate diría de los archivos `rutas` (desde la raíz, ya filtrados) tal como están en
    el disco, frente a su versión en HEAD: hallazgos nuevos por huella, menos los que cubren las
    excepciones del disco (ADR-0016, punto 2). Lo que no se puede analizar o verificar va en el
    resultado, no como excepción: el hook no falla hacia el agente.

    Las dos versiones van en un mismo árbol temporal (`base/` y `nuevo/`) y se analizan con una
    sola invocación de Opengrep y una de gitleaks: arrancar Opengrep cuesta unos 3 s, y se paga
    en cada edición. Como el taint no cruza archivos, analizarlas juntas da lo mismo que por
    separado; la ruta de cada hallazgo se toma sin el prefijo del lado."""
    anteriores = g.leer_archivos(repo, "HEAD", rutas) if g.existe(repo, "HEAD") else {}
    actuales = {r: (repo / r).read_bytes() for r in rutas}
    hallazgos: list[Hallazgo] = []
    sin_analizar = None
    try:
        del_proyecto = reglas_proyecto.del_disco(repo)
    except reglas_proyecto.ReglaInvalida:
        del_proyecto = []  # el gate fallará cerrado con la carpeta inválida; aquí corre sin ellas
    extra = reglas_proyecto.configuracion(del_proyecto)
    excluir = {r.ruta for r in del_proyecto}
    with tempfile.TemporaryDirectory(prefix="basalto-") as tmp:
        arbol = Path(tmp)
        _volcar(arbol / "base", anteriores)
        _volcar(arbol / "nuevo", actuales)
        # Como en el gate, sin los archivos con que el repositorio silenciaría el análisis.
        presentes = ([f"base/{r}" for r in _presentes(arbol / "base", list(anteriores))]
                     + [f"nuevo/{r}" for r in _presentes(arbol / "nuevo", rutas)])
        lados: dict[str, list[Hallazgo]] = {"base": [], "nuevo": []}
        try:
            ids = politicas.todas_las_reglas()
            if presentes:
                for f in _resultados_gitleaks(arbol):
                    lado, _, ruta = f["File"].partition("/")
                    lados[lado].append(_de_gitleaks(f, ruta))
            # Opengrep solo si lo editado trae código o plantillas: las reglas del catálogo son de
            # Python, JS/TS y plantillas; con reglas del proyecto, cualquier archivo puede ser de
            # su lenguaje.
            codigo = [r for r in presentes if r.partition("/")[2] not in excluir
                      and (extra or _es_codigo(arbol, r) or _es_plantilla(r))]
            if any(r.startswith("nuevo/") for r in codigo):
                resultados, config_de = _resultados_opengrep(arbol, codigo, ids, TIEMPO_FEEDBACK,
                                                             extra)
                for res in resultados:
                    lado, _, ruta = _ruta_de(res).partition("/")
                    lados[lado].append(_de_opengrep(arbol, res, config_de, ruta))
            hallazgos, _ = comparar(lados["base"], lados["nuevo"])
        except (ErrorDelGate, politicas.ErrorDePoliticas, binarios.BinarioNoDisponible) as e:
            sin_analizar = str(e)
    verificador = dependencias.Verificador.de(fuentes)
    sin_verificar = None
    manifiestos = [r for r in rutas if dependencias.ecosistema_del_manifiesto(r)]
    if manifiestos:
        try:
            nuevas = dependencias.nuevas({r: anteriores[r] for r in manifiestos if r in anteriores},
                                         {r: actuales[r] for r in manifiestos})
            hallazgos += [hallazgo_de_dependencia(v) for v in verificador.verificar(nuevas)]
        except dependencias.ErrorDeVerificacion as e:
            sin_verificar = str(e)
    try:
        vigentes = excepciones.del_disco(repo)
    except excepciones.ExcepcionesInvalidas:
        vigentes = []  # el gate fallará cerrado con el archivo inválido; aquí no se exceptúa nada
    restantes, exceptuados = excepciones.aplicar(hallazgos, vigentes)
    return Feedback([h for h in restantes if h.bloquea], [h for h in restantes if not h.bloquea],
                    exceptuados, sin_analizar, sin_verificar, verificador.consultas)
