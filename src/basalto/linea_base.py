"""`basalto baseline` (ADR-0015, punto 5): los hallazgos que ya están en HEAD, sin bloquear.

Revisa todos los archivos de HEAD con Opengrep (todas las reglas, ERROR y WARNING) y gitleaks, y
todas las dependencias declaradas en sus manifiestos con el verificador, por red. Marca lo que
cubren las excepciones de HEAD y las excepciones que ya no cubren nada. Lo que no se puede
analizar se informa y el informe sigue: no es una barrera.
"""

import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from basalto import dependencias, excepciones, gate, politicas, reglas_proyecto
from basalto import git as g


@dataclass
class Informe:
    head: str
    arbol: str
    archivos: int
    hallazgos: list[gate.Hallazgo]  # los que no cubre ninguna excepción
    exceptuados: list[tuple[gate.Hallazgo, excepciones.Excepcion]]
    sin_uso: list[excepciones.Excepcion]  # excepciones que no cubren ningún hallazgo
    sin_analizar: list[str]  # archivos que Opengrep no pudo analizar
    dependencias: int = 0  # declaradas y verificadas
    error_dependencias: str | None = None  # por qué no se verificaron
    error_excepciones: list[str] = field(default_factory=list)  # por qué no valen
    consultas: list[dict] = field(default_factory=list)
    reglas_del_proyecto: list[str] = field(default_factory=list)  # las que corrieron (ADR-0020)
    error_reglas: list[str] = field(default_factory=list)  # por qué no corrieron

    @property
    def completo(self) -> bool:
        return not (self.sin_analizar or self.error_dependencias or self.error_excepciones
                    or self.error_reglas)


def _dependencias(repo: Path, rutas: list[str], fuentes: dependencias.Fuentes | None
                  ) -> tuple[list[gate.Hallazgo], int, str | None, list[dict]]:
    manifiestos = [r for r in rutas if dependencias.ecosistema_del_manifiesto(r)]
    verificador = dependencias.Verificador.de(fuentes)
    if not manifiestos:
        return [], 0, None, []
    try:
        # Con lo que incluyen los requirements con -r o -c (ADR-0014, punto 7).
        directos = [r for r in manifiestos if gate._manifiesto_sin_inclusiones(r)]
        lector = gate._Lector(repo, "HEAD")
        contenidos = g.leer_archivos(repo, "HEAD", directos) if directos else {}
        contenidos |= dependencias.con_inclusiones(
            lector([r for r in manifiestos if r not in directos]), lector)
        declaradas = dependencias.nuevas({}, contenidos)
        veredictos = verificador.verificar(declaradas)
    except dependencias.ErrorDeVerificacion as e:
        return [], 0, str(e), verificador.consultas
    return ([gate.hallazgo_de_dependencia(v) for v in veredictos], len(declaradas), None,
            verificador.consultas)


def revisar(repo: Path, fuentes: dependencias.Fuentes | None = None) -> Informe | None:
    """El informe de HEAD; None si el repositorio no tiene commits. ErrorDelGate,
    BinarioNoDisponible o ErrorGit si no se pudo correr el análisis."""
    if not g.existe(repo, "HEAD"):
        return None
    head = g.git("rev-parse", "--verify", "HEAD^{commit}", cwd=repo).strip()
    arbol = g.arbol(repo, head)
    try:
        ids = politicas.todas_las_reglas()
    except politicas.ErrorDePoliticas as e:
        raise gate.ErrorDelGate(str(e)) from e
    rutas = g.cambios(repo, g.ARBOL_VACIO, arbol)
    # Las reglas del proyecto de HEAD (ADR-0020, punto 4). Si la carpeta no vale, el informe
    # sigue sin ellas, y Opengrep analiza también lo que hay en ella.
    error_reglas: list[str] = []
    try:
        del_proyecto = reglas_proyecto.del_arbol(repo, head)
    except reglas_proyecto.ReglaInvalida as e:
        del_proyecto, error_reglas = [], e.errores
    with tempfile.TemporaryDirectory(prefix="basalto-") as tmp:
        lado = Path(tmp) / "head"
        g.exportar(repo, head, rutas, lado)
        hallazgos, sin_analizar = gate.analizar_todo(
            lado, rutas, ids, reglas_proyecto.configuracion(del_proyecto),
            {r.ruta for r in del_proyecto})
    de_dependencias, declaradas, error_dependencias, consultas = _dependencias(
        repo, rutas, fuentes)
    hallazgos += de_dependencias
    error_excepciones: list[str] = []
    try:
        vigentes = excepciones.del_arbol(repo, head)
    except excepciones.ExcepcionesInvalidas as e:
        vigentes, error_excepciones = [], e.errores
    restantes, exceptuados = excepciones.aplicar(hallazgos, vigentes)
    # Una excepción de un archivo sin analizar, o de una dependencia sin verificar, puede seguir
    # en uso: no se lista.
    sin_uso = [e for e in vigentes
               if not any(e.cubre(h) for h in hallazgos)
               and e.donde not in sin_analizar
               and not (error_dependencias and e.regla.startswith("basalto.dependencias."))]
    return Informe(head, arbol, len(rutas), restantes, exceptuados, sin_uso, sin_analizar,
                   declaradas, error_dependencias, error_excepciones, consultas,
                   [r.id for r in del_proyecto], error_reglas)


def como_dict(informe: Informe) -> dict:
    """Para `--json` y para `.git/basalto/linea-base.json`, de donde `basalto excepcion agregar`
    resuelve el id de un hallazgo existente (ADR-0015, punto 3)."""
    return {
        "head": informe.head, "arbol": informe.arbol, "archivos": informe.archivos,
        "dependencias": informe.dependencias,
        "hallazgos": [h.como_dict() for h in informe.hallazgos],
        "exceptuados": [{**h.como_dict(), "excepcion": e.como_dict()}
                        for h, e in informe.exceptuados],
        "excepciones_sin_uso": [e.como_dict() for e in informe.sin_uso],
        "sin_analizar": informe.sin_analizar,
        "error_dependencias": informe.error_dependencias,
        "error_excepciones": informe.error_excepciones,
        "reglas_del_proyecto": informe.reglas_del_proyecto,
        "error_reglas": informe.error_reglas,
    }
