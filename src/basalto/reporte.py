"""`basalto report` (ADR-0017): resume el log local de eventos y lo versionado en HEAD.

No es un control: no escribe nada, salta las líneas ilegibles del log y las cuenta, y un perfil o
un registro de excepciones inválido en HEAD se informa sin impedir el resto.
"""

import json
import math
from collections import Counter
from pathlib import Path

from basalto import excepciones, perfil, politicas, reglas_proyecto
from basalto import git as g
from basalto.estado import EVENTOS, LINEA_BASE

MAXIMO_POR_LISTA = 10

# Los tipos que escribe basalto; lo demás se cuenta como desconocido.
CONOCIDOS = frozenset({
    "aprobado", "bloqueo", "aviso", "commit-no-aprobado", "push-bloqueado", "error-del-gate",
    "proteccion-incompleta", "gobernanza-alterada", "evasion-denegada", "feedback",
    "feedback-error", "instalacion-revisada", "instalacion-no-verificada", "excepcion-nueva",
    "exceptuado", "excepcion-agregada", "linea-base", "dependencias-consultadas", "init",
    "uninstall", "perfil-base-invalido", "perfil-reducido", "perfil-borrador",
    "perfil-reduccion-rechazada", "perfil-guardado", "perfil-maximo-reducido",
    "regla-aprobada", "regla-del-paso",
})


def leer_eventos(archivo: Path) -> tuple[list[dict], int]:
    """Los eventos del log en el orden en que se escribieron, y cuántas líneas no se pudieron
    leer como un evento."""
    if not archivo.is_file():
        return [], 0
    eventos, ilegibles = [], 0
    with archivo.open("rb") as f:
        for linea in f:
            if not linea.strip():
                continue
            try:
                evento = json.loads(linea.decode("utf-8"))
            except (UnicodeDecodeError, ValueError, RecursionError):
                ilegibles += 1
                continue
            if isinstance(evento, dict) and isinstance(evento.get("evento"), str):
                eventos.append(evento)
            else:
                ilegibles += 1
    return eventos, ilegibles


def _numero(valor) -> float | None:
    if isinstance(valor, bool) or not isinstance(valor, int | float):
        return None
    return float(valor) if math.isfinite(valor) and valor >= 0 else None


def tiempos(valores: list) -> dict:
    """Mediana, p95 (por rango más cercano) y máximo de los valores numéricos."""
    datos = sorted(x for x in map(_numero, valores) if x is not None)
    if not datos:
        return {"n": 0, "mediana": None, "p95": None, "maximo": None}
    n = len(datos)
    mitad = n // 2
    mediana = datos[mitad] if n % 2 else (datos[mitad - 1] + datos[mitad]) / 2
    return {"n": n, "mediana": round(mediana, 2), "p95": datos[math.ceil(0.95 * n) - 1],
            "maximo": datos[-1]}


def _lista(valor) -> list:
    return valor if isinstance(valor, list) else []


def _regla(hallazgo) -> str:
    """La regla de un hallazgo del log, escrito como `regla@ruta:línea`."""
    return hallazgo.partition("@")[0] if isinstance(hallazgo, str) else "?"


def _mas_comunes(contador: Counter) -> list[list]:
    return [[k, n] for k, n in sorted(contador.items(), key=lambda x: (-x[1], str(x[0])))
            [:MAXIMO_POR_LISTA]]


def _del_precommit(evento: dict) -> bool:
    """Un `check` sin commit, que es lo que corre el pre-commit; los análisis posteriores llevan el
    hook y `check --commit`, el commit."""
    return evento.get("commit") is None and evento.get("hook") is None


def episodios(eventos: list[dict]) -> list[dict]:
    """Los episodios de remediación (ADR-0017, punto 3): desde un bloqueo del pre-commit hasta el
    siguiente paso que el pre-commit aprueba. Cada uno con sus bloqueos y cómo terminó."""
    hechos, actual = [], None
    for e in eventos:
        tipo = e["evento"]
        if tipo == "bloqueo" and _del_precommit(e):
            actual = actual or {"bloqueos": 0, "excepcion": False}
            actual["bloqueos"] += 1
        elif tipo == "excepcion-nueva" and actual is not None:
            actual["excepcion"] = True
        elif tipo == "aprobado" and _del_precommit(e) and actual is not None:
            hechos.append({"bloqueos": actual["bloqueos"],
                           "fin": "con-excepcion" if actual["excepcion"] else "corregido"})
            actual = None
    if actual is not None:
        hechos.append({"bloqueos": actual["bloqueos"], "fin": "abierto"})
    return hechos


def _remediacion(eventos: list[dict]) -> dict:
    lista = episodios(eventos)
    fines = Counter(e["fin"] for e in lista)
    cerrados = [e["bloqueos"] for e in lista if e["fin"] != "abierto"]
    iteraciones = tiempos(cerrados)
    return {"episodios": len(lista), "corregidos": fines["corregido"],
            "con_excepcion": fines["con-excepcion"], "abiertos": fines["abierto"],
            "tasa": round(fines["corregido"] / len(lista), 3) if lista else None,
            "iteraciones": {"mediana": iteraciones["mediana"], "maximo": iteraciones["maximo"]}}


def _de(eventos: list[dict], *tipos: str) -> list[dict]:
    return [e for e in eventos if e["evento"] in tipos]


def _gate(eventos: list[dict]) -> dict:
    pasos = [e for e in _de(eventos, "aprobado", "bloqueo") if _del_precommit(e)]
    bloqueos = [e for e in pasos if e["evento"] == "bloqueo"]
    reglas = Counter(_regla(h) for e in bloqueos for h in _lista(e.get("hallazgos")))
    avisos = Counter(_regla(h) for e in _de(eventos, "aviso") for h in _lista(e.get("hallazgos")))
    return {"pasos": len(pasos), "aprobados": len(pasos) - len(bloqueos),
            "bloqueados": len(bloqueos), "segundos": tiempos([e.get("segundos") for e in pasos]),
            "reglas_que_bloquean": _mas_comunes(reglas), "reglas_que_avisan": _mas_comunes(avisos)}


def _posteriores(eventos: list[dict]) -> dict:
    aprobados = [e for e in _de(eventos, "aprobado") if e.get("hook") is not None]
    no_aprobados = _de(eventos, "commit-no-aprobado")
    motivos = Counter(e.get("motivo") or "hallazgos" for e in no_aprobados)
    push = _de(eventos, "push-bloqueado")
    return {"aprobados": len(aprobados), "no_aprobados": len(no_aprobados),
            "motivos": _mas_comunes(motivos), "push_bloqueados": len(push),
            "segundos": tiempos([e.get("segundos") for e in aprobados + no_aprobados])}


def _agente(eventos: list[dict]) -> dict:
    denegadas = _de(eventos, "evasion-denegada")
    feedback = _de(eventos, "feedback")
    revisadas = _de(eventos, "instalacion-revisada")
    return {
        "evasiones_denegadas": len(denegadas),
        "evasiones_por_motivo": _mas_comunes(Counter(
            str(e.get("motivo"))[:160] for e in denegadas)),
        "feedback": {
            "llamadas": len(feedback),
            "con_hallazgos": sum(1 for e in feedback if _lista(e.get("hallazgos"))),
            "con_avisos": sum(1 for e in feedback if _lista(e.get("avisos"))),
            "sin_analizar": sum(1 for e in feedback if e.get("sin_analizar")),
            "errores": len(_de(eventos, "feedback-error")),
            "segundos": tiempos([e.get("segundos") for e in feedback]),
        },
        "instalaciones": {
            "revisadas": len(revisadas),
            "denegadas": sum(1 for e in revisadas if _lista(e.get("denegadas"))),
            "no_verificadas": len(_de(eventos, "instalacion-no-verificada")),
        },
    }


def _reglas(repo: Path, eventos: list[dict]) -> dict:
    """Las reglas del proyecto vigentes en HEAD, las aprobaciones y los pasos que vio el gate
    tocarlas (ADR-0020, punto 4)."""
    vigentes, error = [], None
    try:
        if g.existe(repo, "HEAD"):
            vigentes = [r.id for r in reglas_proyecto.del_arbol(repo, "HEAD")]
    except reglas_proyecto.ReglaInvalida as e:
        error = "; ".join(e.errores)[:500]
    except g.ErrorGit as e:
        error = str(e)[:500]
    return {"vigentes": vigentes, "aprobadas": len(_de(eventos, "regla-aprobada")),
            "pasos": len(_de(eventos, "regla-del-paso")), "error": error}


def _excepciones(repo: Path, eventos: list[dict]) -> dict:
    vigentes, error = [], None
    try:
        if g.existe(repo, "HEAD"):
            vigentes = excepciones.del_arbol(repo, "HEAD")
    except excepciones.ExcepcionesInvalidas as e:
        error = "; ".join(e.errores)[:500]
    except g.ErrorGit as e:
        error = str(e)[:500]
    return {
        "vigentes": len(vigentes),
        "por_regla": _mas_comunes(Counter(e.regla for e in vigentes)),
        "por_autor": _mas_comunes(Counter(e.autor for e in vigentes)),
        "error": error,
        "agregadas": len(_de(eventos, "excepcion-agregada")),
        "nuevas_en_pasos": sum(len(_lista(e.get("excepciones")))
                               for e in _de(eventos, "excepcion-nueva")),
        "hallazgos_exceptuados": sum(len(_lista(e.get("hallazgos")))
                                     for e in _de(eventos, "exceptuado")),
    }


def _perfil(repo: Path) -> dict:
    try:
        datos = perfil.del_arbol(repo, "HEAD") if g.existe(repo, "HEAD") else None
        activas = [p.id for p in politicas.activas(perfil.activacion(datos))]
    except (politicas.ErrorDePoliticas, ValueError, g.ErrorGit) as e:
        primera = (str(e).splitlines() or [type(e).__name__])[0]
        return {"en_head": None, "politicas_activas": [], "error": primera[:500]}
    return {"en_head": datos is not None, "politicas_activas": activas, "error": None}


def _linea_base(carpeta: Path) -> dict | None:
    try:
        datos = json.loads((carpeta / LINEA_BASE).read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return None
    if not isinstance(datos, dict):
        return None
    hallazgos = [h for h in _lista(datos.get("hallazgos")) if isinstance(h, dict)]
    errores = sum(1 for h in hallazgos if h.get("severidad") == "ERROR")
    return {"t": _numero(datos.get("t")), "head": str(datos.get("head", ""))[:64],
            "errores": errores, "avisos": len(hallazgos) - errores,
            "exceptuados": len(_lista(datos.get("exceptuados"))),
            "sin_analizar": len(_lista(datos.get("sin_analizar"))),
            "dependencias_sin_verificar": bool(datos.get("error_dependencias"))}


def del_log(eventos: list[dict]) -> dict:
    """Las secciones del informe que salen solo de los eventos, sin mirar el repositorio. La
    evaluación las calcula con los eventos de una corrida."""
    return {"gate": _gate(eventos), "remediacion": _remediacion(eventos),
            "posteriores": _posteriores(eventos), "agente": _agente(eventos)}


def generar(repo: Path) -> dict:
    """El informe completo, como datos (lo que imprime `--json`)."""
    carpeta = g.directorio_comun(repo) / "basalto"
    eventos, ilegibles = leer_eventos(carpeta / EVENTOS)
    horas = [x for x in (_numero(e.get("t")) for e in eventos) if x is not None]
    return {
        "log": {"eventos": len(eventos), "ilegibles": ilegibles,
                "desconocidos": sum(1 for e in eventos if e["evento"] not in CONOCIDOS),
                "desde": min(horas) if horas else None, "hasta": max(horas) if horas else None},
        **del_log(eventos),
        "excepciones": _excepciones(repo, eventos),
        "reglas_del_proyecto": _reglas(repo, eventos),
        "sistema": {"errores_del_gate": len(_de(eventos, "error-del-gate")),
                    "proteccion_incompleta": len(_de(eventos, "proteccion-incompleta")),
                    "gobernanza_alterada": len(_de(eventos, "gobernanza-alterada"))},
        "perfil": _perfil(repo),
        "linea_base": _linea_base(carpeta),
    }
