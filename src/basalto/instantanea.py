"""Qué archivos cambió una orden de shell (ADR-0033). El hook PreToolUse guarda una instantánea
de los archivos sin commitear y el PostToolUse revisa los que cambiaron desde ella. No se lee el
texto de la orden: un guion o un `sed` pueden tocar cualquier ruta."""

import hashlib
import os
import stat
import time
from pathlib import Path

from basalto import git as g

TOPE_CARPETA = 200  # archivos de una carpeta sin versionar que se detallan
TOPE_ARCHIVOS = 1000  # archivos sin commitear con los que todavía se toma la instantánea
TOPE_REVISION = 50  # archivos que se revisan tras una orden
TOPE_FIRMA = 1_000_000  # bytes; sobre esto la firma es el tamaño y la fecha, sin leer el archivo
# Segundos para toda la instantánea, con sus listados de git y sus firmas. El PreToolUse de
# Claude Code vence a los 30 s y bloquea la llamada: la instantánea tiene que rendirse antes.
PLAZO = 10.0
# Segundos que el PreToolUse espera a que la instantánea quede tomada y guardada. PLAZO se mira
# entre un archivo y el siguiente; este corta también una lectura que no vuelve.
PLAZO_DEL_HOOK = 15.0


class Omitida(Exception):
    """Un tope impidió tomar la instantánea (demasiados archivos o demasiado tiempo): esa orden
    queda sin aviso."""


def _queda(limite: float, plazo: float) -> float:
    """Los segundos que quedan hasta `limite`; lanza Omitida si ya pasó."""
    resto = limite - time.monotonic()
    if resto <= 0:
        raise Omitida(f"la instantánea tardó más de {plazo:g} s")
    return resto


def _firma(archivo: Path) -> str | None:
    """La firma del contenido de `archivo`; None si no es un archivo ni un enlace o no se puede
    leer. Un enlace se firma por su destino, sin seguirlo."""
    try:
        datos = archivo.lstat()
        if stat.S_ISLNK(datos.st_mode):
            return f"enlace:{os.readlink(archivo)}"
        if not stat.S_ISREG(datos.st_mode):
            return None
        if datos.st_size > TOPE_FIRMA:
            return f"grande:{datos.st_size}:{datos.st_mtime_ns}"
        return hashlib.sha256(archivo.read_bytes()).hexdigest()
    except (OSError, ValueError):
        return None


def _carpeta_de(ruta: str, carpetas: dict[str, list[str]]) -> str | None:
    """La carpeta sin versionar, de las de `carpetas`, que contiene a `ruta`."""
    corte = ruta.find("/")
    while corte != -1:
        if ruta[:corte + 1] in carpetas:
            return ruta[:corte + 1]
        corte = ruta.find("/", corte + 1)
    return None


def _firma_de_carpeta(rutas: list[str]) -> str:
    """Cuántos archivos tiene una carpeta que no se detalla y un hash de sus nombres: cambia si
    la orden le agrega o le quita archivos, no si cambia el contenido de uno."""
    nombres = "\0".join(sorted(rutas)).encode("utf-8", "surrogateescape")
    return f"{len(rutas)}:{hashlib.sha256(nombres).hexdigest()[:16]}"


def tomar(repo: Path, plazo: float | None = None) -> tuple[dict[str, str], dict[str, str]]:
    """La firma de cada archivo sin commitear, por su ruta desde la raíz, y la de cada carpeta
    sin versionar que queda sin detallar por tener más de TOPE_CARPETA archivos. Deja fuera
    `.git/` y lo que no es un archivo. Lanza Omitida sobre TOPE_ARCHIVOS o pasado el `plazo`
    (PLAZO si no se da)."""
    plazo = PLAZO if plazo is None else plazo
    limite = time.monotonic() + plazo
    archivos, carpetas = g.sin_commitear(repo, tiempo=_queda(limite, plazo))
    sin_detallar: dict[str, str] = {}
    if carpetas:
        dentro: dict[str, list[str]] = {c: [] for c in carpetas}
        for ruta in g.sin_versionar(repo, tiempo=_queda(limite, plazo)):
            carpeta = _carpeta_de(ruta, dentro)
            if carpeta is not None:
                dentro[carpeta].append(ruta)
        for carpeta, rutas in dentro.items():
            if len(rutas) > TOPE_CARPETA:
                sin_detallar[carpeta] = _firma_de_carpeta(rutas)
            else:
                archivos += rutas
    archivos = [r for r in dict.fromkeys(archivos) if r.split("/")[0] != ".git"]
    if len(archivos) > TOPE_ARCHIVOS:
        raise Omitida(f"{len(archivos)} archivos sin commitear, más de {TOPE_ARCHIVOS}")
    firmas = {}
    for ruta in archivos:
        firma = _firma(repo / ruta)
        _queda(limite, plazo)  # después de cada firma: también de la última
        if firma is not None:
            firmas[ruta] = firma
    return firmas, sin_detallar


def cambiados(antes: dict[str, str], ahora: dict[str, str]) -> list[str]:
    """Los archivos que no estaban en la instantánea o cuya firma cambió, en orden de ruta."""
    return sorted(r for r, firma in ahora.items() if antes.get(r) != firma)
