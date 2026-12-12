"""Binarios del gate: Opengrep y gitleaks en versiones fijadas (ADR-0007, punto 2).

Se descargan una vez desde sus releases de GitHub, se verifica el SHA-256 y quedan en el caché
del usuario. Sin red o con un hash distinto no hay binario y el gate falla cerrado.
"""

import hashlib
import io
import os
import platform
import stat
import sys
import tarfile
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path


class BinarioNoDisponible(RuntimeError):
    """No se pudo obtener un binario verificado del gate."""


@dataclass(frozen=True)
class Artefacto:
    url: str
    sha256: str
    # Dentro de un .zip o .tar.gz, el nombre del ejecutable y su SHA-256; None si el artefacto ya
    # es el ejecutable.
    miembro: str | None = None
    sha256_miembro: str | None = None

    @property
    def sha256_ejecutable(self) -> str:
        return self.sha256_miembro or self.sha256


OPENGREP_VERSION = "1.30.1"
GITLEAKS_VERSION = "8.30.1"
_OG = f"https://github.com/opengrep/opengrep/releases/download/v{OPENGREP_VERSION}/"
_GL = f"https://github.com/gitleaks/gitleaks/releases/download/v{GITLEAKS_VERSION}/gitleaks_{GITLEAKS_VERSION}_"

# Plataforma → artefacto. Hashes tomados de las releases el 2026-10-20.
OPENGREP = {
    ("win32", "x86_64"): Artefacto(_OG + "opengrep_windows_x86.exe",
                                   "d3a45326ff63cabe90d94ebc679fcd4302440178a0e5bf0248a6f7b610db3b53"),
    ("linux", "x86_64"): Artefacto(_OG + "opengrep_manylinux_x86",
                                   "d3195b9d8d5ae93179f6aa5f5daaba6a920a5a09d38c5d5ae5e60924050210c4"),
    ("linux", "aarch64"): Artefacto(_OG + "opengrep_manylinux_aarch64",
                                    "a730f6fdce1e978ea29e610a2e0503bfe1ec31fce08979a9a84e3699f03e16ee"),
    ("darwin", "arm64"): Artefacto(_OG + "opengrep_osx_arm64",
                                   "7b788794e111ce3fb83f0aa52c100a3b85d37d8b59482262109031f50d4a8d91"),
    ("darwin", "x86_64"): Artefacto(_OG + "opengrep_osx_x86",
                                    "a8c6d5f51bb38253b48e9a80fca63684aa2a0f9abfeacea27b8d8b5778476bae"),
}
GITLEAKS = {
    ("win32", "x86_64"): Artefacto(_GL + "windows_x64.zip",
                                   "d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e",
                                   "gitleaks.exe",
                                   "17157e2ee8b76fc8b1d8bee607a250e34b8a8023c8bc81822d4b5ee4d78fcb7c"),
    ("linux", "x86_64"): Artefacto(_GL + "linux_x64.tar.gz",
                                   "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
                                   "gitleaks",
                                   "88f91962aa2f93ac6ab281d553b9e125f5197bbbce38f9f2437f7299c32e5509"),
    ("linux", "aarch64"): Artefacto(_GL + "linux_arm64.tar.gz",
                                    "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080",
                                    "gitleaks",
                                    "00e91bbe655bd7c47753e8cfe61cb76ea1a5d7e7702fe161ee40102b46b3823b"),
    ("darwin", "arm64"): Artefacto(_GL + "darwin_arm64.tar.gz",
                                   "b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5",
                                   "gitleaks",
                                   "ba52fb1bfabbcde42f032afad3d6e0b19dff8ed105229a16e7caa338bbc0e84f"),
    ("darwin", "x86_64"): Artefacto(_GL + "darwin_x64.tar.gz",
                                    "dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709",
                                    "gitleaks",
                                    "cee01fea7173f1b779dff188e1c26ecbcb4027d394acc573b23aaf0be260e291"),
}


def plataforma() -> tuple[str, str]:
    maquina = platform.machine().lower()
    maquina = {"amd64": "x86_64", "x64": "x86_64", "arm64": "arm64", "aarch64": "aarch64"}.get(
        maquina, maquina)
    if sys.platform == "linux" and maquina == "arm64":
        maquina = "aarch64"
    if sys.platform == "darwin" and maquina == "aarch64":
        maquina = "arm64"
    return sys.platform, maquina


def cache() -> Path:
    if os.environ.get("BASALTO_CACHE"):
        return Path(os.environ["BASALTO_CACHE"])
    if sys.platform == "win32":
        return Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local")) / "basalto"
    return Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "basalto"


def _descargar(url: str) -> bytes:
    try:
        with urllib.request.urlopen(url, timeout=120) as r:
            return r.read()
    except OSError as e:
        raise BinarioNoDisponible(f"no se pudo descargar {url}: {e}") from e


def _extraer(datos: bytes, artefacto: Artefacto) -> bytes:
    if artefacto.miembro is None:
        return datos
    if artefacto.url.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(datos)) as z:
            return z.read(artefacto.miembro)
    with tarfile.open(fileobj=io.BytesIO(datos), mode="r:gz") as t:
        miembro = t.extractfile(artefacto.miembro)
        if miembro is None:
            raise BinarioNoDisponible(f"{artefacto.miembro} no está en {artefacto.url}")
        return miembro.read()


def _obtener(nombre: str, version: str, tabla: dict[tuple[str, str], Artefacto]) -> Path:
    plat = plataforma()
    artefacto = tabla.get(plat)
    if artefacto is None:
        raise BinarioNoDisponible(f"{nombre} no tiene binario fijado para {plat[0]}/{plat[1]}")
    sufijo = ".exe" if sys.platform == "win32" else ""
    destino = cache() / "bin" / f"{nombre}-{version}{sufijo}"
    # El hash del ejecutable está fijado en el código y se verifica en cada uso: nada de lo que
    # haya en el caché (que alguien más puede escribir) cuenta como prueba.
    if (destino.exists()
            and hashlib.sha256(destino.read_bytes()).hexdigest() == artefacto.sha256_ejecutable):
        return destino
    datos = _descargar(artefacto.url)
    obtenido = hashlib.sha256(datos).hexdigest()
    if obtenido != artefacto.sha256:
        raise BinarioNoDisponible(
            f"el SHA-256 de {artefacto.url} no coincide: se esperaba {artefacto.sha256}, "
            f"llegó {obtenido}")
    destino.parent.mkdir(parents=True, exist_ok=True)
    ejecutable = _extraer(datos, artefacto)
    if hashlib.sha256(ejecutable).hexdigest() != artefacto.sha256_ejecutable:
        raise BinarioNoDisponible(f"el ejecutable dentro de {artefacto.url} no es el fijado")
    # Con nombre por proceso: varios procesos pueden bajarlo a la vez (los tests en paralelo).
    temporal = destino.with_name(f"{destino.name}.{os.getpid()}.parcial")
    temporal.write_bytes(ejecutable)
    temporal.chmod(temporal.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    try:
        temporal.replace(destino)
    except PermissionError:
        # En Windows no se reemplaza un ejecutable en uso: otro proceso lo dejó antes y ya lo
        # corre. Vale si es el fijado.
        temporal.unlink(missing_ok=True)
        if hashlib.sha256(destino.read_bytes()).hexdigest() != artefacto.sha256_ejecutable:
            raise
    return destino


def opengrep() -> Path:
    return _obtener("opengrep", OPENGREP_VERSION, OPENGREP)


def gitleaks() -> Path:
    return _obtener("gitleaks", GITLEAKS_VERSION, GITLEAKS)
