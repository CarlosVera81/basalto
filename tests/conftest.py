import subprocess
from pathlib import Path

import pytest


def git(repo: Path, *args: str) -> str:
    r = subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True,
                       encoding="utf-8", errors="replace", check=False)
    assert r.returncode == 0, f"git {args}: {r.stderr}"
    return r.stdout


class Repo:
    def __init__(self, raiz: Path):
        self.raiz = raiz

    def escribir(self, ruta: str, texto: str) -> Path:
        p = self.raiz / ruta
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(texto, encoding="utf-8", newline="\n")
        return p

    def preparar(self, *rutas: str) -> None:
        git(self.raiz, "add", "--", *rutas)

    def commit(self, mensaje: str = "c", *extra: str) -> str:
        git(self.raiz, "commit", "-q", "-m", mensaje, *extra)
        return git(self.raiz, "rev-parse", "HEAD").strip()

    def git(self, *args: str) -> str:
        return git(self.raiz, *args)


@pytest.fixture
def repo(tmp_path: Path) -> Repo:
    raiz = tmp_path / "proyecto"
    raiz.mkdir()
    git(raiz, "init", "-q", "-b", "main")
    git(raiz, "config", "user.email", "prueba@example.com")
    git(raiz, "config", "user.name", "Prueba")
    git(raiz, "config", "core.autocrlf", "false")
    return Repo(raiz)
