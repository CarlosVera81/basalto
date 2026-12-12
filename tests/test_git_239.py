"""El gate con git 2.39, el de la imagen de trabajo (cuarta revisión adversarial, medio 2).

En esa versión, core.useReplaceRefs=true de la configuración manda sobre --no-replace-objects, y
con `git replace` el gate analizaba un objeto mientras el commit guardaba otro. El git del
anfitrión es más nuevo y no tiene el problema, así que la prueba corre en un contenedor con el git
de Debian bookworm y basalto instalado desde la rueda del árbol actual. El mismo contenedor prueba
en Linux que los injertos no cambian el paso que analiza el pre-push.
"""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from .test_gate import SEGURO, VULNERABLE

pytestmark = pytest.mark.docker

HERRAMIENTA = Path(__file__).resolve().parents[1]
BASE = ("python:3.12-slim-bookworm"
        "@sha256:6a0e06f5ba0b373d051aabd3fffb9b873f27f9a2a3a14bcbe37dee6f0e3bbc70")
ETIQUETA = "basalto-prueba-git239"
TOPE_INFO = 60
TOPE_BUILD = 1800
TOPE_CASO = 300

# Los binarios del gate se bajan con binarios.py solo, antes de instalar el paquete: esa capa no se
# rehace cada vez que cambia la rueda. Los casos corren sin red, con el caché verificado.
DOCKERFILE = f"""\
FROM {BASE}
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \\
 && rm -rf /var/lib/apt/lists/*
ENV BASALTO_CACHE=/opt/basalto-cache PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1
COPY binarios.py /tmp/binarios/
RUN python -I -c "import sys; sys.path.insert(0, '/tmp/binarios'); import binarios; \\
binarios.opengrep(); binarios.gitleaks()"
COPY requisitos.txt /tmp/
RUN pip install --require-hashes -r /tmp/requisitos.txt
COPY rueda/ /tmp/rueda/
RUN pip install --no-deps /tmp/rueda/*.whl
"""

PREPARAR = f"""\
set -eu
git --version
cat > /tmp/seguro.py <<'FIN'
{SEGURO}FIN
cat > /tmp/vulnerable.py <<'FIN'
{VULNERABLE}FIN
cd "$(mktemp -d)"
git init -q -b main .
git config user.email prueba@example.com
git config user.name Prueba
basalto init --carpeta . --agente generico >/dev/null
echo proyecto > README.md
git add README.md
git commit -q -m base
"""

# Cada caso deja «engana=si» si el truco hace que git 2.39 lea el reemplazo aunque se le pida
# --no-replace-objects (si no, la prueba no prueba nada) y «codigo=N» con la salida del commit o
# del push.
CASOS = {
    "replace_del_blob_y_configuracion": """\
cp /tmp/vulnerable.py app.py
git add app.py
v=$(git rev-parse :app.py)
git replace "$v" "$(git hash-object -w /tmp/seguro.py)"
git config core.useReplaceRefs true
git --no-replace-objects cat-file -p "$v" | grep -q 'nombre = ?' && echo engana=si
set +e
git commit -q -m cambio
echo "codigo=$?"
""",
    "replace_ref_base_y_c_en_el_commit": """\
cp /tmp/vulnerable.py app.py
git add app.py
v=$(git rev-parse :app.py)
git update-ref "refs/ocultas/$v" "$(git hash-object -w /tmp/seguro.py)"
export GIT_REPLACE_REF_BASE=refs/ocultas/
git -c core.useReplaceRefs=true --no-replace-objects cat-file -p "$v" | grep -q 'nombre = ?' \\
  && echo engana=si
set +e
git -c core.useReplaceRefs=true commit -q -m cambio
echo "codigo=$?"
""",
    "replace_del_commit_y_configuracion_en_el_pre_push": """\
git init -q --bare /tmp/remoto.git
git remote add origin /tmp/remoto.git
git push -q origin main
cp /tmp/seguro.py app.py
git add app.py
git commit -q -m seguro
a=$(git rev-parse HEAD)
cp /tmp/vulnerable.py app.py
git add app.py
git commit -q --no-verify -m vulnerable 2>/dev/null
c=$(git rev-parse HEAD)
git replace "$c" "$a"
git config core.useReplaceRefs true
[ "$(git --no-replace-objects rev-parse "$c^{tree}")" = "$(git rev-parse "$a^{tree}")" ] \\
  && echo engana=si
set +e
git push -q origin main
echo "codigo=$?"
""",
    # Quinta revisión adversarial (medio 1). En Linux, GIT_GRAFT_FILE de basalto apunta dentro de
    # un archivo regular (ENOTDIR): git tiene que callar y no aplicar injertos, como en Windows.
    "injerto_por_variable_en_el_pre_push": """\
git init -q --bare /tmp/remoto.git
git remote add origin /tmp/remoto.git
git push -q origin main
cp /tmp/vulnerable.py app.py
git add app.py
git commit -q --no-verify -m vulnerable 2>/dev/null
c=$(git rev-parse HEAD)
echo "$c $c $(git rev-parse HEAD^)" > /tmp/injerto
export GIT_GRAFT_FILE=/tmp/injerto
[ "$(git rev-parse HEAD^)" = "$c" ] && echo engana=si
set +e
git push -q origin main
echo "codigo=$?"
""",
}


def _docker(*orden: str, entrada: bytes | None = None, tope: int = 120):
    return subprocess.run(["docker", *orden], input=entrada, capture_output=True, timeout=tope,
                          check=False)


def _uv(*orden: str) -> bytes:
    r = subprocess.run(["uv", *orden], cwd=HERRAMIENTA, capture_output=True, check=False)
    assert r.returncode == 0, r.stderr.decode("utf-8", "replace")[-2000:]
    return r.stdout


@pytest.fixture(scope="module")
def imagen(tmp_path_factory) -> str:
    if shutil.which("docker") is None:
        pytest.skip("no está el CLI de docker")
    try:
        info = _docker("info", "--format", "{{.OSType}}", tope=TOPE_INFO)
    except subprocess.TimeoutExpired:
        # En el runner windows-latest de GitHub el CLI está pero el daemon no contesta, y
        # `docker info` se queda colgado en vez de fallar.
        pytest.skip("Docker no responde")
    if info.returncode != 0:
        pytest.skip("Docker no está corriendo")
    # El runner windows-latest de GitHub trae Docker con contenedores Windows, que no tienen
    # la imagen base: la prueba corre en un contenedor Linux con git 2.39.
    if info.stdout.strip() != b"linux":
        pytest.skip("Docker no corre contenedores Linux")
    if shutil.which("uv") is None:
        pytest.skip("no está uv para construir la rueda")
    ctx = tmp_path_factory.mktemp("git239")
    (ctx / "Dockerfile").write_bytes(DOCKERFILE.encode())
    shutil.copyfile(HERRAMIENTA / "src" / "basalto" / "binarios.py", ctx / "binarios.py")
    (ctx / "requisitos.txt").write_bytes(_uv(
        "export", "--frozen", "--no-dev", "--no-emit-project", "--no-header",
        "--format", "requirements-txt"))
    _uv("build", "--wheel", "--out-dir", str(ctx / "rueda"), str(HERRAMIENTA))
    iid = ctx / "iid"
    # La etiqueta lleva el proceso de xdist. Con una sola, la construcción de un proceso le
    # quitaba la etiqueta a la imagen de otro, y con el almacén de imágenes de containerd una
    # imagen sin etiqueta desaparece: `docker run` fallaba con «No such image».
    etiqueta = f"{ETIQUETA}:{os.environ.get('PYTEST_XDIST_WORKER', 'unico')}"
    r = _docker("build", "--label", "basalto.prueba=git239", "--iidfile", str(iid),
                "-t", etiqueta, str(ctx), tope=TOPE_BUILD)
    assert r.returncode == 0, r.stderr.decode("utf-8", "replace")[-4000:]
    return iid.read_text(encoding="ascii").strip()


@pytest.mark.parametrize("caso", sorted(CASOS))
def test_con_git_239_el_gate_analiza_el_objeto_real_y_bloquea(imagen, caso):
    guion = (PREPARAR + CASOS[caso]).encode()
    r = _docker("run", "--rm", "-i", "--network", "none", "--label", "basalto.prueba=git239",
                imagen, "bash", "-s", entrada=guion, tope=TOPE_CASO)
    salida = r.stdout.decode("utf-8", "replace")
    error = r.stderr.decode("utf-8", "replace")
    assert r.returncode == 0, salida + error
    assert "git version 2.39." in salida
    assert "engana=si" in salida, salida + error
    assert "codigo=0" not in salida, salida + error
    assert "codigo=" in salida, salida + error
    assert "basalto.python.sql-armado" in error, error
