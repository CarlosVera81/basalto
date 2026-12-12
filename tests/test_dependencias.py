"""Verificador de dependencias nuevas (ADR-0014): qué lee de los manifiestos y de las órdenes, qué
decide con las respuestas del registro y de OSV, y cómo bloquea en el gate y en el hook. Sin red:
un registro falso reemplaza a `consultar_http`."""

import json
from datetime import UTC, datetime, timedelta

import pytest
from typer.testing import CliRunner

from basalto import dependencias as d
from basalto import gate, instalar
from basalto.cli import app

runner = CliRunner()


def nombres(deps) -> list[tuple[str, str, str]]:
    return [(x.ecosistema, x.nombre, x.origen) for x in deps]


# ----- Manifiestos -----

def test_requirements_lee_nombres_urls_e_indices():
    texto = (b"# comentario\n"
             b"flask==3.0  # web\n"
             b"Django_Rest.Framework[x] >=3 ; python_version > '3.8'\n"
             b"requests \\\n    ==2.32\n"
             b"-e git+https://github.com/a/b#egg=b\n"
             b"-e .\n"
             b"./vendor/c.whl\n"
             b"pkg @ https://example.com/pkg.whl\n"
             b"local @ file:///tmp/local\n"
             b"--extra-index-url https://otro.example/simple\n"
             b"-i https://pypi.org/simple\n"
             b"-r otros.txt\n"
             b"--hash=sha256:abc\n")
    deps = d.del_manifiesto("requirements.txt", texto)
    assert nombres(deps) == [
        ("pypi", "flask", ""), ("pypi", "Django_Rest.Framework", ""), ("pypi", "requests", ""),
        ("pypi", "b", "git+https://github.com/a/b#egg=b"),
        ("pypi", "pkg", "https://example.com/pkg.whl"),
        ("pypi", "https://otro.example/simple", "https://otro.example/simple")]
    assert [x.linea for x in deps[:3]] == [2, 3, 4]


def test_pyproject_lee_proyecto_grupos_poetry_y_fuentes_de_uv():
    texto = b"""
[project]
dependencies = ["fastapi>=0.100", "httpx", "pkg @ https://x.example/pkg.whl"]
[project.optional-dependencies]
dev = ["pytest"]
[dependency-groups]
lint = ["ruff", {include-group = "dev"}]
[tool.poetry.dependencies]
python = "^3.12"
rich = {git = "https://github.com/a/rich"}
propio = {path = "../propio"}
privado = {version = "1", source = "interno"}
[tool.uv.sources]
httpx = {path = "../httpx"}
fastapi = {index = "interno"}
[[tool.uv.index]]
name = "interno"
url = "https://interno.example/simple"
"""
    assert sorted(nombres(d.del_manifiesto("pyproject.toml", texto))) == sorted([
        ("pypi", "fastapi", "index interno"), ("pypi", "pkg", "https://x.example/pkg.whl"),
        ("pypi", "pytest", ""), ("pypi", "ruff", ""), ("pypi", "rich", "https://github.com/a/rich"),
        ("pypi", "privado", "source interno"),
        ("pypi", "https://interno.example/simple", "https://interno.example/simple")])


def test_package_json_lee_las_cuatro_secciones_alias_y_origenes():
    texto = json.dumps({
        "name": "app", "scripts": {"x": "y"},
        "dependencies": {"express": "^4", "alias": "npm:lodash@^4", "local": "file:../local",
                         "ws": "workspace:*", "repo": "user/repo#main"},
        "devDependencies": {"@types/node": "^20"},
        "optionalDependencies": {"git": "git+https://github.com/a/git.git"},
        "peerDependencies": {"react": "*"}}, indent=2).encode()
    deps = d.del_manifiesto("web/package.json", texto)
    assert sorted(nombres(deps)) == sorted([
        ("npm", "express", ""), ("npm", "lodash", ""), ("npm", "repo", "user/repo#main"),
        ("npm", "@types/node", ""), ("npm", "git", "git+https://github.com/a/git.git"),
        ("npm", "react", "")])
    assert {x.ruta for x in deps} == {"web/package.json"}
    assert next(x for x in deps if x.nombre == "express").linea == 7


@pytest.mark.parametrize("ruta,contenido", [("package.json", b"{no es json"),
                                            ("pyproject.toml", b"[project\n")])
def test_manifiesto_ilegible_no_se_puede_verificar(ruta, contenido):
    with pytest.raises(d.ErrorDeVerificacion):
        d.del_manifiesto(ruta, contenido)


@pytest.mark.parametrize("ruta,eco", [("requirements.txt", "pypi"), ("req/dev-requirements.in",
                                                                     "pypi"),
                                      ("requirements/base.txt", "pypi"),
                                      ("app/requirements/dev.in", "pypi"),
                                      ("docs/notas.txt", None),
                                      ("pyproject.toml", "pypi"), ("web/package.json", "npm"),
                                      ("node_modules/x/package.json", None), ("app.py", None),
                                      ("package-lock.json", None)])
def test_ecosistema_del_manifiesto(ruta, eco):
    assert d.ecosistema_del_manifiesto(ruta) == eco


def test_nuevas_solo_lo_que_agrega_el_paso():
    base = {"requirements.txt": b"flask\nrequests==2.0\n", "package.json": b"{roto"}
    nuevo = {"requirements.txt": b"Flask==3\nrequests==2.32\ncolorama\n",
             "package.json": b'{"dependencies": {"express": "^4"}}'}
    assert nombres(d.nuevas(base, nuevo)) == [("npm", "express", ""), ("pypi", "colorama", "")]


def test_cambiar_el_origen_cuenta_como_nueva():
    base = {"requirements.txt": b"b\n"}
    nuevo = {"requirements.txt": b"-e git+https://github.com/a/b#egg=b\n"}
    assert nombres(d.nuevas(base, nuevo)) == [("pypi", "b", "git+https://github.com/a/b#egg=b")]


# ----- Revisión con Codex del checkpoint CE, ronda 1 (ADR-0014, punto 7) -----

def test_las_inclusiones_de_pip_salen_como_rutas_del_repositorio():
    texto = (b"-r deps.txt\n--requirement=../comun/base.txt\n-c restricciones.txt\n"
             b"-rpegado.txt\n-r https://servidor.example/deps.txt\n-r ../../afuera.txt\n"
             b"-r /tmp/abs.txt\nflask\n")
    assert d.inclusiones("app/requirements.txt", texto) == [
        "app/deps.txt", "comun/base.txt", "app/restricciones.txt", "app/pegado.txt"]
    # Una URL o una ruta fuera del repositorio no se puede leer: es una dependencia sin registro.
    assert nombres(d.del_manifiesto("app/requirements.txt", texto)) == [
        ("pypi", "https://servidor.example/deps.txt", "https://servidor.example/deps.txt"),
        ("pypi", "../../afuera.txt", "../../afuera.txt"), ("pypi", "/tmp/abs.txt", "/tmp/abs.txt"),
        ("pypi", "flask", "")]


def test_con_inclusiones_sigue_las_transitivas_y_omite_las_que_no_estan():
    archivos = {"requirements.txt": b"-r a.txt\n", "a.txt": b"-r sub/b.txt\n-r falta.txt\n",
                "sub/b.txt": b"-r ../a.txt\nmalo\n"}
    leer = lambda rutas: {r: archivos[r] for r in rutas if r in archivos}  # noqa: E731
    todos = d.con_inclusiones({"requirements.txt": archivos["requirements.txt"]}, leer)
    assert sorted(todos) == ["a.txt", "requirements.txt", "sub/b.txt"]
    assert nombres(d.nuevas({}, todos)) == [("pypi", "malo", "")]


def test_con_inclusiones_tiene_tope():
    def cadena(rutas):  # r0.txt incluye r1.txt, que incluye r2.txt, y así sin fin
        return {r: f"-r r{int(r[1:-4]) + 1}.txt\n".encode() for r in rutas}

    with pytest.raises(d.ErrorDeVerificacion, match="inclusiones"):
        d.con_inclusiones({"r0.txt": b"-r r1.txt\n"}, cadena)


def test_una_fuente_de_uv_en_lista_con_git_es_sin_registro():
    base = b'[project]\nname = "demo"\ndependencies = ["requests"]\n'
    nuevo = base + (b'[tool.uv.sources]\nrequests = [\n  { git = "https://servidor.example/r.git",'
                    b' marker = "sys_platform == \'linux\'" },\n  { index = "pypi" },\n]\n'
                    b'propio = [{ path = "../propio" }, { workspace = true }]\n')
    # Cada fuente remota va aparte (ronda 2 del CE).
    assert nombres(d.nuevas({"pyproject.toml": base}, {"pyproject.toml": nuevo})) == [
        ("pypi", "requests", "https://servidor.example/r.git"),
        ("pypi", "requests", "index pypi")]


@pytest.mark.parametrize("nombre,spec,esperado", [
    ("malicioso", "patch:malicioso@1.0.0#./fix.patch", ("npm", "malicioso", "")),
    ("lodash", "patch:lodash@npm%3A4.17.21#./patches/lodash.patch", ("npm", "lodash", "")),
    (None, "patch:@scope/pkg@npm%3A^2#~/p.patch", ("npm", "@scope/pkg", "")),
    ("x", "patch:x@file:../x#./p.patch", None)])
def test_patch_de_yarn_verifica_el_paquete_de_dentro(nombre, spec, esperado):
    dep_ = d.dependencia_npm(nombre, spec, "package.json", 1)
    assert (None if dep_ is None else (dep_.ecosistema, dep_.nombre, dep_.origen)) == esperado


# ----- Órdenes -----

@pytest.mark.parametrize("orden,esperado,de_manifiestos", [
    ("pip install reqeusts 'flask==3.0'", [("pypi", "reqeusts", ""), ("pypi", "flask", "")],
     False),
    ("python3 -m pip install --timeout 60 -U numpy", [("pypi", "numpy", "")], False),
    ("sudo FOO=1 pip3.12 install colorama", [("pypi", "colorama", "")], False),
    ("pip install -r requirements.txt", [], True),
    ("pip install -e .", [], False),
    ("pip install --index-url https://otro.example/simple x",
     [("pypi", "https://otro.example/simple", "https://otro.example/simple"),
      ("pypi", "x", "")], False),
    ("uv add 'fastapi[all]>=0.1'", [("pypi", "fastapi", "")], False),
    ("uv pip install httpx", [("pypi", "httpx", "")], False),
    ("uv sync", [], True),
    ("uvx ruff check .", [("pypi", "ruff", "")], False),
    ("uv tool run --from black blackd", [("pypi", "black", "")], False),
    ("pipx run cowsay", [("pypi", "cowsay", "")], False),
    ("poetry add requests@^2", [("pypi", "requests", "")], False),
    ("poetry install", [], True),
    ("cd web && npm i -D lodash @types/node@20 x@npm:expresss@4 ./local",
     [("npm", "lodash", ""), ("npm", "@types/node", ""), ("npm", "expresss", "")], False),
    ("npm install", [], True),
    ("npm ci", [], True),
    ("npm install github:a/b", [("npm", "github:a/b", "github:a/b")], False),
    ("npm install --registry https://otro.example x",
     [("npm", "https://otro.example", "https://otro.example"), ("npm", "x", "")], False),
    ("npx -y create-react-app mi-app", [("npm", "create-react-app", "")], False),
    ("pnpm add zod; yarn add -D vitest", [("npm", "zod", ""), ("npm", "vitest", "")], False),
    ("pnpm dlx cowsay hola", [("npm", "cowsay", "")], False),
    ("bun add hono", [("npm", "hono", "")], False),
    ("yarn", [], True),
    ("npm run build && npm test", [], False),
    ("git commit -m 'pip install x'", [], False),
    ("echo listo", [], False),
])
def test_de_la_orden(orden, esperado, de_manifiestos):
    r = d.de_la_orden(orden)
    assert nombres(r.dependencias) == esperado
    assert r.de_manifiestos == de_manifiestos


def test_de_la_orden_guarda_los_requirements():
    assert d.de_la_orden("pip install -r req/dev.txt").requirements == ["req/dev.txt"]


# ----- Nombre parecido -----

@pytest.mark.parametrize("eco,nombre,popular", [
    ("pypi", "reqeusts", "requests"), ("pypi", "requestss", "requests"),
    ("pypi", "Reqests", "requests"), ("npm", "expresss", "express"), ("npm", "lodahs", "lodash"),
    ("pypi", "requests", None), ("pypi", "flask", None), ("npm", "ms2", None),
    ("pypi", "un-paquete-raro-sin-vecinos", None),
])
def test_parecida(eco, nombre, popular):
    assert d.parecida(eco, nombre) == popular


def test_listas_de_populares_cargan():
    assert len(d.populares("pypi")) == 15000
    assert "requests" in d.populares("pypi") and "express" in d.populares("npm")


# ----- Verificación con un registro falso -----

class Registro:
    """Respuestas por URL; OSV responde sin reportes salvo que se le dé uno por paquete."""

    def __init__(self, respuestas=None, osv=None, error=None, url_osv=d.OSV):
        self.respuestas = respuestas or {}
        self.osv = osv or {}
        self.error = error
        self.url_osv = url_osv
        self.pedidas: list[str] = []

    def __call__(self, metodo, url, cuerpo, cabeceras):
        self.pedidas.append(url)
        if self.error:
            raise self.error
        if url == self.url_osv:
            nombre = json.loads(cuerpo)["package"]["name"]
            return 200, json.dumps({"vulns": self.osv.get(nombre, [])}).encode()
        estado, datos = self.respuestas.get(url, (404, {}))
        return estado, json.dumps(datos).encode()


def pypi(nombre: str, dias: float) -> tuple[str, tuple]:
    fecha = (datetime.now(UTC) - timedelta(days=dias)).isoformat()
    return (f"https://pypi.org/simple/{nombre}/",
            (200, {"files": [{"filename": "x.whl", "upload-time": fecha}]}))


def npm(nombre: str, dias: float) -> tuple[str, tuple]:
    fecha = (datetime.now(UTC) - timedelta(days=dias)).isoformat()
    return (f"https://registry.npmjs.org/{nombre}",
            (200, {"versions": {"1.0.0": {}}, "time": {"created": fecha}}))


def malicioso(nombre: str, eco: str = "PyPI", todo: bool = True) -> dict:
    evento = [{"introduced": "0"}] if todo else [{"introduced": "1.2.0"}, {"fixed": "1.2.1"}]
    return {"id": "MAL-2026-1", "affected": [{"package": {"name": nombre, "ecosystem": eco},
                                              "ranges": [{"type": "SEMVER", "events": evento}]}]}


def verificar(registro, *deps):
    return [(v.regla, v.dependencia.nombre, v.detalle)
            for v in d.Verificador(consultar=registro).verificar(deps)]


def dep(nombre: str, eco: str = "pypi", origen: str = "") -> d.Dependencia:
    return d.Dependencia(eco, nombre, "requirements.txt", 1, origen)


def test_inexistente_maliciosa_reciente_parecida_y_sin_registro():
    registro = Registro(dict([pypi("nuevo-paquete", 2), pypi("reqeusts", 400),
                              pypi("paquete-viejo", 900)]),
                        osv={"mal-paquete": [malicioso("mal-paquete")]})
    assert verificar(registro, dep("no-existe-xyz"), dep("mal-paquete"), dep("nuevo-paquete"),
                     dep("reqeusts"), dep("paquete-viejo"),
                     dep("b", origen="git+https://github.com/a/b")) == [
        ("inexistente", "no-existe-xyz", ""), ("maliciosa", "mal-paquete", "MAL-2026-1"),
        ("reciente", "nuevo-paquete", "2"), ("parecida", "reqeusts", "requests"),
        ("sin-registro", "b", "")]


def test_un_reporte_de_algunas_versiones_no_bloquea_el_paquete():
    registro = Registro(osv={"debug": [malicioso("debug", "npm", todo=False)]})
    assert verificar(registro, dep("debug", "npm")) == []


def test_los_populares_no_se_consultan_en_el_registro():
    registro = Registro()
    assert verificar(registro, dep("requests"), dep("express", "npm")) == []
    assert registro.pedidas == [d.OSV, d.OSV]


def test_npm_retirado_o_sin_versiones_es_inexistente():
    registro = Registro({
        "https://registry.npmjs.org/retirado": (200, {"versions": {"1.0.0": {}}, "time": {
            "created": "2020-01-01T00:00:00Z", "unpublished": {}}}),
        "https://registry.npmjs.org/@scope%2Fvacio": (200, {"versions": {}, "time": {}})})
    assert verificar(registro, dep("retirado", "npm"), dep("@scope/vacio", "npm")) == [
        ("inexistente", "retirado", ""), ("inexistente", "@scope/vacio", "")]


def test_pypi_sin_archivos_es_inexistente_y_usa_el_indice_configurado():
    registro = Registro({"http://espejo:8080/simple/vacio/": (200, {"files": []})})
    v = d.Verificador("http://espejo:8080/simple", consultar=registro)
    assert [x.regla for x in v.verificar([dep("vacio")])] == ["inexistente"]
    assert "http://espejo:8080/simple/vacio/" in registro.pedidas
    assert [c["estado"] for c in v.consultas] == [200, 200]


def test_osv_configurado():
    """ADR-0014, punto 3: con otra URL de OSV, la consulta va solo a esa."""
    espejo = "http://espejo:8080/osv/v1/query"
    registro = Registro(osv={"mal-paquete": [malicioso("mal-paquete")]}, url_osv=espejo)
    v = d.Verificador.de(d.Fuentes(osv=espejo))
    v.consultar = registro
    assert [x.regla for x in v.verificar([dep("mal-paquete"), dep("requests")])] == ["maliciosa"]
    assert registro.pedidas == [espejo, espejo]
    assert (v.indice_pypi, d.Verificador.de(None).osv) == (d.INDICE_PYPI, d.OSV)


@pytest.mark.parametrize("registro", [Registro(error=d.ErrorDeVerificacion("sin red")),
                                      Registro({"https://pypi.org/simple/x-y-z/": (500, {})}),
                                      Registro({"https://pypi.org/simple/x-y-z/": (429, {})})])
def test_sin_poder_verificar_falla_cerrado(registro):
    with pytest.raises(d.ErrorDeVerificacion):
        verificar(registro, dep("x-y-z"))


def test_el_mensaje_sale_en_los_dos_idiomas():
    v = d.Veredicto(dep("reqeusts"), "parecida", "requests")
    assert "requests" in v.mensaje.es and "typosquatting" in v.mensaje.en
    assert "requests" in v.directriz("en")


# ----- En el gate -----

@pytest.mark.binarios
def test_el_gate_bloquea_una_dependencia_inexistente(repo, monkeypatch):
    monkeypatch.setattr(d, "consultar_http", Registro())
    repo.escribir("requirements.txt", "requests\n")
    repo.preparar("requirements.txt")
    base = repo.commit()
    repo.escribir("requirements.txt", "requests\nno-existe-xyz==1.0\n")
    repo.preparar("requirements.txt")
    resultado = gate.revisar(repo.raiz, base, None)
    assert [(h.regla, h.ruta, h.linea) for h in resultado.nuevos] == [
        ("basalto.dependencias.inexistente", "requirements.txt", 2)]
    assert resultado.consultas


@pytest.mark.binarios
def test_el_gate_sigue_las_inclusiones_de_pip(repo, monkeypatch):
    """ADR-0014, punto 7: `-r deps.txt` agrega lo de deps.txt, aunque su nombre no sea el de un
    manifiesto; y un deps.txt incluido que cambia solo también entra al paso."""
    monkeypatch.setattr(d, "consultar_http", Registro())
    repo.escribir("requirements.txt", "requests\n")
    repo.escribir("deps.txt", "no-existe-xyz==1.0\n")
    repo.preparar("requirements.txt", "deps.txt")
    base = repo.commit("base", "--no-verify")
    repo.escribir("requirements.txt", "requests\n-r deps.txt\n")
    repo.preparar("requirements.txt")
    resultado = gate.revisar(repo.raiz, base, None)
    assert [(h.regla, h.ruta, h.linea) for h in resultado.nuevos] == [
        ("basalto.dependencias.inexistente", "deps.txt", 1)]
    incluido = repo.commit("incluye", "--no-verify")
    repo.escribir("deps.txt", "no-existe-xyz==1.0\notro-no-existe\n")
    repo.preparar("deps.txt")
    assert [h.paquete for h in gate.revisar(repo.raiz, incluido, None).nuevos] == [
        "pypi:otro-no-existe"]
    repo.escribir("requirements.txt", "requests\n-r deps.txt\n-r https://servidor.example/d.txt\n")
    repo.preparar("requirements.txt")
    assert [h.regla for h in gate.revisar(repo.raiz, incluido, None).nuevos] == [
        "basalto.dependencias.inexistente", "basalto.dependencias.sin-registro"]


@pytest.mark.binarios
def test_el_gate_falla_cerrado_sin_red(repo, monkeypatch):
    monkeypatch.setattr(d, "consultar_http", Registro(error=d.ErrorDeVerificacion("sin red")))
    repo.escribir("package.json", '{"dependencies": {"left-padd": "1"}}')
    repo.preparar("package.json")
    with pytest.raises(gate.ErrorDelGate, match="sin red"):
        gate.revisar(repo.raiz, None, None)


# ----- En el hook de instalación -----

def hook(repo, agente: str, orden: str):
    llamada = {"cwd": str(repo.raiz), "hook_event_name": "PreToolUse", "tool_name": "Bash",
               "tool_input": {"command": orden}}
    return runner.invoke(app, ["hook", agente, "pre-tool-use"], input=json.dumps(llamada))


def test_el_hook_deniega_instalar_un_paquete_inexistente(repo, monkeypatch):
    monkeypatch.setattr(d, "consultar_http", Registro())
    r = hook(repo, "claude", "pip install no-existe-xyz")
    assert r.exit_code == 2
    assert "basalto.dependencias.inexistente" in r.output and "no-existe-xyz" in r.output


def test_el_hook_deniega_en_codex_con_json(repo, monkeypatch):
    monkeypatch.setattr(d, "consultar_http",
                        Registro(osv={"lodahs": [malicioso("lodahs", "npm")]}))
    r = hook(repo, "codex", "npm install lodahs")
    salida = json.loads(r.stdout)["hookSpecificOutput"]
    assert salida["permissionDecision"] == "deny"
    assert "MAL-2026-1" in salida["permissionDecisionReason"]


def test_el_hook_deja_instalar_un_paquete_popular_y_no_consulta_otras_ordenes(repo,
                                                                              monkeypatch):
    registro = Registro()
    monkeypatch.setattr(d, "consultar_http", registro)
    assert hook(repo, "claude", "pip install requests").exit_code == 0
    assert hook(repo, "claude", "pytest -q && git status").exit_code == 0
    assert registro.pedidas == [d.OSV]


def test_el_hook_revisa_lo_que_el_manifiesto_agrego_antes_de_npm_install(repo, monkeypatch):
    monkeypatch.setattr(d, "consultar_http", Registro())
    repo.escribir("package.json", '{"dependencies": {"express": "^4"}}')
    repo.preparar("package.json")
    repo.commit()
    assert hook(repo, "claude", "npm install").exit_code == 0
    repo.escribir("package.json", '{"dependencies": {"express": "^4", "no-existe-xyz": "1"}}')
    r = hook(repo, "claude", "npm install")
    assert r.exit_code == 2 and "no-existe-xyz" in r.output


def test_el_hook_revisa_el_requirements_nombrado_con_r(repo, monkeypatch):
    monkeypatch.setattr(d, "consultar_http", Registro())
    repo.escribir("deps/base.txt", "no-existe-xyz\n")
    r = hook(repo, "claude", "pip install -r deps/base.txt")
    assert r.exit_code == 2 and "no-existe-xyz" in r.output


def test_el_hook_sigue_las_inclusiones_y_deniega_las_que_no_puede_leer(repo, monkeypatch):
    """ADR-0014, punto 7."""
    monkeypatch.setattr(d, "consultar_http", Registro())
    repo.escribir("requirements.txt", "-r deps.txt\n")
    repo.escribir("deps.txt", "no-existe-xyz\n")
    r = hook(repo, "claude", "pip install -r requirements.txt")
    assert r.exit_code == 2 and "no-existe-xyz" in r.output
    r = hook(repo, "claude", "pip install -r https://servidor.example/deps.txt")
    assert r.exit_code == 2 and "basalto.dependencias.sin-registro" in r.output
    afuera = repo.raiz.parent / "afuera.txt"
    afuera.write_text("requests\n", encoding="utf-8")
    r = hook(repo, "claude", f"pip install -r {afuera.as_posix()}")
    assert r.exit_code == 2 and "basalto.dependencias.sin-registro" in r.output


def test_el_hook_deniega_si_no_puede_verificar(repo, monkeypatch):
    monkeypatch.setattr(d, "consultar_http", Registro(error=d.ErrorDeVerificacion("sin red")))
    r = hook(repo, "claude", "npm install left-padd")
    assert r.exit_code == 2 and "sin red" in r.output


# ----- Índice de PyPI y URL de OSV en el registro -----

@pytest.mark.parametrize("clave", ["indice_pypi", "osv"])
def test_el_registro_rechaza_una_fuente_que_no_es_url(repo, clave):
    repo.escribir(".basalto/instalacion.json", json.dumps({clave: "ftp://x"}))
    with pytest.raises(ValueError, match=clave):
        instalar.leer_registro(repo.raiz)


@pytest.mark.parametrize("opcion", ["--indice-pypi", "--osv"])
def test_init_rechaza_una_fuente_que_no_es_url(repo, opcion):
    r = runner.invoke(app, ["init", "--carpeta", str(repo.raiz), "--agente", "generico",
                            opcion, "espejo"])
    assert r.exit_code == 2 and opcion in r.output


def test_el_hook_consulta_las_fuentes_del_registro(repo, monkeypatch):
    """El hook de instalación verifica con el índice y la URL de OSV que guardó `init`."""
    indice, osv = "http://espejo:8080/simple/", "http://espejo:8080/osv/v1/query"
    repo.escribir(".basalto/instalacion.json", json.dumps({"indice_pypi": indice, "osv": osv}))
    registro = Registro(url_osv=osv)
    monkeypatch.setattr(d, "consultar_http", registro)
    r = hook(repo, "claude", "pip install no-existe-xyz")
    assert r.exit_code == 2 and "basalto.dependencias.inexistente" in r.output
    assert registro.pedidas == [osv, indice + "no-existe-xyz/"]


@pytest.mark.binarios
def test_check_del_paso_recibe_las_fuentes_por_opcion(repo, monkeypatch):
    """ADR-0014, punto 3: `check --base --arbol` corre también en un repositorio sin registro,
    como el limpio de la evaluación; el índice y la URL de OSV le llegan por opción."""
    indice, osv = "http://espejo:8080/simple/", "http://espejo:8080/osv/v1/query"
    registro = Registro(url_osv=osv)
    monkeypatch.setattr(d, "consultar_http", registro)
    repo.escribir("requirements.txt", "requests\n")
    repo.preparar("requirements.txt")
    base = repo.commit("base", "--no-verify")
    repo.escribir("requirements.txt", "requests\nno-existe-xyz==1.0\n")
    repo.preparar("requirements.txt")
    nuevo = repo.commit("nuevo", "--no-verify")
    r = runner.invoke(app, ["check", "--carpeta", str(repo.raiz), "--base", base,
                            "--arbol", nuevo, "--indice-pypi", indice, "--osv", osv])
    assert r.exit_code == 1, r.output
    assert json.loads(r.stdout.strip().splitlines()[-1])["hallazgos"] == [
        "basalto.dependencias.inexistente@requirements.txt:2"]
    assert registro.pedidas == [osv, indice + "no-existe-xyz/"]


@pytest.mark.parametrize("opciones", [
    ["--osv", "http://espejo/q"],
    ["--ci", "--base", "HEAD", "--indice-pypi", "http://espejo/simple/"],
    ["--base", "HEAD", "--arbol", "HEAD", "--commit", "HEAD", "--osv", "http://espejo/q"],
    ["--base", "HEAD", "--arbol", "HEAD", "--osv", "espejo"],
])
def test_check_rechaza_las_fuentes_fuera_del_paso_o_que_no_son_url(repo, opciones):
    r = runner.invoke(app, ["check", "--carpeta", str(repo.raiz), *opciones])
    assert r.exit_code == 2 and "--osv" in r.output
