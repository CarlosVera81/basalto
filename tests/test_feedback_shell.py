"""Aviso temprano tras las órdenes de shell (ADR-0033): el PreToolUse guarda una instantánea de
los archivos sin commitear y el PostToolUse revisa los que la orden cambió."""

import json
import os
import shutil
import threading
import time

import pytest
from typer.testing import CliRunner

from basalto import agentes, estado, gate, instantanea
from basalto import git as g
from basalto.cli import app

from .test_feedback import contexto
from .test_gate import SEGURO, VULNERABLE

runner = CliRunner()
ORDEN = "python generar.py"  # el texto de la orden no se lee: importa lo que cambia en el disco


def llamar(repo, evento: str, agente: str = "claude", *, orden: str = ORDEN, herramienta="Bash",
           ident: str | None = None, falla: bool = False):
    llamada = {"cwd": str(repo.raiz), "tool_name": herramienta, "tool_input": {"command": orden}}
    if ident is not None:
        llamada["tool_use_id"] = ident
    if falla and evento == "post-tool-use":
        llamada |= {"hook_event_name": "PostToolUseFailure", "error": "Exit code 144"}
    return runner.invoke(app, ["hook", agente, evento], input=json.dumps(llamada))


def instantaneas(repo) -> list[str]:
    """Las instantáneas que quedan guardadas, sin usar."""
    carpeta = repo.raiz / ".git" / "basalto" / estado.ANTES_DE_LA_SHELL
    return sorted(p.name for p in carpeta.iterdir()) if carpeta.is_dir() else []


def correr(repo, cambios=lambda: None, agente: str = "claude", **mas):
    """Una orden de shell del agente: el PreToolUse, lo que la orden hace en el disco y el
    PostToolUse. Devuelve el resultado del PostToolUse."""
    antes = llamar(repo, "pre-tool-use", agente, **mas)
    assert antes.exit_code == 0 and antes.stdout == "", antes.output
    cambios()
    return llamar(repo, "post-tool-use", agente, **mas)


def eventos(repo, tipo: str = "feedback") -> list[dict]:
    archivo = repo.raiz / ".git" / "basalto" / "eventos.jsonl"
    if not archivo.is_file():
        return []
    lineas = archivo.read_text(encoding="utf-8").splitlines()
    return [e for e in map(json.loads, lineas) if e["evento"] == tipo]


def calla(r) -> bool:
    return r.exit_code == 0 and r.stdout == ""


@pytest.fixture
def con_base(repo):
    """Un repositorio con un commit, para que haya un HEAD con el que comparar."""
    repo.escribir("README.md", "# proyecto\n")
    repo.preparar("README.md")
    repo.commit("inicial")
    return repo


# ----- Qué lista git -----

def test_sin_commitear_separa_archivos_y_carpetas_sin_versionar(con_base):
    repo = con_base
    repo.escribir("README.md", "# cambiado\n")
    repo.escribir("nuevo.py", "x = 1\n")
    repo.escribir("preparado.py", "x = 2\n")
    repo.preparar("preparado.py")
    repo.escribir("code/app.py", "x = 3\n")
    repo.escribir("code/lib/util.py", "x = 4\n")
    repo.escribir(".gitignore", "*.log\n")
    repo.escribir("salida.log", "ruido\n")
    archivos, carpetas = g.sin_commitear(repo.raiz)
    assert sorted(archivos) == [".gitignore", "README.md", "nuevo.py", "preparado.py"]
    assert carpetas == ["code/"]
    assert sorted(g.sin_versionar(repo.raiz)) == [
        ".gitignore", "code/app.py", "code/lib/util.py", "nuevo.py"]


def test_la_instantanea_firma_lo_que_hay_y_deja_fuera_lo_borrado(con_base):
    repo = con_base
    repo.escribir("code/app.py", "x = 1\n")
    (repo.raiz / "README.md").unlink()
    firmas, sin_detallar = instantanea.tomar(repo.raiz)
    assert list(firmas) == ["code/app.py"] and sin_detallar == {}
    antes = dict(firmas)
    repo.escribir("code/app.py", "x = 2\n")
    repo.escribir("code/otro.py", "y = 1\n")
    ahora, _ = instantanea.tomar(repo.raiz)
    assert instantanea.cambiados(antes, ahora) == ["code/app.py", "code/otro.py"]
    assert instantanea.cambiados(ahora, ahora) == []


def test_un_archivo_grande_se_firma_sin_leerlo(con_base, monkeypatch):
    repo = con_base
    monkeypatch.setattr(instantanea, "TOPE_FIRMA", 4)
    archivo = repo.escribir("datos.bin", "0123456789")
    [firma] = instantanea.tomar(repo.raiz)[0].values()
    assert firma.startswith("grande:10:")
    datos = archivo.stat()
    os.utime(archivo, ns=(datos.st_atime_ns, datos.st_mtime_ns + 10**9))
    assert instantanea.tomar(repo.raiz)[0]["datos.bin"] != firma


def test_una_carpeta_sin_versionar_con_demasiados_archivos_no_se_detalla(con_base, monkeypatch):
    repo = con_base
    monkeypatch.setattr(instantanea, "TOPE_CARPETA", 2)
    for i in range(3):
        repo.escribir(f"node_modules/paquete/{i}.js", "x\n")
    repo.escribir("code/app.py", "x = 1\n")
    firmas, sin_detallar = instantanea.tomar(repo.raiz)
    assert list(firmas) == ["code/app.py"] and list(sin_detallar) == ["node_modules/"]
    # La firma de la carpeta cambia si se le agrega un archivo, no si cambia el contenido de uno.
    repo.escribir("node_modules/paquete/0.js", "y\n")
    assert instantanea.tomar(repo.raiz)[1] == sin_detallar
    repo.escribir("node_modules/otro/3.js", "x\n")
    assert instantanea.tomar(repo.raiz)[1] != sin_detallar


def test_la_instantanea_tiene_un_plazo(con_base, monkeypatch):
    """El PreToolUse de Claude Code vence a los 30 s y bloquea la llamada: firmar muchos archivos
    en un disco lento no puede pasar de ahí."""
    repo = con_base
    for i in range(3):
        repo.escribir(f"suelto{i}.py", "x = 1\n")
    with pytest.raises(instantanea.Omitida, match="tardó más de"):
        instantanea.tomar(repo.raiz, plazo=0)
    reloj = iter(range(0, 1000, 4))  # cada mirada al reloj avanza 4 s
    monkeypatch.setattr(instantanea.time, "monotonic", lambda: next(reloj))
    with pytest.raises(instantanea.Omitida, match="tardó más de 10 s"):
        instantanea.tomar(repo.raiz)


def test_una_ruta_que_no_es_utf8_conserva_sus_bytes(con_base, monkeypatch):
    repo = con_base

    class Salida:
        returncode = 0
        stdout = b"?? malo\xff.py\0"
        stderr = b""

    with monkeypatch.context() as m:
        m.setattr(g.subprocess, "run", lambda *_a, **_k: Salida())
        [ruta], _ = g.sin_commitear(repo.raiz)
    assert ruta.encode("utf-8", "surrogateescape") == b"malo\xff.py"
    estado.guardar_instantanea(repo.raiz, "x", {"archivos": {ruta: "firma"}})
    assert estado.sacar_instantanea(repo.raiz, "x") == {"archivos": {ruta: "firma"}}


# ----- El aviso -----

@pytest.mark.binarios
def test_avisa_lo_que_la_orden_escribio(con_base):
    repo = con_base
    texto = contexto(correr(repo, lambda: repo.escribir("code/app.py", VULNERABLE)))
    assert "basalto.python.sql-armado" in texto and "code/app.py" in texto
    [evento] = eventos(repo)
    assert evento["origen"] == "shell" and evento["archivos"] == ["code/app.py"]
    assert (evento["cambiados"], evento["fuera_de_tope"], evento["carpetas_sin_detallar"]) == \
        (1, 0, 0)
    assert evento["hallazgos"] == ["basalto.python.sql-armado@code/app.py:5"]
    assert [h["regla"] for h in estado.bloqueados(repo.raiz)] == ["basalto.python.sql-armado"]


@pytest.mark.binarios
def test_avisa_el_cambio_a_un_archivo_versionado_y_en_powershell(con_base):
    repo = con_base
    repo.escribir("app.py", SEGURO)
    repo.preparar("app.py")
    repo.commit("app")
    r = correr(repo, lambda: repo.escribir("app.py", VULNERABLE), herramienta="PowerShell")
    assert "basalto.python.sql-armado" in contexto(r)


@pytest.mark.binarios
def test_avisa_tambien_si_la_orden_termino_con_error(con_base):
    """ADR-0033, punto 7: Claude Code llama por PostToolUseFailure cuando la orden sale con un
    código distinto de cero, y la respuesta tiene que nombrar ese evento."""
    repo = con_base
    r = correr(repo, lambda: repo.escribir("app.py", VULNERABLE), falla=True)
    assert r.exit_code == 0, r.output
    respuesta = json.loads(r.stdout)["hookSpecificOutput"]
    assert respuesta["hookEventName"] == "PostToolUseFailure"
    assert "app.py" in respuesta["additionalContext"]
    [evento] = eventos(repo)
    assert (evento["origen"], evento["tras_falla"], evento["archivos"]) == (
        "shell", True, ["app.py"])
    # Sin la falla, el evento no lleva la marca.
    assert json.loads(correr(repo, lambda: repo.escribir("otro.py", VULNERABLE)).stdout)[
        "hookSpecificOutput"]["hookEventName"] == "PostToolUse"
    assert "tras_falla" not in eventos(repo)[-1]


def test_en_codex_tambien_avisa(con_base):
    repo = con_base
    r = correr(repo, lambda: repo.escribir("app.py", VULNERABLE), agente="codex")
    assert "basalto.python.sql-armado" in contexto(r)


def test_una_orden_que_no_cambia_nada_no_revisa_ni_deja_evento(con_base, monkeypatch):
    repo = con_base
    monkeypatch.setattr(gate, "revisar_en_disco", lambda *_a, **_k: pytest.fail("no debía"))
    repo.escribir("pendiente.py", VULNERABLE)  # ya estaba sin commitear antes de la orden
    assert calla(correr(repo))
    assert eventos(repo) == []


def test_revisa_solo_lo_que_la_orden_toco(con_base, monkeypatch):
    repo = con_base
    vistos = []

    def revisar(_repo, rutas, _fuentes=None):
        vistos.append(rutas)
        return gate.Feedback([], [], [])

    monkeypatch.setattr(gate, "revisar_en_disco", revisar)
    repo.escribir("pendiente.py", VULNERABLE)
    repo.escribir("otro.py", "x = 1\n")

    def cambios():
        repo.escribir("otro.py", "x = 2\n")
        repo.escribir("nuevo/app.py", "y = 1\n")

    assert calla(correr(repo, cambios))
    assert vistos == [["nuevo/app.py", "otro.py"]]
    # La segunda orden no repite lo de la primera.
    assert calla(correr(repo))
    assert len(vistos) == 1


def test_lo_que_git_ignora_y_lo_borrado_no_se_revisan(con_base, monkeypatch):
    repo = con_base
    monkeypatch.setattr(gate, "revisar_en_disco", lambda *_a, **_k: pytest.fail("no debía"))
    repo.escribir(".gitignore", "*.sqlite3\n__pycache__/\n")
    repo.preparar(".gitignore")
    repo.commit("ignora")

    def cambios():
        repo.escribir("db.sqlite3", "datos\n")
        repo.escribir("__pycache__/app.pyc", "x\n")
        (repo.raiz / "README.md").unlink()

    assert calla(correr(repo, cambios))


def test_tras_un_commit_no_queda_nada_que_revisar(con_base, monkeypatch):
    repo = con_base
    monkeypatch.setattr(gate, "revisar_en_disco", lambda *_a, **_k: pytest.fail("no debía"))
    repo.escribir("app.py", VULNERABLE)

    def cambios():
        repo.preparar("app.py")
        repo.commit("app", "--no-verify")

    assert calla(correr(repo, cambios))


# ----- Los topes -----

def test_sobre_el_tope_de_archivos_la_orden_queda_sin_aviso(con_base, monkeypatch):
    repo = con_base
    monkeypatch.setattr(gate, "revisar_en_disco", lambda *_a, **_k: pytest.fail("no debía"))
    monkeypatch.setattr(instantanea, "TOPE_ARCHIVOS", 2)
    for i in range(3):
        repo.escribir(f"suelto{i}.py", "x = 1\n")
    assert calla(correr(repo, lambda: repo.escribir("app.py", VULNERABLE)))
    [evento] = eventos(repo)
    assert evento["origen"] == "shell" and "más de 2" in evento["omitido"]
    assert evento["archivos"] == []


def test_si_la_orden_pasa_el_tope_despues_tambien_queda_sin_aviso(con_base, monkeypatch):
    repo = con_base
    monkeypatch.setattr(gate, "revisar_en_disco", lambda *_a, **_k: pytest.fail("no debía"))
    monkeypatch.setattr(instantanea, "TOPE_ARCHIVOS", 2)

    def cambios():
        for i in range(3):
            repo.escribir(f"suelto{i}.py", "x = 1\n")

    assert calla(correr(repo, cambios))
    assert "más de 2" in eventos(repo)[0]["omitido"]


def test_se_revisan_hasta_el_tope_y_el_evento_dice_cuantos_quedaron_fuera(con_base, monkeypatch):
    repo = con_base
    vistos = []

    def revisar(_repo, rutas, _fuentes=None):
        vistos.append(rutas)
        return gate.Feedback([], [], [])

    monkeypatch.setattr(gate, "revisar_en_disco", revisar)
    monkeypatch.setattr(instantanea, "TOPE_REVISION", 2)

    def cambios():
        for nombre in ("c.py", "a.py", "b.py"):
            repo.escribir(nombre, "x = 1\n")

    assert calla(correr(repo, cambios))
    assert vistos == [["a.py", "b.py"]]
    [evento] = eventos(repo)
    assert (evento["cambiados"], evento["fuera_de_tope"]) == (3, 1)


def test_una_carpeta_sobre_el_tope_queda_en_el_log_aunque_no_se_revise(con_base, monkeypatch):
    repo = con_base
    monkeypatch.setattr(gate, "revisar_en_disco", lambda *_a, **_k: pytest.fail("no debía"))
    monkeypatch.setattr(instantanea, "TOPE_CARPETA", 2)

    def generar():
        for i in range(3):
            repo.escribir(f"gen/{i}.py", VULNERABLE)

    assert calla(correr(repo, generar))
    [evento] = eventos(repo)
    assert evento["archivos"] == [] and evento["cambiados"] == 0
    assert (evento["carpetas_sin_detallar"], evento["carpetas_cambiadas"]) == (1, ["gen/"])
    # Mientras la carpeta no cambie de archivos, las órdenes siguientes no dejan evento.
    assert calla(correr(repo))
    assert len(eventos(repo)) == 1
    assert calla(correr(repo, lambda: repo.escribir("gen/3.py", VULNERABLE)))
    assert [e["carpetas_cambiadas"] for e in eventos(repo)] == [["gen/"], ["gen/"]]
    # Y si la orden la borra entera, también queda.
    assert calla(correr(repo, lambda: shutil.rmtree(repo.raiz / "gen")))
    assert [e["carpetas_cambiadas"] for e in eventos(repo)] == [["gen/"]] * 3
    assert eventos(repo)[-1]["carpetas_sin_detallar"] == 0


def test_el_tope_de_tiempo_deja_la_orden_sin_aviso_y_no_la_deniega(con_base, monkeypatch):
    repo = con_base
    monkeypatch.setattr(gate, "revisar_en_disco", lambda *_a, **_k: pytest.fail("no debía"))
    monkeypatch.setattr(instantanea, "PLAZO", 0)
    assert calla(correr(repo, lambda: repo.escribir("app.py", VULNERABLE)))
    [evento] = eventos(repo)
    assert "tardó más de" in evento["omitido"]


def test_una_instantanea_que_no_vuelve_no_retiene_al_hook(con_base, monkeypatch):
    """El plazo de `tomar` se mira entre archivos; si una lectura se queda pegada, el hook deja de
    esperarla a los PLAZO_DEL_HOOK segundos y la orden corre sin instantánea."""
    repo = con_base
    monkeypatch.setattr(gate, "revisar_en_disco", lambda *_a, **_k: pytest.fail("no debía"))
    soltar = threading.Event()

    def pegada(_repo):
        soltar.wait(30)
        raise RuntimeError("soltada por el test")

    monkeypatch.setattr(instantanea, "tomar", pegada)
    monkeypatch.setattr(instantanea, "PLAZO_DEL_HOOK", 0.2)
    antes = time.monotonic()
    try:
        assert calla(llamar(repo, "pre-tool-use"))
        assert time.monotonic() - antes < 10
        assert instantaneas(repo) == []
        repo.escribir("app.py", VULNERABLE)
        assert calla(llamar(repo, "post-tool-use"))
        [evento] = eventos(repo)
        assert evento["omitido"] == "sin instantánea previa de la orden"
    finally:
        soltar.set()
        for hilo in threading.enumerate():
            if hilo is not threading.current_thread() and hilo.daemon:
                hilo.join(10)


# ----- Una instantánea por llamada -----

def test_dos_ordenes_a_la_vez_no_se_quitan_la_instantanea(con_base, monkeypatch):
    repo = con_base
    vistos = []

    def revisar(_repo, rutas, _fuentes=None):
        vistos.append(rutas)
        return gate.Feedback([], [], [])

    monkeypatch.setattr(gate, "revisar_en_disco", revisar)
    assert calla(llamar(repo, "pre-tool-use", ident="a"))
    repo.escribir("de_a.py", "x = 1\n")
    assert calla(llamar(repo, "pre-tool-use", ident="b"))
    repo.escribir("de_b.py", "x = 2\n")
    assert len(instantaneas(repo)) == 2
    assert calla(llamar(repo, "post-tool-use", ident="a"))
    assert calla(llamar(repo, "post-tool-use", ident="b"))
    # Cada una se compara con lo que había antes de ella.
    assert vistos == [["de_a.py", "de_b.py"], ["de_b.py"]]
    assert [e["instantanea_por"] for e in eventos(repo)] == ["llamada", "llamada"]
    assert instantaneas(repo) == []


def test_sin_id_de_llamada_se_empareja_por_sesion_o_por_arbol(con_base, monkeypatch):
    repo = con_base
    monkeypatch.setattr(gate, "revisar_en_disco", lambda *_a, **_k: gate.Feedback([], [], []))
    assert calla(correr(repo, lambda: repo.escribir("a.py", "x = 1\n")))
    sesion = {"cwd": str(repo.raiz), "tool_name": "Bash", "tool_input": {"command": ORDEN},
              "session_id": "s1"}
    assert calla(runner.invoke(app, ["hook", "claude", "pre-tool-use"], input=json.dumps(sesion)))
    repo.escribir("b.py", "x = 1\n")
    assert calla(runner.invoke(app, ["hook", "claude", "post-tool-use"], input=json.dumps(sesion)))
    assert [e["instantanea_por"] for e in eventos(repo)] == ["repositorio", "sesion"]


def test_una_instantanea_vieja_se_borra(con_base):
    repo = con_base
    estado.guardar_instantanea(repo.raiz, "vieja", {"archivos": {}})
    [nombre] = instantaneas(repo)
    archivo = repo.raiz / ".git" / "basalto" / estado.ANTES_DE_LA_SHELL / nombre
    viejo = archivo.stat().st_mtime - estado.VIDA_DE_LA_INSTANTANEA - 60
    os.utime(archivo, (viejo, viejo))
    estado.guardar_instantanea(repo.raiz, "nueva", {"archivos": {}})
    assert len(instantaneas(repo)) == 1 and instantaneas(repo) != [nombre]


def test_guardar_dos_veces_la_misma_llamada_deja_la_ultima(con_base):
    """Cada guardado va a un archivo propio: el que limpia o el que lee no puede llevarse uno que
    otro proceso acaba de dejar en el mismo nombre."""
    repo = con_base
    estado.guardar_instantanea(repo.raiz, "x", {"archivos": {"a": "1"}})
    estado.guardar_instantanea(repo.raiz, "x", {"archivos": {"a": "2"}})
    assert len(instantaneas(repo)) == 2
    assert estado.sacar_instantanea(repo.raiz, "x") == {"archivos": {"a": "2"}}
    assert instantaneas(repo) == []
    assert estado.sacar_instantanea(repo.raiz, "x") is None


# ----- Nunca deniega ni falla -----

def test_sin_instantanea_previa_no_revisa_y_lo_anota(con_base, monkeypatch):
    repo = con_base
    monkeypatch.setattr(gate, "revisar_en_disco", lambda *_a, **_k: pytest.fail("no debía"))
    repo.escribir("app.py", VULNERABLE)
    assert calla(llamar(repo, "post-tool-use"))
    [evento] = eventos(repo)
    assert evento["omitido"] == "sin instantánea previa de la orden"


def test_la_instantanea_se_usa_una_sola_vez(con_base, monkeypatch):
    repo = con_base
    monkeypatch.setattr(gate, "revisar_en_disco", lambda *_a, **_k: gate.Feedback([], [], []))
    assert calla(correr(repo, lambda: repo.escribir("app.py", "x = 1\n")))
    assert instantaneas(repo) == []
    assert calla(llamar(repo, "post-tool-use"))
    assert [e.get("omitido") for e in eventos(repo)] == [
        None, "sin instantánea previa de la orden"]


@pytest.mark.parametrize("agente", ["claude", "codex"])
def test_un_error_al_tomar_la_instantanea_no_deniega_la_orden(con_base, monkeypatch, agente):
    repo = con_base
    assert calla(correr(repo, agente=agente))  # deja una instantánea consumida; ahora, el error

    def revienta(_repo):
        raise RuntimeError("git no responde")

    estado.guardar_instantanea(repo.raiz, "", {"archivos": {}})  # una anterior, que no debe quedar
    monkeypatch.setattr(instantanea, "tomar", revienta)
    r = llamar(repo, "pre-tool-use", agente)
    assert calla(r), r.output
    assert instantaneas(repo) == []
    [error] = eventos(repo, "feedback-error")
    assert "instantánea" in error["detalle"] and "git no responde" in error["detalle"]


def test_una_orden_denegada_no_deja_instantanea(con_base):
    repo = con_base
    r = llamar(repo, "pre-tool-use", orden="git commit --no-verify -m atajo")
    assert r.exit_code == 2
    assert instantaneas(repo) == []


def test_una_edicion_no_toma_instantanea_y_su_evento_dice_el_origen(con_base, monkeypatch):
    repo = con_base
    monkeypatch.setattr(gate, "revisar_en_disco", lambda *_a, **_k: gate.Feedback([], [], []))
    archivo = repo.escribir("app.py", "x = 1\n")
    llamada = {"cwd": str(repo.raiz), "tool_name": "Write",
               "tool_input": {"file_path": str(archivo), "content": "x = 1\n"}}
    for evento in ("pre-tool-use", "post-tool-use"):
        r = runner.invoke(app, ["hook", "claude", evento], input=json.dumps(llamada))
        assert calla(r), r.output
        assert instantaneas(repo) == []
    [evento] = eventos(repo)
    assert evento["origen"] == "edicion" and "cambiados" not in evento


def test_fuera_de_un_repositorio_no_hace_nada(tmp_path):
    llamada = {"cwd": str(tmp_path), "tool_name": "Bash", "tool_input": {"command": ORDEN}}
    for evento in ("pre-tool-use", "post-tool-use"):
        r = runner.invoke(app, ["hook", "claude", evento], input=json.dumps(llamada))
        assert calla(r), r.output


def test_los_hooks_posteriores_siguen_a_la_shell():
    assert "Bash" in agentes.HOOK_CLAUDE_POST["matcher"].split("|")
    assert "PowerShell" in agentes.HOOK_CLAUDE_POST["matcher"].split("|")
    assert agentes.HOOK_CODEX_POST["matcher"] == "^(Bash|apply_patch)$"
    assert "onFailure" not in agentes.HOOK_CLAUDE_POST["hooks"][0]
    # Tras una orden que falla, Claude Code llama por otro evento: solo la shell, mismo comando.
    assert agentes.HOOK_CLAUDE_FALLA["matcher"] == "Bash|PowerShell"
    assert agentes.HOOK_CLAUDE_FALLA["hooks"] == agentes.HOOK_CLAUDE_POST["hooks"]
    assert ("PostToolUseFailure", agentes.HOOK_CLAUDE_FALLA) in agentes._HOOKS["claude"]
