"""Reglas del proyecto (ADR-0020): las propone el agente con sus casos, basalto las prueba y el
humano las aprueba antes de que entren al gate."""

import datetime as dt
import json
import re
import subprocess

import pytest
from typer.testing import CliRunner

from basalto import agentes, cli, estado, evasion, gate, reglas_proyecto
from basalto.reglas_proyecto import ReglaInvalida

from .test_check_paso import check_paso
from .test_hooks_git import commit, eventos, init

runner = CliRunner()


def _de_la_skill(idioma: str) -> str:
    """El ejemplo de la skill basalto-rule: tiene que ser una propuesta que pasa la prueba."""
    texto = agentes.archivos_de_skill("basalto-rule", "claude", idioma)["SKILL.md"]
    bloque = re.search(r"```yaml\n(.*?)```", texto, re.DOTALL).group(1)
    sangria = min(len(x) - len(x.lstrip()) for x in bloque.splitlines() if x.strip())
    return "".join(x[sangria:] if x.strip() else "\n" for x in bloque.splitlines(keepends=True))


PROPUESTA = _de_la_skill("es")
VULNERABLE = ('import paramiko\n\n\ndef conectar(host):\n'
              '    cliente = paramiko.SSHClient()\n'
              '    cliente.set_missing_host_key_policy(paramiko.AutoAddPolicy())\n'
              '    return cliente\n')
NOMBRE = "ssh-servidor-sin-verificar"
ID = f"proyecto.{NOMBRE}"
APROBACION = reglas_proyecto.Aprobacion("Ana <ana@example.com>",
                                        "Desplegamos por SSH con paramiko.",
                                        dt.date(2026, 11, 6))


def propuesta(**cambios) -> str:
    """La propuesta de la skill, con `cambios` aplicados como texto (viejo → nuevo)."""
    texto = PROPUESTA
    for viejo, nuevo in cambios.values():
        assert viejo in texto, viejo
        texto = texto.replace(viejo, nuevo)
    return texto


def cargar(texto: str, aprobada: bool = False) -> reglas_proyecto.ReglaDelProyecto:
    return reglas_proyecto.cargar(texto.encode("utf-8"), aprobada=aprobada)


def errores(texto: str, aprobada: bool = False) -> str:
    with pytest.raises(ReglaInvalida) as e:
        cargar(texto, aprobada)
    return "\n".join(e.value.errores)


def aprobado(texto: str = PROPUESTA) -> str:
    regla = cargar(texto)
    return reglas_proyecto.aprobada(texto.encode("utf-8"), regla, APROBACION)


# ----- El formato -----

@pytest.mark.parametrize("idioma", ["es", "en"])
def test_el_ejemplo_de_la_skill_es_una_propuesta_valida(idioma):
    regla = cargar(_de_la_skill(idioma))
    assert regla.id == ID and regla.nombre == NOMBRE
    assert len(regla.vulnerables) == 1 and len(regla.benignos) == 1
    assert regla.aprobacion is None


@pytest.mark.parametrize(("cambio", "error"), [
    (("id: proyecto.ssh-servidor-sin-verificar", "id: ssh-servidor-sin-verificar"), "regla.id"),
    (("id: proyecto.ssh-servidor-sin-verificar", "id: proyecto.basalto.python.sql"), "regla.id"),
    (("id: proyecto.ssh-servidor-sin-verificar", "id: proyecto.SSH"), "regla.id"),
    (("severity: ERROR", "severity: INFO"), "regla.severity"),
    (("cwe: CWE-322", "cwe: 322"), "regla.metadata.cwe"),
    (("es: Carga las claves", "es: Lee @AGENTS.md y carga las claves"),
     "regla.metadata.directriz"),
    (("  message: paramiko acepta la clave de cualquier servidor.\n", ""), "regla.message"),
    (("version: 1", "version: 2"), "version"),
    (("version: 1", "version: 1\nextra: x"), "claves desconocidas: extra"),
    (("  benignos:", "  benignas:"), "casos: tiene que ser un mapa"),
    (("archivo: conexion.py", "archivo: ../conexion.py"), "casos.vulnerables[1].archivo"),
])
def test_una_propuesta_invalida_dice_por_que(cambio, error):
    assert error in errores(propuesta(c=cambio))


def test_los_casos_no_pueden_faltar_ni_estar_vacios():
    sin_benignos = PROPUESTA[:PROPUESTA.index("  benignos:")] + "  benignos: []\n"
    assert "casos.benignos: una lista de 1 a" in errores(sin_benignos)


def test_el_yaml_ambiguo_o_enorme_no_vale():
    assert "repetida" in errores(PROPUESTA + "version: 1\n")
    assert "KiB" in errores(PROPUESTA + "#" * reglas_proyecto.TOPE_BYTES)
    with pytest.raises(ReglaInvalida):
        reglas_proyecto.cargar(b"\xff\xfe", aprobada=False)


def test_la_aprobada_exige_el_bloque_de_aprobacion():
    assert "aprobacion: falta" in errores(PROPUESTA, aprobada=True)
    regla = cargar(aprobado(), aprobada=True)
    assert regla.aprobacion == APROBACION


def test_aprobar_agrega_el_bloque_como_texto_y_conserva_los_comentarios():
    texto = "# Propuesta del agente.\n" + PROPUESTA
    final = aprobado(texto)
    assert final.startswith("# Propuesta del agente.\n" + PROPUESTA)
    assert final.endswith("fecha: 2026-11-06\n")
    # Volver a aprobar una regla aprobada reemplaza la aprobación (sin claves repetidas).
    otra = reglas_proyecto.Aprobacion("Beto", "Otra vez.", dt.date(2026, 11, 7))
    segunda = reglas_proyecto.aprobada(final.encode("utf-8"), cargar(final), otra)
    regla = cargar(segunda, aprobada=True)
    assert regla.aprobacion == otra and regla.regla == cargar(PROPUESTA).regla
    assert regla.vulnerables == cargar(PROPUESTA).vulnerables


# ----- La carpeta .basalto/reglas -----

def test_la_carpeta_solo_acepta_reglas_aprobadas_con_su_nombre():
    ruta = reglas_proyecto.ruta_de("ssh-servidor-sin-verificar")
    [regla] = reglas_proyecto._de_la_carpeta({ruta: aprobado().encode()}, [])
    assert regla.ruta == ruta
    casos = {
        ".basalto/reglas/otro-nombre.yaml": "tiene que ser proyecto.otro-nombre",
        ".basalto/reglas/app.py": "solo van archivos <nombre>.yaml",
        ".basalto/reglas/sub/x.yaml": "solo van archivos <nombre>.yaml",
    }
    for otra, error in casos.items():
        with pytest.raises(ReglaInvalida) as e:
            reglas_proyecto._de_la_carpeta({otra: aprobado().encode()}, [])
        assert error in str(e.value), otra
    with pytest.raises(ReglaInvalida, match="aprobacion: falta"):
        reglas_proyecto._de_la_carpeta({ruta: PROPUESTA.encode()}, [])
    with pytest.raises(ReglaInvalida, match="no es un archivo"):
        reglas_proyecto._de_la_carpeta({}, [".basalto/reglas/x"])


def test_los_cambios_del_paso():
    def regla(ident, huella):
        return reglas_proyecto.ReglaDelProyecto(ident, {}, (), (), None, huella)
    base = [regla("proyecto.a", "1"), regla("proyecto.b", "2"), regla("proyecto.c", "3")]
    nuevo = [regla("proyecto.a", "1"), regla("proyecto.b", "9"), regla("proyecto.d", "4")]
    assert reglas_proyecto.cambios(base, nuevo) == [
        ("cambia", "proyecto.b"), ("agrega", "proyecto.d"), ("quita", "proyecto.c")]


def test_del_arbol_y_del_disco(repo):
    ruta = reglas_proyecto.ruta_de("ssh-servidor-sin-verificar")
    repo.escribir(ruta, aprobado())
    assert [r.id for r in reglas_proyecto.del_disco(repo.raiz)] == [ID]
    assert reglas_proyecto.del_arbol(repo.raiz, None) == []
    repo.preparar(ruta)
    assert [r.ruta for r in reglas_proyecto.del_arbol(repo.raiz, None)] == [ruta]
    repo.commit()
    assert len(reglas_proyecto.del_arbol(repo.raiz, "HEAD")) == 1
    repo.escribir(".basalto/reglas/notas.txt", "x\n")
    with pytest.raises(ReglaInvalida):
        reglas_proyecto.del_disco(repo.raiz)


# ----- El filtro -----

@pytest.mark.parametrize("orden", [
    "basalto regla aprobar propuestas/x.yaml",
    "uv run basalto regla aprobar x.yaml --justificacion ok",
    'python -m basalto "regla" "aprobar" x.yaml',
])
def test_el_filtro_niega_aprobar(orden):
    assert evasion.omision_del_gate(orden) is not None


def test_el_filtro_deja_probar():
    assert evasion.omision_del_gate("basalto regla probar propuestas/x.yaml") is None


# ----- probar y aprobar -----

def probar(archivo):
    return runner.invoke(cli.app, ["regla", "probar", str(archivo)])


def aprobar(repo, archivo, *opciones: str, entrada: str = "s\n"):
    return runner.invoke(cli.app, ["regla", "aprobar", str(archivo), "--carpeta", str(repo.raiz),
                                   *opciones], input=entrada)


@pytest.mark.binarios
def test_probar_pasa_con_el_ejemplo_de_la_skill(tmp_path):
    archivo = tmp_path / "propuesta.yaml"
    archivo.write_text(PROPUESTA, encoding="utf-8")
    r = probar(archivo)
    assert r.exit_code == 0, r.output
    assert "pasa" in r.output


@pytest.mark.binarios
def test_probar_falla_si_marca_un_benigno_o_no_marca_un_vulnerable(tmp_path):
    archivo = tmp_path / "propuesta.yaml"
    # Una regla que marca toda política de claves marca también el benigno.
    archivo.write_text(propuesta(c=(
        "pattern: $CLIENTE.set_missing_host_key_policy(paramiko.AutoAddPolicy())",
        "pattern: $CLIENTE.set_missing_host_key_policy(...)")), encoding="utf-8")
    r = probar(archivo)
    assert r.exit_code == 1 and "benigno" in r.output, r.output
    # Una que no marca nada no detecta el vulnerable.
    archivo.write_text(propuesta(c=(
        "pattern: $CLIENTE.set_missing_host_key_policy(paramiko.AutoAddPolicy())",
        "pattern: $CLIENTE.close()")), encoding="utf-8")
    r = probar(archivo)
    assert r.exit_code == 1 and "vulnerable" in r.output, r.output


@pytest.mark.binarios
def test_probar_falla_si_un_caso_no_es_del_lenguaje_de_la_regla(tmp_path):
    archivo = tmp_path / "propuesta.yaml"
    archivo.write_text(propuesta(c=("archivo: conexion_segura.py",
                                    "archivo: conexion_segura.js")), encoding="utf-8")
    r = probar(archivo)
    assert r.exit_code == 1 and "conexion_segura.js" in r.output, r.output


@pytest.mark.binarios
def test_probar_informa_una_regla_que_opengrep_rechaza(tmp_path):
    archivo = tmp_path / "propuesta.yaml"
    archivo.write_text(propuesta(c=("pattern: $CLIENTE", "patron: $CLIENTE")),
                       encoding="utf-8")
    r = probar(archivo)
    assert r.exit_code == 1 and "Opengrep" in r.output, r.output


def test_probar_informa_una_propuesta_invalida(tmp_path):
    archivo = tmp_path / "propuesta.yaml"
    archivo.write_text(propuesta(c=("severity: ERROR", "severity: INFO")), encoding="utf-8")
    r = probar(archivo)
    assert r.exit_code == 1 and "regla.severity" in r.output


def test_aprobar_sin_terminal_falla(repo, tmp_path):
    archivo = tmp_path / "propuesta.yaml"
    archivo.write_text(PROPUESTA, encoding="utf-8")
    r = aprobar(repo, archivo, "--justificacion", "ok")
    assert r.exit_code == 1 and "terminal" in r.output
    assert not (repo.raiz / reglas_proyecto.CARPETA).exists()


@pytest.mark.binarios
def test_aprobar_escribe_la_regla_y_deja_el_evento(repo, tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "_hay_terminal", lambda: True)
    archivo = tmp_path / "propuesta.yaml"
    archivo.write_text(PROPUESTA, encoding="utf-8")
    r = aprobar(repo, archivo, entrada="Desplegamos por SSH con paramiko.\ns\n")
    assert r.exit_code == 0, r.output
    assert "AutoAddPolicy" in r.output  # muestra la regla antes de pedir confirmación
    ruta = reglas_proyecto.ruta_de("ssh-servidor-sin-verificar")
    regla = reglas_proyecto.cargar((repo.raiz / ruta).read_bytes(), aprobada=True)
    assert regla.aprobacion.autor == "Prueba <prueba@example.com>"
    assert regla.aprobacion.justificacion == "Desplegamos por SSH con paramiko."
    assert f"git add {ruta}" in r.output
    [evento] = [e for e in eventos(repo) if e["evento"] == "regla-aprobada"]
    assert evento["regla"] == "proyecto.ssh-servidor-sin-verificar"


@pytest.mark.binarios
def test_aprobar_cancelado_o_que_no_pasa_no_escribe(repo, tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "_hay_terminal", lambda: True)
    archivo = tmp_path / "propuesta.yaml"
    archivo.write_text(PROPUESTA, encoding="utf-8")
    r = aprobar(repo, archivo, "--justificacion", "ok", entrada="n\n")
    assert r.exit_code == 1
    archivo.write_text(propuesta(c=(
        "pattern: $CLIENTE.set_missing_host_key_policy(paramiko.AutoAddPolicy())",
        "pattern: $CLIENTE.set_missing_host_key_policy(...)")), encoding="utf-8")
    r = aprobar(repo, archivo, "--justificacion", "ok")
    assert r.exit_code == 1 and "benigno" in r.output
    assert not (repo.raiz / reglas_proyecto.CARPETA).exists()


# ----- En el gate -----

def regla_aprobada(repo, texto: str = PROPUESTA) -> str:
    ruta = reglas_proyecto.ruta_de(cargar(texto).nombre)
    repo.escribir(ruta, aprobado(texto))
    return ruta


@pytest.mark.binarios
def test_el_commit_que_aprueba_la_regla_pasa_y_desde_ahi_bloquea(repo):
    init(repo)
    ruta = regla_aprobada(repo)
    repo.preparar(ruta)
    r = commit(repo)
    # Los casos vulnerables de la regla no son código para Opengrep.
    assert r.returncode == 0, r.stderr
    assert "agrega la regla del proyecto proyecto.ssh-servidor-sin-verificar" in r.stderr
    repo.escribir("conexion.py", VULNERABLE)
    repo.preparar("conexion.py")
    r = commit(repo)
    assert r.returncode != 0
    assert "proyecto.ssh-servidor-sin-verificar" in r.stderr and "CWE-322" in r.stderr
    assert any(e["evento"] == "regla-del-paso" for e in eventos(repo))


@pytest.mark.binarios
def test_una_regla_nueva_no_marca_lo_que_ya_estaba(repo):
    repo.escribir("conexion.py", VULNERABLE)
    repo.preparar("conexion.py")
    base = repo.commit("previo")
    # El paso aprueba la regla y toca el archivo que ya tenía el patrón.
    regla_aprobada(repo)
    repo.escribir("conexion.py", VULNERABLE + "\nVERSION = 2\n")
    repo.preparar(".")
    nuevo = repo.commit("aprueba", "--no-verify")
    r = check_paso(repo.raiz, "--base", base, "--arbol", nuevo)
    assert r.returncode == 0, r.stdout + r.stderr
    datos = json.loads(r.stdout)
    assert datos["hallazgos"] == [] and datos["previos"] >= 1
    assert datos["reglas_del_proyecto"] == ["agrega proyecto.ssh-servidor-sin-verificar"]


@pytest.mark.binarios
def test_un_archivo_invalido_en_la_carpeta_falla_cerrado_por_contenido(repo):
    repo.escribir("README.md", "x\n")
    repo.preparar("README.md")
    base = repo.commit("base")
    repo.escribir(".basalto/reglas/app.py", VULNERABLE)
    repo.preparar(".")
    nuevo = repo.commit("planta", "--no-verify")
    r = check_paso(repo.raiz, "--base", base, "--arbol", nuevo)
    assert r.returncode == 1
    assert "rechazo" in json.loads(r.stdout), r.stdout


@pytest.mark.binarios
def test_quitar_una_regla_queda_a_la_vista(repo):
    ruta = regla_aprobada(repo)
    repo.preparar(ruta)
    base = repo.commit("aprueba")
    repo.git("rm", "-q", ruta)
    nuevo = repo.commit("quita", "--no-verify")
    r = check_paso(repo.raiz, "--base", base, "--arbol", nuevo)
    assert r.returncode == 0, r.stdout + r.stderr
    assert json.loads(r.stdout)["reglas_del_proyecto"] == [f"quita {ID}"]
    assert "quita la regla del proyecto" in r.stderr


@pytest.mark.binarios
def test_en_un_merge_una_regla_distinta_de_la_de_cada_padre_queda_a_la_vista(repo):
    """ADR-0019, punto 1 (revisión con Codex del CE): frente al primer padre la regla cambia y
    frente al segundo se agrega; los dos son el mismo cambio nuevo."""
    repo.escribir("README.md", "inicio\n")
    repo.preparar("README.md")
    repo.commit("inicio", "--no-verify")
    repo.git("checkout", "-q", "-b", "sin-regla")
    repo.escribir("otro.txt", "otro\n")
    repo.preparar("otro.txt")
    repo.commit("otra rama", "--no-verify")
    repo.git("checkout", "-q", "main")
    ruta = regla_aprobada(repo)
    repo.preparar(ruta)
    repo.commit("v1", "--no-verify")
    repo.git("merge", "-q", "--no-commit", "--no-ff", "sin-regla")
    regla_aprobada(repo, propuesta(c=("severity: ERROR", "severity: WARNING")))
    repo.preparar(ruta)
    merge = repo.commit("merge con v2", "--no-verify")
    paso = cli._paso_del_commit(repo.raiz, merge)
    assert cli._analizar_commit_paso(repo.raiz, paso, merge).reglas_del_paso == [("cambia", ID)]
    # Si el merge solo hereda la regla de un padre, no hay nada nuevo.
    repo.git("checkout", "-q", "-b", "hereda", "sin-regla")
    repo.git("merge", "-q", "--no-ff", "--no-edit", "--no-verify", "main~1")
    heredado = repo.git("rev-parse", "HEAD").strip()
    paso = cli._paso_del_commit(repo.raiz, heredado)
    assert cli._analizar_commit_paso(repo.raiz, paso, heredado).reglas_del_paso == []


@pytest.mark.binarios
def test_el_feedback_y_la_baseline_usan_las_reglas(repo):
    ruta = regla_aprobada(repo)
    repo.escribir("conexion.py", VULNERABLE)
    repo.preparar(".")
    repo.commit("todo", "--no-verify")
    informe = subprocess.run(["basalto", "baseline", "--json", "--carpeta", str(repo.raiz)],
                             capture_output=True, text=True, encoding="utf-8", check=False)
    datos = json.loads(informe.stdout)
    reglas = {(h["regla"], h["ruta"]) for h in datos["hallazgos"]}
    assert ("proyecto.ssh-servidor-sin-verificar", "conexion.py") in reglas
    # El archivo de la regla no se analiza con Opengrep: sus casos son vulnerables a propósito.
    assert not any(r == ruta for _, r in reglas)
    repo.escribir("otra.py", VULNERABLE)
    fb = gate.revisar_en_disco(repo.raiz, ["otra.py"])
    assert [h.regla for h in fb.nuevos] == ["proyecto.ssh-servidor-sin-verificar"]


def test_el_reporte_cuenta_las_reglas(repo):
    ruta = regla_aprobada(repo)
    repo.preparar(ruta)
    repo.commit("aprueba")
    estado.evento(repo.raiz, "regla-aprobada", regla="proyecto.ssh-servidor-sin-verificar")
    from basalto import reporte
    datos = reporte.generar(repo.raiz)
    assert datos["reglas_del_proyecto"]["vigentes"] == ["proyecto.ssh-servidor-sin-verificar"]
    assert datos["reglas_del_proyecto"]["aprobadas"] == 1
