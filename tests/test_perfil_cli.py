"""`basalto perfil guardar` y `mostrar` (ADR-0009, puntos 2 y 3) y los errores de `init` que no
llegan a instalar nada (puntos 7 y 9). No necesita los binarios del gate."""

import json

import pytest
from typer.testing import CliRunner

from basalto import gobernanza, instalar, perfil
from basalto.cli import app

from .test_perfil import texto_perfil

runner = CliRunner()
BORRADOR = ".git/basalto/perfil-borrador.yaml"


def guardar(repo, texto: str, *opciones: str):
    archivo = repo.raiz.parent / "perfil-entrada.yaml"
    archivo.write_text(texto, encoding="utf-8")
    return runner.invoke(app, ["perfil", "guardar", "--carpeta", str(repo.raiz),
                               "--archivo", str(archivo), *opciones])


def eventos(repo) -> list[dict]:
    archivo = repo.raiz / ".git" / "basalto" / "eventos.jsonl"
    return [json.loads(x) for x in archivo.read_text(encoding="utf-8").splitlines()]


def con_gobernanza(repo, agentes=("claude",)) -> dict:
    registro = instalar.leer_registro(repo.raiz)
    registro["agentes"] = list(agentes)
    plan = gobernanza.planear(repo.raiz, registro, list(agentes), None)
    gobernanza.aplicar(repo.raiz, plan, registro)
    instalar.guardar_registro(repo.raiz, registro)
    return registro


def test_el_borrador_va_a_git_basalto_sin_exigir_el_nucleo(repo):
    repo.escribir("app/main.py", "import fastapi\n")
    parcial = ("version: 1\naplicacion: {tipo: api_web}\nevidencia:\n"
               "  aplicacion.tipo: {fuente: inferido, archivos: ['app/main.py:1']}\n")
    r = guardar(repo, parcial, "--borrador")
    assert r.exit_code == 0, r.output
    assert (repo.raiz / BORRADOR).read_text(encoding="utf-8") == parcial
    assert not (repo.raiz / perfil.RUTA).exists()
    assert eventos(repo)[-1]["evento"] == "perfil-borrador"
    # Reemplaza el anterior completo.
    assert guardar(repo, "version: 1\nsuperficies: [llm]\n", "--borrador").exit_code == 0
    assert "aplicacion" not in (repo.raiz / BORRADOR).read_text(encoding="utf-8")


def test_el_borrador_valida_lo_que_trae(repo):
    r = guardar(repo, "version: 1\naplicacion: {tipo: web}\n", "--borrador")
    assert r.exit_code == 1
    assert "aplicacion.tipo: 'web' no es válido" in r.output
    r = guardar(repo, "version: 1\nevidencia:\n  datos: {fuente: inferido, archivos: "
                      "['no/existe.py:3']}\n", "--borrador")
    assert r.exit_code == 1 and "el archivo no existe" in r.output


def test_guardar_completo_escribe_el_perfil_y_el_bloque(repo):
    con_gobernanza(repo)
    guardar(repo, "version: 1\n", "--borrador")
    r = guardar(repo, texto_perfil(contexto="Los clientes pagan con el checkout del proveedor.\n"))
    assert r.exit_code == 0, r.output
    assert perfil.del_disco(repo.raiz)["superficies"] == ["pagos"]
    agents = (repo.raiz / "AGENTS.md").read_text(encoding="utf-8")
    assert "Los clientes pagan con el checkout del proveedor." in agents
    assert gobernanza.extraer(agents) == gobernanza.bloque_del_perfil(perfil.del_disco(repo.raiz))
    assert not (repo.raiz / BORRADOR).exists()
    assert eventos(repo)[-1]["evento"] == "perfil-guardado"
    # Sin el commit de adopción, el git add suma lo que escribió init (checkpoint CD).
    assert "  git add .basalto AGENTS.md CLAUDE.md\n" in r.output
    assert "tampoco está en git" in r.output
    repo.preparar(".basalto", "AGENTS.md", "CLAUDE.md")
    repo.commit("adopción y perfil")
    r = guardar(repo, texto_perfil(superficies=["pagos", "llm"]))
    assert r.exit_code == 0, r.output
    assert "  git add .basalto/perfil.yaml AGENTS.md\n" in r.output
    assert "tampoco está en git" not in r.output


def test_guardar_desde_la_entrada_estandar(repo):
    r = runner.invoke(app, ["perfil", "guardar", "--carpeta", str(repo.raiz), "--archivo", "-"],
                      input=texto_perfil())
    assert r.exit_code == 0, r.output
    assert (repo.raiz / perfil.RUTA).exists()
    assert "basalto init" in r.output  # sin init no hay bloque que actualizar
    assert not (repo.raiz / "AGENTS.md").exists()


def test_guardar_exige_el_perfil_completo(repo):
    r = guardar(repo, "version: 1\naplicacion: {tipo: cli, exposicion: local}\n")
    assert r.exit_code == 1
    assert "usuarios: falta" in r.output and "evidencia: falta" in r.output
    assert not (repo.raiz / perfil.RUTA).exists()


def test_guardar_rechaza_reducciones_respecto_del_ultimo_commit(repo):
    assert guardar(repo, texto_perfil(superficies=["pagos", "llm"])).exit_code == 0
    repo.preparar(perfil.RUTA)
    repo.commit("perfil")
    # Respecto de HEAD (y del índice, del disco y del máximo local; punto 13), solo agregar.
    r = guardar(repo, texto_perfil(superficies=["llm"]))
    assert r.exit_code == 1
    assert "superficies: se quitó pagos" in r.output
    assert "edita .basalto/perfil.yaml a mano" in r.output
    assert "basalto perfil reducir" in r.output
    assert perfil.del_disco(repo.raiz)["superficies"] == ["pagos", "llm"]
    assert eventos(repo)[-1]["evento"] == "perfil-reduccion-rechazada"
    r = guardar(repo, texto_perfil(superficies=["pagos", "llm", "webhooks"]))
    assert r.exit_code == 0, r.output


def test_guardar_no_sigue_si_el_perfil_de_head_no_vale(repo):
    repo.escribir(perfil.RUTA, "version: 1\n")
    repo.preparar(perfil.RUTA)
    repo.commit("perfil roto")
    r = guardar(repo, texto_perfil())
    assert r.exit_code == 1 and "no es válido" in r.output


def test_mostrar(repo):
    r = runner.invoke(app, ["perfil", "mostrar", "--carpeta", str(repo.raiz)])
    assert r.exit_code == 0 and "no hay perfil" in r.output and "SQL armado" in r.output
    guardar(repo, texto_perfil())
    r = runner.invoke(app, ["perfil", "mostrar", "--carpeta", str(repo.raiz)])
    assert r.exit_code == 0 and "superficies:" in r.output and "Montos" in r.output
    guardar(repo, "version: 1\nsuperficies: [llm]\n", "--borrador")
    r = runner.invoke(app, ["perfil", "mostrar", "--borrador", "--carpeta", str(repo.raiz)])
    assert r.exit_code == 0 and "superficies: [llm]" in r.output


# ----- init: errores antes de instalar (puntos 7 y 9) -----


def test_init_fuera_de_un_repositorio_da_un_error_claro(tmp_path):
    r = runner.invoke(app, ["init", "--carpeta", str(tmp_path), "--agente", "claude"])
    assert r.exit_code == 1
    assert "no está dentro de un repositorio de git" in r.output
    assert "Traceback" not in r.output and isinstance(r.exception, SystemExit)


def test_init_sin_terminal_y_sin_agente_falla(repo):
    r = runner.invoke(app, ["init", "--carpeta", str(repo.raiz)])
    assert r.exit_code == 2 and "--agente" in r.output
    assert not (repo.raiz / ".basalto").exists()


@pytest.mark.parametrize("caso", ["perfil", "marcas", "tope"])
def test_init_falla_sin_tocar_nada(repo, monkeypatch, caso):
    if caso == "perfil":
        repo.escribir(perfil.RUTA, "version: 1\nsuperficies: [blockchain]\n")
        mensaje = "superficies[0]"
    elif caso == "marcas":
        repo.escribir("AGENTS.md", f"{gobernanza.INICIO}\n{gobernanza.INICIO}\n")
        mensaje = "marcas"
    else:
        monkeypatch.setattr(gobernanza, "TOPE_LINEAS", 10)
        mensaje = "no lo trunca"
    antes = (repo.raiz / "AGENTS.md").read_bytes() if caso == "marcas" else None
    r = runner.invoke(app, ["init", "--carpeta", str(repo.raiz), "--agente", "claude"])
    assert r.exit_code == 1 and mensaje in r.output
    assert not (repo.raiz / ".claude").exists()
    assert not (repo.raiz / ".git" / "hooks" / "pre-commit").exists()
    assert not (repo.raiz / "CLAUDE.md").exists()
    if antes is None:
        assert not (repo.raiz / "AGENTS.md").exists()
    else:
        assert (repo.raiz / "AGENTS.md").read_bytes() == antes
