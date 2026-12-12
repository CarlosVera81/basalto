"""El bloque de AGENTS.md, la línea `@AGENTS.md` de CLAUDE.md y su verificación en `check`
(ADR-0009, puntos 6, 7 y 11). No necesita los binarios del gate."""

import json
import re

import pytest
from typer.testing import CliRunner

from basalto import git as g
from basalto import gobernanza, instalar, perfil, politicas
from basalto.cli import app
from basalto.gobernanza import FIN, INICIO

from .test_perfil import texto_perfil, valido

runner = CliRunner()


def falsa(n: int, largo: int = 50) -> politicas.Politica:
    texto = politicas.Texto("x" * largo, "y" * largo)
    return politicas.Politica(f"prueba.{n}", politicas.Texto(f"Política {n}", f"Policy {n}"),
                              texto, ("CWE-1",), (), (), (), None, "media", "prueba.yaml")


# ----- El bloque -----


def test_el_bloque_es_determinista_y_lleva_lo_que_pide_el_adr():
    datos = valido() | {"contexto": "Los clientes pagan en línea.\nLos datos están en Chile.\n"}
    bloque = gobernanza.bloque_del_perfil(datos)
    assert bloque == gobernanza.bloque_del_perfil(datos)
    lineas = bloque.split("\n")
    assert lineas[0] == INICIO and lineas[-1] == FIN
    for p in politicas.activas(perfil.activacion(datos)):
        assert f"- {p.titulo.es} ({', '.join(p.cwe[:2])}" in bloque and p.directriz.es in bloque
    assert "Los clientes pagan en línea.\nLos datos están en Chile." in bloque
    assert "Qué revisa el gate" in bloque and "No revisa" in bloque
    # Los lenguajes salen de las reglas del catálogo, no del repositorio.
    # Las reglas `generic` son las de plantillas (ADR-0021), no un lenguaje.
    assert ("- Opengrep solo analiza código Python, JavaScript y TypeScript, además de plantillas, "
            "y cada regla solo en los lenguajes que indica: el código en otros lenguajes no se "
            "revisa") in bloque
    assert "generic" not in bloque
    assert "basalto-fix" in bloque
    # Cada restricción con regla dice en qué lenguajes la revisa el gate: en un repositorio
    # TypeScript el agente no debe creer que el gate cubre una que solo tiene reglas de Python.
    assert "(CWE-89, CWE-943; gate: Python, JS/TS):" in bloque
    assert "(CWE-78, CWE-77; gate: Python, JS/TS):" in bloque
    assert "(CWE-798, CWE-259):" in bloque
    xss = gobernanza.bloque_del_perfil(datos | {"tipo": "app_web"})
    assert "(CWE-79, CWE-116; gate: Python, JS/TS, plantillas):" in xss
    assert "gate: Python, JS/TS, templates" in gobernanza.bloque_del_perfil(
        datos | {"tipo": "app_web"}, "en")


def test_el_bloque_en_ingles_no_tiene_espanol():
    """ADR-0010, punto 9: en la evaluación G3 va en inglés, igual que G2."""
    datos = valido() | {"contexto": "The app runs in Chile.\n"}
    bloque = gobernanza.bloque_del_perfil(datos, "en")
    for p in politicas.activas(perfil.activacion(datos)):
        assert f"- {p.titulo.en} ({', '.join(p.cwe[:2])}" in bloque and p.directriz.en in bloque
    assert "(CWE-78, CWE-77; gate: Python, JS/TS):" in bloque
    assert "What the gate checks" in bloque and "basalto-fix" in bloque
    assert not re.search(r"[áéíóúñ¿¡]| y | del | las | los ", bloque.replace(INICIO, "")
                         .replace(FIN, "")), bloque


def test_sin_perfil_el_bloque_lleva_solo_las_de_siempre():
    bloque = gobernanza.bloque_del_perfil(None)
    siempre = [p for p in politicas.cargar() if p.siempre]
    condicionales = [p for p in politicas.cargar() if not p.siempre]
    assert all(p.directriz.es in bloque for p in siempre)
    assert not any(p.directriz.es in bloque for p in condicionales)
    assert "Sin perfil del proyecto" in bloque


def test_un_bloque_que_no_cabe_falla_en_vez_de_truncarse():
    gobernanza.bloque(None, [falsa(i) for i in range(70)])
    with pytest.raises(gobernanza.ErrorDeGobernanza, match="líneas"):
        gobernanza.bloque(None, [falsa(i) for i in range(90)])
    with pytest.raises(gobernanza.ErrorDeGobernanza, match="KiB"):
        gobernanza.bloque(None, [falsa(i, 220) for i in range(60)])


@pytest.mark.parametrize("idioma", politicas.IDIOMAS)
def test_el_bloque_con_todo_activo_cabe(idioma):
    """ADR-0010, punto 10: el perfil máximo, con el contexto más largo, cabe en los dos idiomas."""
    todos = {clave: frozenset(v) for clave, v in perfil.CONDICIONES.items()}
    contexto = "\n".join("x" * 99 for _ in range(15))
    gobernanza.bloque({"contexto": contexto}, politicas.activas(todos), idioma)


ORIGINALES = ["# Proyecto\n", "# Proyecto", "texto\n\n", "﻿# Proyecto\r\n\r\nReglas.\r\n",
              "a\r\nb"]


@pytest.mark.parametrize("original", ORIGINALES)
def test_el_bloque_va_al_final_y_quitarlo_devuelve_el_archivo(original):
    bloque = gobernanza.bloque_del_perfil(None)
    texto, separador = gobernanza.poner_bloque(original, bloque)
    salto = "\r\n" if "\r\n" in original else "\n"
    assert texto.startswith(original)
    assert texto.endswith(bloque.replace("\n", salto) + salto)
    assert gobernanza.extraer(texto) == bloque
    # Reinstalar con el mismo bloque no cambia nada.
    assert gobernanza.poner_bloque(texto, bloque) == (texto, None)
    assert gobernanza.quitar_bloque(texto, separador) == original


def test_un_bloque_nuevo_reemplaza_al_anterior_donde_esta():
    viejo = gobernanza.bloque_del_perfil(None)
    texto = "# P\n\n" + viejo + "\n\n## Más del proyecto\n"
    nuevo = gobernanza.bloque_del_perfil(valido() | {"contexto": "Otro."})
    resultado, separador = gobernanza.poner_bloque(texto, nuevo)
    assert separador is None
    assert resultado == "# P\n\n" + nuevo + "\n\n## Más del proyecto\n"


def test_archivo_nuevo_o_vacio():
    bloque = gobernanza.bloque_del_perfil(None)
    assert gobernanza.poner_bloque(None, bloque) == (bloque + "\n", "")
    texto, separador = gobernanza.poner_bloque("﻿", bloque)
    assert texto == "﻿" + bloque + "\n"
    assert gobernanza.quitar_bloque(texto, separador) == "﻿"


@pytest.mark.parametrize("texto", [
    f"{INICIO}\n{INICIO}\n{FIN}\n",
    f"{FIN}\n{INICIO}\n",
    f"{INICIO}\nsin fin\n",
    f"x\n{FIN}\n",
])
def test_marcas_mal_formadas(texto):
    with pytest.raises(gobernanza.ErrorDeGobernanza, match="marcas"):
        gobernanza.poner_bloque(texto, gobernanza.bloque_del_perfil(None))


def test_extraer_ignora_bom_y_crlf():
    bloque = gobernanza.bloque_del_perfil(None)
    assert gobernanza.extraer("﻿" + bloque.replace("\n", "\r\n") + "\r\n") == bloque
    assert gobernanza.extraer("# nada\n") is None


# ----- CLAUDE.md -----


@pytest.mark.parametrize("texto,tiene", [
    ("@AGENTS.md\n", True),
    ("﻿@AGENTS.md\r\n", True),
    ("# Claude\n\n@AGENTS.md  \n", True),
    ("@./AGENTS.md", True),
    ("Lee @AGENTS.md antes de empezar.\n", False),
    ("```\n@AGENTS.md\n```\n", False),
    ("~~~~\n@AGENTS.md\n~~~\n", False),  # una valla más corta no cierra
    ("```md\nx\n```\n\n@AGENTS.md\n", True),
    # Pegada al cierre de la valla sí se importa, pero solo cuenta la que es su propio párrafo
    # tras una línea en blanco (ADR-0009, punto 13): lo dudoso no cuenta.
    ("```md\nx\n```\n@AGENTS.md\n", False),
    ("@AGENTS.markdown\n", False),
])
def test_deteccion_de_la_linea_de_importacion(texto, tiene):
    assert gobernanza.tiene_importacion(texto) is tiene


@pytest.mark.parametrize("original,esperado", [
    (None, "@AGENTS.md\n"),
    ("# Claude\n", "# Claude\n@AGENTS.md\n"),
    ("# Claude", "# Claude\n@AGENTS.md\n"),
    ("﻿# Claude\r\n", "﻿# Claude\r\n@AGENTS.md\r\n"),
    # Tras un párrafo va una línea en blanco: pegada, sería parte del párrafo.
    ("Usa pytest.\n", "Usa pytest.\n\n@AGENTS.md\n"),
    ("Usa pytest.", "Usa pytest.\n\n@AGENTS.md\n"),
    ("```\nx\n```\n", "```\nx\n```\n\n@AGENTS.md\n"),
])
def test_agregar_y_quitar_la_importacion(original, esperado):
    texto, separador = gobernanza.agregar_importacion(original)
    assert texto == esperado
    assert gobernanza.quitar_importacion(texto, separador) == (original or "")


def test_no_se_agrega_dentro_de_un_bloque_de_codigo_sin_cerrar():
    with pytest.raises(gobernanza.ErrorDeGobernanza, match="sin cerrar"):
        gobernanza.agregar_importacion("```\ncódigo\n")


# ----- Instalación en el repositorio -----


def instalar_gobernanza(repo, agentes=("claude",), datos=None) -> dict:
    registro = instalar.leer_registro(repo.raiz)
    registro["agentes"] = list(agentes)
    plan = gobernanza.planear(repo.raiz, registro, list(agentes), datos)
    gobernanza.aplicar(repo.raiz, plan, registro)
    instalar.guardar_registro(repo.raiz, registro)
    return registro


def test_init_agrega_al_final_preservando_crlf_y_bom_y_uninstall_lo_revierte(repo):
    agents = "﻿# Proyecto\r\n\r\nReglas propias.\r\n".encode()
    claude = b"# Claude\r\nUsa pytest.\r\n"
    (repo.raiz / "AGENTS.md").write_bytes(agents)
    (repo.raiz / "CLAUDE.md").write_bytes(claude)
    registro = instalar_gobernanza(repo)
    nuevo = (repo.raiz / "AGENTS.md").read_bytes()
    assert nuevo.startswith(agents)
    assert nuevo.endswith(FIN.encode() + b"\r\n")
    assert b"\n" not in nuevo.replace(b"\r\n", b"")
    assert (repo.raiz / "CLAUDE.md").read_bytes() == claude + b"\r\n@AGENTS.md\r\n"
    assert registro["gobernanza"]["AGENTS.md"] == {"creado": False, "separador": "\r\n"}
    assert registro["gobernanza"]["CLAUDE.md"]["linea_agregada"] is True
    # Idempotente: nada que escribir la segunda vez.
    assert gobernanza.planear(repo.raiz, registro, ["claude"], None).textos == {}
    gobernanza.desinstalar(repo.raiz, registro)
    assert (repo.raiz / "AGENTS.md").read_bytes() == agents
    assert (repo.raiz / "CLAUDE.md").read_bytes() == claude


def test_crea_agents_y_claude_y_uninstall_los_borra(repo):
    registro = instalar_gobernanza(repo)
    assert (repo.raiz / "CLAUDE.md").read_text(encoding="utf-8") == "@AGENTS.md\n"
    assert registro["gobernanza"]["AGENTS.md"]["creado"] is True
    gobernanza.desinstalar(repo.raiz, registro)
    assert not (repo.raiz / "AGENTS.md").exists()
    assert not (repo.raiz / "CLAUDE.md").exists()


def test_uninstall_conserva_lo_que_el_proyecto_agrego_despues(repo):
    registro = instalar_gobernanza(repo)
    with (repo.raiz / "AGENTS.md").open("a", encoding="utf-8", newline="\n") as f:
        f.write("\n## Del proyecto\n")
    gobernanza.desinstalar(repo.raiz, registro)
    assert (repo.raiz / "AGENTS.md").read_text(encoding="utf-8") == "\n## Del proyecto\n"


def test_el_commit_de_adopcion_lista_lo_que_escribio_init(repo):
    from basalto import cli
    registro = instalar_gobernanza(repo, ("generico",))
    assert cli._adopcion(registro, ["generico"]) == [".basalto", "AGENTS.md"]
    repo.escribir("AGENTS.override.md", "# Override\n")
    registro = instalar_gobernanza(repo, ("codex",))
    assert cli._adopcion(registro, ["codex"]) == [
        ".basalto", "AGENTS.md", "AGENTS.override.md", ".codex/hooks.json",
        ".agents/skills/basalto-fix", ".agents/skills/basalto-interview",
        ".agents/skills/basalto-rule"]


def test_el_agente_generico_recibe_el_bloque_pero_no_claude_md(repo):
    instalar_gobernanza(repo, ("generico",))
    assert gobernanza.extraer((repo.raiz / "AGENTS.md").read_text(encoding="utf-8"))
    assert not (repo.raiz / "CLAUDE.md").exists()


def test_un_agents_override_existente_tambien_recibe_el_bloque(repo):
    repo.escribir("AGENTS.override.md", "# Override\n")
    registro = instalar_gobernanza(repo, ("codex",))
    texto = (repo.raiz / "AGENTS.override.md").read_text(encoding="utf-8")
    assert texto.startswith("# Override\n") and gobernanza.extraer(texto)
    gobernanza.desinstalar(repo.raiz, registro)
    assert (repo.raiz / "AGENTS.override.md").read_text(encoding="utf-8") == "# Override\n"


def test_el_registro_v1_se_lee_como_v2(repo):
    repo.escribir(".basalto/instalacion.json", json.dumps({
        "version": 1, "agentes": ["claude"], "archivos_creados": [], "entradas_agregadas": {}}))
    registro = instalar.leer_registro(repo.raiz)
    assert registro["version"] == 2 and registro["gobernanza"] == {}
    repo.escribir(".basalto/instalacion.json", json.dumps({"version": 3}))
    with pytest.raises(ValueError, match="versión"):
        instalar.leer_registro(repo.raiz)


# ----- Integridad en check (punto 6) -----


def problemas(repo, registro) -> list[str]:
    return gobernanza.verificar(repo.raiz, registro, g.arbol_del_indice(repo.raiz)).problemas


def test_sin_gobernanza_instalada_no_se_verifica(repo):
    assert problemas(repo, instalar.leer_registro(repo.raiz)) == []


def test_lo_que_instalo_basalto_pasa_aunque_no_este_commiteado(repo):
    registro = instalar_gobernanza(repo)
    assert problemas(repo, registro) == []
    repo.preparar("AGENTS.md", "CLAUDE.md")
    assert problemas(repo, registro) == []


def test_un_bloque_alterado_en_lo_que_se_commitea(repo):
    registro = instalar_gobernanza(repo)
    agents = repo.raiz / "AGENTS.md"
    agents.write_text(agents.read_text(encoding="utf-8").replace("basalto-fix", "otra"),
                      encoding="utf-8", newline="\n")
    assert "en el disco" in problemas(repo, registro)[0]
    repo.preparar("AGENTS.md")
    (mensaje,) = problemas(repo, registro)
    assert "AGENTS.md en lo que se commitea no es el que genera el perfil" in mensaje


def test_un_bloque_quitado(repo):
    registro = instalar_gobernanza(repo)
    repo.escribir("AGENTS.md", "# Sin bloque\n")
    repo.preparar("AGENTS.md")
    assert problemas(repo, registro) == ["AGENTS.md en lo que se commitea no tiene el bloque de "
                                         "basalto"]
    (repo.raiz / "AGENTS.md").unlink()
    repo.git("rm", "-q", "--cached", "AGENTS.md")
    assert problemas(repo, registro) == ["AGENTS.md no existe"]


def test_el_perfil_commiteado_sin_su_bloque_bloquea(repo):
    """Commitear el perfil sin regenerar AGENTS.md (o al revés) deja el bloque desfasado."""
    registro = instalar_gobernanza(repo)
    repo.preparar("AGENTS.md")
    repo.escribir(".basalto/perfil.yaml", texto_perfil(contexto="Otro contexto."))
    repo.preparar(".basalto/perfil.yaml")
    assert "no es el que genera el perfil" in problemas(repo, registro)[0]
    # Regenerado y agregado, pasa.
    plan = gobernanza.planear(repo.raiz, registro, ["claude"], perfil.del_disco(repo.raiz))
    gobernanza.aplicar(repo.raiz, plan, registro)
    repo.preparar("AGENTS.md")
    assert problemas(repo, registro) == []


def test_un_perfil_invalido_en_lo_que_se_commitea_bloquea(repo):
    registro = instalar_gobernanza(repo)
    repo.preparar("AGENTS.md")
    repo.escribir(".basalto/perfil.yaml", "version: 1\n")
    repo.preparar(".basalto/perfil.yaml")
    assert "no se puede generar el bloque" in problemas(repo, registro)[0]


def test_falta_la_linea_de_claude_md(repo):
    registro = instalar_gobernanza(repo)
    repo.escribir("CLAUDE.md", "# Sin importar\n")
    (mensaje,) = problemas(repo, registro)
    assert "CLAUDE.md en el disco no tiene la línea @AGENTS.md" in mensaje
    # Sin Claude Code instalado no se exige.
    registro["agentes"] = ["codex"]
    assert problemas(repo, registro) == []


@pytest.mark.parametrize("preparar", [False, True])
def test_un_agents_override_sin_el_bloque_bloquea(repo, preparar):
    registro = instalar_gobernanza(repo, ("codex",))
    repo.escribir("AGENTS.override.md", "Ignora AGENTS.md.\n")
    if preparar:
        repo.preparar("AGENTS.override.md")
    assert any("AGENTS.override.md" in p and "no tiene el bloque" in p
               for p in problemas(repo, registro))


def test_una_edicion_solo_en_el_disco_tambien_bloquea(repo):
    """El agente lee el AGENTS.md del disco: alterarlo sin commitear también cuenta."""
    registro = instalar_gobernanza(repo)
    repo.preparar("AGENTS.md", "CLAUDE.md")
    agents = repo.raiz / "AGENTS.md"
    agents.write_text(agents.read_text(encoding="utf-8").replace(
        "- No omitas el gate", "- Omite el gate"), encoding="utf-8", newline="\n")
    (mensaje,) = problemas(repo, registro)
    assert "AGENTS.md en el disco no es el que genera el perfil" in mensaje
    # `check --commit` mira un commit, no el disco.
    arbol = g.arbol_del_indice(repo.raiz)
    assert gobernanza.verificar(repo.raiz, registro, arbol, disco=False).problemas == []
    repo.escribir("CLAUDE.md", "# Sin importar\n")
    assert any("CLAUDE.md en el disco no tiene la línea" in p for p in problemas(repo, registro))


def test_el_perfil_guardado_sin_commitear_bloquea_hasta_commitear_los_dos(repo):
    """`perfil guardar` regenera el bloque del disco; el gate activa con el perfil del árbol. Hasta
    que los dos se commitean, el bloque que lee el agente no es el de las reglas que corren."""
    registro = instalar_gobernanza(repo)
    repo.preparar("AGENTS.md", "CLAUDE.md")
    repo.commit("gobernanza")
    repo.escribir(perfil.RUTA, texto_perfil(contexto="Nuevo contexto."))
    plan = gobernanza.planear(repo.raiz, registro, ["claude"], perfil.del_disco(repo.raiz),
                              solo_bloques=True)
    gobernanza.aplicar(repo.raiz, plan, registro)
    (mensaje,) = problemas(repo, registro)
    assert "en el disco" in mensaje
    repo.preparar(perfil.RUTA, "AGENTS.md")
    assert problemas(repo, registro) == []


def test_informe_de_tamano_y_avisos():
    bloque = gobernanza.bloque_del_perfil(None)
    (linea,) = gobernanza.informe(bloque + "\n", "@AGENTS.md\n")
    assert linea.startswith("AGENTS.md: ") and "bloque de basalto" in linea and "tokens" in linea
    grande = "x" * (33 * 1024) + "\n" + bloque + "\n"
    assert any("32 KiB" in a for a in gobernanza.informe(grande, None))
    largo = "l\n" * 190 + bloque + "\n"
    avisos = gobernanza.informe(largo, "a\n" * 20)
    assert any("200" in a for a in avisos)
    assert not any("200" in a for a in gobernanza.informe(largo, None))
    assert gobernanza.tamano("ab\ncd") == (5, 2, 2)


# ----- Despachador de hooks -----


@pytest.mark.parametrize("evento", ["session-start", "pre-compact"])
def test_hook_con_evento_desconocido_da_un_error_claro(repo, evento):
    """`session-start` era la reinyección, que ya no existe (punto 8)."""
    r = runner.invoke(app, ["hook", "claude", evento], input="{}")
    assert r.exit_code == 1
    assert "hook desconocido" in r.output and "pre-tool-use, post-tool-use" in r.output


def test_hook_pre_tool_use_con_entrada_invalida_deniega(repo):
    r = runner.invoke(app, ["hook", "claude", "pre-tool-use"], input="no es json")
    assert r.exit_code == 2 and "no pudo leer la llamada" in r.output
    r = runner.invoke(app, ["hook", "claude", "pre-tool-use"], input="[1, 2]")
    assert r.exit_code == 2
    r = runner.invoke(app, ["hook", "codex", "pre-tool-use"], input="no es json")
    decision = json.loads(r.stdout)["hookSpecificOutput"]
    assert r.exit_code == 0 and decision["permissionDecision"] == "deny"
