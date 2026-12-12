"""Hallazgos de la ronda 2 de revisión con Codex sobre la Fase D (ADR-0009, punto 13). Cada test
reproduce un hallazgo sobre el código de 7557fc5, donde falla, y fija su corrección: ningún
contenido del árbol puede sacar a `check --base --arbol` de su salida JSON."""

import json

import pytest
import yaml

from basalto import evasion, gate, gobernanza, perfil
from basalto import git as g

from .test_check_paso import check_paso, resultado
from .test_gobernanza import instalar_gobernanza
from .test_hooks_git import commit, head, init
from .test_perfil import valido

# ----- 1. Registro malformado -----

MALFORMADOS = [
    {"agentes": [{}]},
    {"agentes": [[]]},
    {"agentes": [1]},
    {"agentes": ["otro"]},
    {"gobernanza": {"AGENTS.md": []}},
    {"gobernanza": {"AGENTS.md": {"creado": "sí"}}},
    {"entradas_agregadas": []},
    {"archivos_creados": [None]},
]


@pytest.mark.parametrize("cambio", MALFORMADOS)
def test_1_un_registro_malformado_en_el_arbol_nuevo_es_gobernanza_alterada(repo, cambio):
    registro = instalar_gobernanza(repo, ("generico",))
    repo.git("add", "-A")
    base = g.arbol_del_indice(repo.raiz)
    repo.escribir(".basalto/instalacion.json", json.dumps({**registro, **cambio}))
    repo.preparar(".basalto/instalacion.json")
    problemas = gobernanza.auditar(repo.raiz, (base, g.arbol_del_indice(repo.raiz))).problemas
    assert any("instalacion.json" in p and "no es válido" in p for p in problemas)


def test_1_un_registro_muy_anidado_tambien(repo):
    instalar_gobernanza(repo, ("generico",))
    repo.git("add", "-A")
    base = g.arbol_del_indice(repo.raiz)
    repo.escribir(".basalto/instalacion.json", "[" * 100000)
    repo.preparar(".basalto/instalacion.json")
    problemas = gobernanza.auditar(repo.raiz, (base, g.arbol_del_indice(repo.raiz))).problemas
    assert any("instalacion.json" in p and "no es válido" in p for p in problemas)


@pytest.mark.binarios
def test_1_check_paso_lo_informa_en_el_json(repo):
    init(repo)
    repo.git("add", "-A")
    assert commit(repo).returncode == 0
    bueno = head(repo)
    registro = json.loads((repo.raiz / ".basalto/instalacion.json").read_text(encoding="utf-8"))
    repo.escribir(".basalto/instalacion.json", json.dumps({**registro, "agentes": [{}]}))
    repo.preparar(".basalto/instalacion.json")
    assert commit(repo, "--no-verify").returncode == 0
    r = check_paso(repo.raiz, "--base", bueno, "--arbol", head(repo))
    assert r.returncode == 1, r.stderr
    assert any("no es válido" in p for p in resultado(r)["gobernanza"])


# ----- 2. Perfil que hace fallar la validación fuera de PerfilInvalido -----


def perfil_con_cita(cita: str) -> str:
    datos = valido()
    datos["evidencia"]["aplicacion.tipo"] = {"fuente": "inferido", "archivos": [cita]}
    return yaml.safe_dump(datos, allow_unicode=True, sort_keys=False)


def test_2_una_cita_con_una_linea_gigante_es_perfil_invalido():
    with pytest.raises(perfil.PerfilInvalido, match="línea"):
        perfil.cargar(perfil_con_cita("app.py:" + "1" * 5000))


@pytest.mark.parametrize("texto", [
    "[" * 30000,
    "version: 1\nx: " + "{a: " * 2000 + "1" + "}" * 2000,
    # Los constructores de PyYAML también lanzan ValueError.
    "version: " + "1" * 5000,
    "version: 1\nx: 2020-13-45\n",
    "version: !!int abc\n",
    "version: !!float abc\n",
])
def test_2_un_yaml_que_hace_caer_al_cargador_es_perfil_invalido(texto):
    with pytest.raises(perfil.PerfilInvalido):
        perfil.cargar(texto)


@pytest.mark.parametrize("texto", [perfil_con_cita("app.py:" + "1" * 5000), "[" * 30000])
def test_2_check_paso_lo_rechaza_como_contenido(repo, texto):
    """Sin cambios en el paso no corre el análisis: no necesita los binarios."""
    repo.escribir(perfil.RUTA, texto)
    repo.preparar(perfil.RUTA)
    repo.commit("perfil")
    with pytest.raises(g.ContenidoRechazado):
        gate.revisar(repo.raiz, "HEAD", "HEAD")
    r = check_paso(repo.raiz, "--base", "HEAD", "--arbol", "HEAD")
    assert r.returncode == 1, r.stderr
    assert "no es válido" in resultado(r)["rechazo"]


# ----- 3. Importación de AGENTS.md según CommonMark -----


@pytest.mark.parametrize("texto", [
    "`\n@AGENTS.md\n`\n",  # code span de varias líneas (el caso de Codex)
    "``\n@AGENTS.md\n``\n",
    "Texto `\n@AGENTS.md\n` fin\n",
    "    @AGENTS.md\n",  # bloque de código indentado
    "# Claude\n\n  @AGENTS.md\n",  # indentado: podría ser el código de un ítem de lista
    "<!--\n\n@AGENTS.md\n\n-->\n",  # comentario HTML con líneas en blanco
    "<pre>\n\n@AGENTS.md\n\n</pre>\n",
    "```x`\n\n```\n\n@AGENTS.md\n\n```\n",  # ```x` no abre una valla; la segunda sí
    "- ```\n\n  @AGENTS.md\n\n  ```\n",  # valla dentro de un ítem de lista
    "[x]:\n@AGENTS.md\n",  # destino de una definición de enlace
    "@AGENTS.md\n===\n",  # título setext
    "---\n\n@AGENTS.md\n\n---\n",  # front matter
])
def test_3_un_agents_md_que_claude_code_no_importaria_no_cuenta(texto):
    assert gobernanza.tiene_importacion(texto) is False


@pytest.mark.parametrize("texto", [
    "@AGENTS.md\n",
    "@AGENTS.md",
    "# Claude\n@AGENTS.md\n",
    "# Claude\n\n@AGENTS.md  \n",
    "`x` y `y`\n\n@AGENTS.md\n",
    "```\n`\n```\n\n@AGENTS.md\n",
    "<!-- nota -->\n\n@AGENTS.md\n",
    "---\nx: 1\n---\n\n@AGENTS.md\n",
])
def test_3_un_agents_md_importado_cuenta(texto):
    assert gobernanza.tiene_importacion(texto) is True


def test_3_la_verificacion_no_acepta_la_importacion_en_un_code_span(repo):
    registro = instalar_gobernanza(repo)
    repo.escribir("CLAUDE.md", "`\n@AGENTS.md\n`\n")
    repo.preparar("AGENTS.md", "CLAUDE.md")
    problemas = gobernanza.verificar(repo.raiz, registro, g.arbol_del_indice(repo.raiz)).problemas
    assert any("CLAUDE.md" in p and "@AGENTS.md" in p for p in problemas)


# ----- 4. El filtro y la forma del programa -----

FORMAS = [
    '"basalto" {}', "'basalto' {}", "basalto.exe {}", "BASALTO.EXE {}",
    "/usr/local/bin/basalto {}", '& "C:\\Users\\x\\.local\\bin\\basalto.exe" {}',
    "C:\\tools\\basalto {}", "python -m basalto {}", "python3 -m basalto.cli {}",
    "uv run basalto {}", "uv run --project herramienta basalto {}", "$(which basalto) {}",
    "cd x && basalto {}",
]


@pytest.mark.parametrize("forma", FORMAS)
@pytest.mark.parametrize("orden", ["perfil reducir", "uninstall", "perfil 'reducir'",
                                   '"perfil" "reducir"', "perfil reducir --carpeta ."])
def test_4_el_filtro_niega_reducir_y_desinstalar_en_cualquier_forma(forma, orden):
    assert evasion.revisar_orden(forma.format(orden)) is not None


@pytest.mark.parametrize("orden", [
    "basalto perfil guardar --archivo perfil.yaml", "basalto perfil mostrar",
    '"basalto" perfil mostrar', "python -m basalto check", "echo reducir uninstall",
    "basalto check; echo perfil reducir",
])
def test_4_el_filtro_deja_pasar_lo_demas(orden):
    assert evasion.revisar_orden(orden) is None
