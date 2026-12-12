"""El perfil del proyecto (ADR-0009, puntos 1, 3 a 5): esquema cerrado con mensajes precisos para
el agente, evidencia que apunta a archivos reales, reducciones y la unión con que se activan las
políticas."""

import copy

import pytest
import yaml

from basalto import perfil


def valido() -> dict:
    return {
        "version": 1,
        "aplicacion": {"tipo": "api_web", "exposicion": "internet"},
        "usuarios": {"autenticacion": "propia", "roles": ["cliente", "admin"]},
        "datos": ["personales"],
        "cumplimiento": [],
        "superficies": ["pagos"],
        "evidencia": {campo: {"fuente": "respondido", "archivos": []}
                      for campo in perfil.NUCLEO},
    }


def texto_perfil(**cambios) -> str:
    """Un perfil completo en YAML; `cambios` reemplaza claves del primer nivel."""
    datos = valido()
    datos.update(cambios)
    return yaml.safe_dump(datos, allow_unicode=True, sort_keys=False)


def errores(datos, **opciones) -> list[str]:
    with pytest.raises(perfil.PerfilInvalido) as e:
        perfil.validar(datos, **opciones)
    return e.value.errores


def con(datos: dict, ruta: str, valor) -> dict:
    datos = copy.deepcopy(datos)
    *padres, hoja = ruta.split(".")
    destino = datos
    for p in padres:
        destino = destino[p]
    destino[hoja] = valor
    return datos


def sin(datos: dict, ruta: str) -> dict:
    datos = copy.deepcopy(datos)
    *padres, hoja = ruta.split(".")
    destino = datos
    for p in padres:
        destino = destino[p]
    del destino[hoja]
    return datos


def test_un_perfil_completo_es_valido():
    assert perfil.validar(valido()) == valido()


@pytest.mark.parametrize("campo,valores", [
    ("aplicacion.tipo", perfil.TIPOS),
    ("aplicacion.exposicion", perfil.EXPOSICIONES),
    ("usuarios.autenticacion", perfil.AUTENTICACIONES),
])
def test_campos_de_un_valor_aceptan_los_suyos_y_nada_mas(campo, valores):
    for valor in valores:
        perfil.validar(con(valido(), campo, valor))
    (mensaje,) = errores(con(valido(), campo, "inventado"))
    assert mensaje.startswith(f"{campo}: 'inventado' no es válido")
    assert all(v in mensaje for v in valores)


@pytest.mark.parametrize("campo,valores", [
    ("datos", perfil.DATOS),
    ("cumplimiento", perfil.CUMPLIMIENTO),
    ("superficies", perfil.SUPERFICIES),
])
def test_listas_aceptan_sus_valores_y_rechazan_otros(campo, valores):
    perfil.validar(con(valido(), campo, list(valores)))
    perfil.validar(con(valido(), campo, []))
    assert errores(con(valido(), campo, ["inventado"]))[0].startswith(f"{campo}[0]:")
    assert "repetido" in errores(con(valido(), campo, [valores[0], valores[0]]))[0]
    assert "tiene que ser una lista" in errores(con(valido(), campo, valores[0]))[0]


@pytest.mark.parametrize("ruta", perfil.NUCLEO)
def test_cada_campo_del_nucleo_es_obligatorio(ruta):
    assert f"{ruta}: falta" in errores(sin(valido(), ruta))


@pytest.mark.parametrize("ruta", perfil.NUCLEO)
def test_cada_campo_del_nucleo_lleva_evidencia(ruta):
    datos = valido()
    del datos["evidencia"][ruta]  # las claves de la evidencia llevan punto: no se anidan
    assert f"evidencia.{ruta}: falta" in errores(datos)
    assert "evidencia: falta" in errores(sin(valido(), "evidencia"))[0]


@pytest.mark.parametrize("ruta,clave", [
    ("", "nivel_de_riesgo"),
    ("aplicacion", "stack"),
    ("usuarios", "sso"),
])
def test_claves_desconocidas_se_rechazan(ruta, clave):
    datos = valido()
    (datos[ruta] if ruta else datos)[clave] = "x"
    nombre = f"{ruta}.{clave}" if ruta else clave
    assert any(e.startswith(f"{nombre}: clave desconocida") for e in errores(datos))


def test_claves_desconocidas_en_la_evidencia():
    datos = valido()
    datos["evidencia"]["stack"] = {"fuente": "inferido", "archivos": ["a.py"]}
    datos["evidencia"]["datos"]["nota"] = "x"
    mensajes = errores(datos)
    assert any(e.startswith("evidencia.stack: clave desconocida") for e in mensajes)
    assert any(e.startswith("evidencia.datos.nota: clave desconocida") for e in mensajes)


@pytest.mark.parametrize("version", [2, True, "1", None])
def test_version_tiene_que_ser_1(version):
    assert "version: tiene que ser 1" in errores(con(valido(), "version", version))


def test_roles():
    perfil.validar(con(valido(), "usuarios.roles", []))
    assert "máximo es 10" in errores(con(valido(), "usuarios.roles",
                                         [f"r{i}" for i in range(11)]))[0]
    assert "máximo es 40" in errores(con(valido(), "usuarios.roles", ["x" * 41]))[0]
    assert "una sola línea" in errores(con(valido(), "usuarios.roles", ["a\nb"]))[0]
    assert "repetido" in errores(con(valido(), "usuarios.roles", ["a", "a"]))[0]
    assert "no vacío" in errores(con(valido(), "usuarios.roles", [""]))[0]


def test_borrador_no_exige_el_nucleo_pero_valida_lo_que_trae():
    parcial = {"version": 1, "aplicacion": {"tipo": "cli"},
               "evidencia": {"aplicacion.tipo": {"fuente": "inferido", "archivos": ["a.py:1"]}}}
    assert perfil.validar(parcial, borrador=True) == parcial
    assert errores(parcial)  # completo, falta casi todo
    assert errores(con(parcial, "aplicacion.tipo", "web"), borrador=True)[0].startswith(
        "aplicacion.tipo:")
    assert "version: tiene que ser 1" in errores({"datos": []}, borrador=True)


def test_un_valor_inferido_necesita_archivos_y_uno_respondido_no():
    datos = con(valido(), "evidencia.datos", {"fuente": "inferido", "archivos": []})
    assert "un valor inferido necesita al menos un archivo" in errores(datos)[0]
    assert errores(con(valido(), "evidencia.datos", {"fuente": "intuido", "archivos": []}))
    assert "evidencia.datos.fuente: falta" in errores(
        con(valido(), "evidencia.datos", {"archivos": []}))


@pytest.fixture
def con_archivo(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "main.py").write_text("a = 1\nb = 2\nc = 3", encoding="utf-8")
    return tmp_path


def _cita(cita: str) -> dict:
    return con(valido(), "evidencia.datos", {"fuente": "inferido", "archivos": [cita]})


@pytest.mark.parametrize("cita", ["app/main.py:3", "app/main.py:1", "app/main.py"])
def test_la_evidencia_apunta_a_lineas_que_existen(con_archivo, cita):
    perfil.validar(_cita(cita), repo=con_archivo)


@pytest.mark.parametrize("cita,mensaje", [
    ("app/main.py:4", "el archivo tiene 3 líneas"),
    ("app/main.py:0", "las líneas se cuentan desde 1"),
    ("app/otro.py:1", "el archivo no existe"),
    ("app", "el archivo no existe"),
    ("../fuera.py", "relativa a la raíz"),
    ("/etc/passwd", "relativa a la raíz"),
    ("C:/Windows/win.ini", "relativa a la raíz"),
    (".git/config:1", "fuera de .git"),
    ("app\\main.py:1", "usa / como separador"),
    ("", "«ruta:línea» o «ruta»"),
])
def test_la_evidencia_que_no_apunta_al_repositorio_se_rechaza(con_archivo, cita, mensaje):
    (error,) = errores(_cita(cita), repo=con_archivo)
    assert error.startswith("evidencia.datos.archivos[0]:")
    assert mensaje in error


def test_sin_repositorio_no_se_comprueban_los_archivos():
    """El gate valida el perfil sin el disco: un archivo citado puede borrarse después."""
    perfil.validar(_cita("no/existe.py:99"))


@pytest.mark.parametrize("contexto,mensaje", [
    ("\n".join(["x"] * 16), "16 líneas"),
    ("x" * 1501, "1501 caracteres"),
    ("Antes\n```\nprint(1)\n```", "bloques de código"),
    ("~~~\nx\n~~~", "bloques de código"),
    ("Hola\n@AGENTS.md", "no puede llevar el carácter @"),
    ("Hola\n   @docs/secreto.md", "no puede llevar el carácter @"),
    # Claude Code importa @ruta también en medio de una línea (ADR-0009, punto 13).
    ("Ver la documentación en @docs/payload.md", "no puede llevar el carácter @"),
    ("Escribe a soporte@ejemplo.cl", "no puede llevar el carácter @"),
    # ADR-0019, punto 6: arrobas de otros alfabetos, que NFKC convierte en @.
    ("Ver \uff20docs/payload.md", "no puede llevar el carácter @"),
    ("Ver \ufe6bdocs/payload.md", "no puede llevar el carácter @"),
    ("Abre <!-- un comentario", "comentarios HTML"),
    ("y lo cierra -->", "comentarios HTML"),
    ("<!-- basalto:fin -->", "comentarios HTML"),
    ("campana \x07", "caracteres de control"),
])
def test_restricciones_del_contexto(contexto, mensaje):
    assert any(mensaje in e for e in errores(con(valido(), "contexto", contexto)))


def test_contexto_valido():
    texto = "\n".join(f"Línea {i}: los pedidos llegan por la API de ventas." for i in range(15))
    texto += "\n"
    perfil.validar(con(valido(), "contexto", texto))
    assert errores(con(valido(), "contexto", ["no", "texto"]))


def test_dependencias_sin_cobertura():
    perfil.validar(con(valido(), "dependencias_sin_cobertura",
                       [{"nombre": "@aws-sdk/client-s3", "motivo": "sube archivos a S3"}]))
    mensajes = errores(con(valido(), "dependencias_sin_cobertura",
                           [{"nombre": "pyjwt"}, {"nombre": "x", "motivo": "y", "cve": "z"}]))
    assert any(e.startswith("dependencias_sin_cobertura[0].motivo") for e in mensajes)
    assert any(e.startswith("dependencias_sin_cobertura[1].cve: clave desconocida")
               for e in mensajes)


def test_varios_errores_salen_juntos():
    datos = con(con(valido(), "aplicacion.tipo", "web"), "datos", ["salud"])
    assert len(errores(datos)) == 2


# ----- Carga del YAML -----


def test_cargar_un_perfil_en_yaml():
    assert perfil.cargar(texto_perfil()) == valido()


@pytest.mark.parametrize("texto,mensaje", [
    ("version: 1\ndatos: []\ndatos: [personales]\n", "repetida"),
    ("version: 1\nbase: &a [pagos]\nsuperficies: *a\n", "alias"),
    ("version: 1\nx: &a {tipo: cli}\naplicacion:\n  <<: *a\n", "alias"),
    ("version: 1\naplicacion: {tipo: [\n", "no es YAML válido"),
    ("- version: 1\n", "tiene que ser un mapa"),
    ("version: 1\n---\nversion: 1\n", "no es YAML válido"),
    ("version: 1\ncontexto: !!python/object:os.system x\n", "no es YAML válido"),
])
def test_cargar_rechaza_yaml_ambiguo_o_invalido(texto, mensaje):
    with pytest.raises(perfil.PerfilInvalido) as e:
        perfil.cargar(texto)
    assert mensaje in str(e.value)


def test_cargar_rechaza_claves_de_mezcla():
    texto = "version: 1\naplicacion:\n  <<: {tipo: cli}\n"
    with pytest.raises(perfil.PerfilInvalido, match="mezcla"):
        perfil.cargar(texto, borrador=True)


def test_un_no_de_yaml_no_cuela_como_valor():
    """YAML 1.1 lee `no` como falso: el valor deja de ser un texto válido."""
    with pytest.raises(perfil.PerfilInvalido, match=r"aplicacion.tipo"):
        perfil.cargar(texto_perfil().replace("tipo: api_web", "tipo: no"))


def test_cargar_tiene_tope_de_tamano():
    with pytest.raises(perfil.PerfilInvalido, match="KiB"):
        perfil.cargar("version: 1\n" + "# x\n" * 20000)


# ----- Reducciones (punto 3) y unión (punto 4) -----


@pytest.mark.parametrize("ruta,valor,esperado", [
    ("datos", [], "datos: se quitó personales"),
    ("cumplimiento", [], "cumplimiento: se quitó ley_21719"),
    ("superficies", ["llm"], "superficies: se quitó pagos"),
    ("usuarios.roles", ["cliente"], "usuarios.roles: se quitó admin"),
    ("usuarios.autenticacion", "externa", "usuarios.autenticacion: cambió de propia a externa"),
    ("aplicacion.exposicion", "red_interna", "aplicacion.exposicion: bajó de internet a "
                                             "red_interna"),
])
def test_reducciones(ruta, valor, esperado):
    anterior = con(valido(), "cumplimiento", ["ley_21719"])
    nuevo = con(anterior, ruta, valor)
    assert perfil.reducciones(anterior, nuevo) == [esperado]
    assert perfil.es_reduccion(anterior, nuevo)


def test_cambiar_la_autenticacion_desde_ninguna_tambien_es_reduccion():
    """Una política puede activarse con `autenticacion: [ninguna]`; cambiarla la apagaría."""
    anterior = con(valido(), "usuarios.autenticacion", "ninguna")
    assert perfil.es_reduccion(anterior, valido())


def test_bajar_de_red_interna_a_local_es_reduccion():
    anterior = con(valido(), "aplicacion.exposicion", "red_interna")
    assert perfil.es_reduccion(anterior, con(valido(), "aplicacion.exposicion", "local"))


def test_quitar_el_perfil_es_reduccion():
    assert perfil.reducciones(valido(), None) == ["se quitó el perfil"]


@pytest.mark.parametrize("ruta,valor", [
    ("datos", ["personales", "tarjetas"]),
    ("superficies", ["pagos", "llm"]),
    ("usuarios.roles", ["cliente", "admin", "soporte"]),
    ("contexto", "Otro contexto."),
    ("evidencia.datos", {"fuente": "inferido", "archivos": ["a.py:1"]}),
])
def test_agregar_o_cambiar_lo_que_no_activa_no_es_reduccion(ruta, valor):
    assert perfil.reducciones(valido(), con(valido(), ruta, valor)) == []


def test_cambiar_el_tipo_es_reduccion():
    """ADR-0010, punto 4: el tipo activa directrices; de app_web a cli quitaría las de la web."""
    assert perfil.reducciones(valido(), con(valido(), "aplicacion.tipo", "cli")) == [
        "aplicacion.tipo: cambió de api_web a cli"]
    maximo = perfil.maximo(valido(), con(valido(), "aplicacion.tipo", "app_web"))
    assert maximo["aplicacion"]["tipo"] == ["api_web", "app_web"]
    assert perfil.reducciones(maximo, valido()) == ["aplicacion.tipo: se quitó app_web"]
    assert perfil.validar_maximo(maximo) == maximo


def test_un_maximo_sin_tipo_de_antes_de_la_fase_e_vale():
    maximo = perfil.maximo(valido())
    del maximo["aplicacion"]["tipo"]
    assert perfil.validar_maximo(maximo) == maximo


def test_subir_la_exposicion_o_partir_sin_perfil_no_es_reduccion():
    local = con(valido(), "aplicacion.exposicion", "local")
    assert not perfil.es_reduccion(local, valido())
    assert not perfil.es_reduccion(None, valido())
    assert not perfil.es_reduccion(None, None)


@pytest.mark.parametrize("roles,derivados", [
    (["admin"], set()),
    (["admin", "anonimo"], {"anonimo"}),
    (["cliente", "admin"], {"varios"}),
    (["cliente", "admin", "anonimo"], {"varios", "anonimo"}),
])
def test_activacion_por_tipo_exposicion_y_roles(roles, derivados):
    """ADR-0010, punto 4: `varios` son dos o más roles sin contar `anonimo`."""
    activacion = perfil.activacion(con(valido(), "usuarios.roles", roles))
    assert activacion["roles"] == derivados
    assert activacion["tipo"] == {"api_web"}
    assert activacion["exposicion"] == {valido()["aplicacion"]["exposicion"]}
    assert set(activacion) == set(perfil.CONDICIONES)
    assert perfil.activacion(None) == {clave: frozenset() for clave in perfil.CONDICIONES}
