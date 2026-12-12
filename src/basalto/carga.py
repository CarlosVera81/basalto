"""Carga estricta de YAML para el perfil y las políticas (ADR-0009, puntos 1 y 10).

`yaml.safe_load` acepta un mapa con la misma clave dos veces y se queda con la última: lo que se
validaría ya no es el documento escrito. Aquí una clave repetida es un error, igual que los alias
(`*ancla`) y las claves de mezcla (`<<`), que hacen que un valor diga lo que dice otro lugar del
archivo. Las etiquetas de Python (`!!python/object`) ya las rechaza el cargador seguro.
"""

import yaml


class DocumentoInvalido(ValueError):
    """El texto no es un único documento YAML sin ambigüedades."""


def _linea(nodo) -> str:
    return f"línea {nodo.start_mark.line + 1}"


class _Cargador(yaml.SafeLoader):
    def compose_node(self, parent, index):
        if self.check_event(yaml.events.AliasEvent):
            evento = self.peek_event()
            raise DocumentoInvalido(
                f"línea {evento.start_mark.line + 1}: no se aceptan alias de YAML "
                f"(*{evento.anchor}); escribe el valor completo")
        return super().compose_node(parent, index)


def _mapa(cargador: _Cargador, nodo, deep: bool = False) -> dict:
    vistas = set()
    for clave_nodo, _ in nodo.value:
        if clave_nodo.tag == "tag:yaml.org,2002:merge":
            raise DocumentoInvalido(f"{_linea(clave_nodo)}: no se aceptan claves de mezcla (<<)")
        clave = cargador.construct_object(clave_nodo, deep=deep)
        try:
            repetida = clave in vistas
        except TypeError as e:  # una clave que es una lista o un mapa
            raise DocumentoInvalido(f"{_linea(clave_nodo)}: clave que no es texto") from e
        if repetida:
            raise DocumentoInvalido(f"{_linea(clave_nodo)}: la clave «{clave}» está repetida")
        vistas.add(clave)
    return yaml.SafeLoader.construct_mapping(cargador, nodo, deep=deep)


_Cargador.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapa)


def cargar_yaml(texto: str):
    """El único documento de `texto`; DocumentoInvalido si no es YAML válido o es ambiguo."""
    try:
        return yaml.load(texto, Loader=_Cargador)
    except DocumentoInvalido:
        raise
    # Los constructores de PyYAML lanzan ValueError con una fecha imposible (2020-13-45), un
    # !!int que no es número o uno de miles de dígitos; y es recursivo, así que miles de [ o {
    # agotan la pila. Todo eso también es un documento inválido (ADR-0009, punto 13).
    except (yaml.YAMLError, ValueError, TypeError, OverflowError) as e:
        raise DocumentoInvalido(f"no es YAML válido: {str(e)[:300]}") from e
    except RecursionError as e:
        raise DocumentoInvalido("no es YAML válido: está anidado demasiado hondo") from e


def volcar_yaml(datos) -> str:
    """YAML determinista (mismo orden, sin alias) para la configuración que se le pasa a
    Opengrep."""

    class _SinAlias(yaml.SafeDumper):
        def ignore_aliases(self, data):
            return True

    return yaml.dump(datos, Dumper=_SinAlias, sort_keys=False, allow_unicode=True, width=1000)
