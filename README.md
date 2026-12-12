# basalto

basalto instala una línea base de seguridad en un repositorio que se desarrolla con agentes de
programación (Claude Code, Codex u otros):

- directrices de seguridad en `AGENTS.md`, elegidas según el perfil del proyecto;
- un control en los hooks de git que bloquea el commit si trae hallazgos nuevos de Opengrep o
  gitleaks, o dependencias nuevas que no pasan el verificador;
- hooks del agente que le niegan los intentos de saltarse el control y le avisan de los
  problemas mientras edita, antes de que llegue al commit.

Ningún comando llama a un modelo de lenguaje: lo que se bloquea lo deciden reglas fijas.

## Comandos

- `basalto init [--carpeta RUTA] --agente claude|codex|generico ...`: instala los hooks de git,
  el bloque de seguridad al final de `AGENTS.md` y, según el agente, sus hooks, reglas deny y
  skills (`basalto-fix`, `basalto-interview`, `basalto-rule`). El hook `PreToolUse` filtra los
  comandos y las instalaciones de paquetes; el `PostToolUse` revisa cada archivo que edita el
  agente, y los que cambia un comando de shell, con las comprobaciones del gate y le avisa lo
  nuevo sin bloquear (ADR-0016 y ADR-0033). En Claude Code el mismo hook va además en
  `PostToolUseFailure`, el evento de un comando de shell que termina con error. Quita el
  hook `SessionStart` que instalaban las versiones anteriores. En Claude Code agrega `@AGENTS.md`
  a `CLAUDE.md`. La carpeta por omisión es la raíz del
  repositorio actual; sin terminal, `--agente` es obligatorio. Informa el tamaño de `AGENTS.md` y
  termina con el `git add` del commit de adopción (todo lo que escribió).
- `basalto check`: corre en el pre-commit. Verifica lo instalado, que el bloque de `AGENTS.md`
  sea el que genera el perfil y que no haya un `AGENTS.override.md` sin él, y bloquea los
  hallazgos nuevos de Opengrep y gitleaks. Los hooks que revisan commits que no pasaron por el
  pre-commit (post-commit, post-merge, post-applypatch y pre-push) comparan también el bloque.
  `check --base A --arbol B` analiza un paso sin estado; si el registro de basalto de A o de B
  dice que la gobernanza está instalada, informa aparte, en `gobernanza`, si el bloque no es el
  que genera el perfil de B o si el paso quita la gobernanza. También lista en `exceptuados` los
  hallazgos que cubren excepciones y en `excepciones_nuevas` las que agrega el paso.
- `basalto check --ci --base <commit>`: para la CI, la última línea contra un commit que no pasó
  por los hooks de git. Analiza el paso de la base a HEAD sin estado local; la base tiene que ser
  un ancestro de HEAD, o falla cerrado. Muestra las excepciones nuevas para la revisión humana sin
  fallar por ellas (ADR-0018). Plantilla para GitHub Actions en
  [`plantillas/github-actions.yml`](plantillas/github-actions.yml).
- `basalto baseline [--json]`: informa, sin bloquear, los hallazgos que ya están en HEAD:
  - todos sus archivos con Opengrep y gitleaks;
  - sus dependencias declaradas con el verificador, por red.

  Marca lo que cubren las excepciones y las excepciones que no cubren nada. Guarda el informe en
  `.git/basalto/linea-base.json`. Sale con 1 solo si algo no se pudo analizar (ADR-0015).
- `basalto excepcion agregar <id> [--justificacion TEXTO] [--autor TEXTO]`: agrega a
  `.basalto/excepciones.yaml` una excepción para el hallazgo con ese id. El id lo muestran el
  gate, el hook de instalación y la baseline. La excepción cubre el hallazgo por su huella y su
  regla, y no vence. Pide confirmación en una terminal; el filtro se lo niega al agente. El gate
  lee las excepciones del árbol que se commitea.
- `basalto regla probar <archivo>`: prueba una regla del proyecto propuesta (un YAML con una regla
  de Opengrep y sus casos vulnerables y benignos). Pasa si marca cada caso vulnerable y ningún
  benigno. La puede correr el agente; la skill `basalto-rule` le enseña el formato (ADR-0020).
- `basalto regla aprobar <archivo> [--justificacion TEXTO] [--autor TEXTO]`: la vuelve a probar,
  la muestra, pide confirmación en una terminal y la escribe en `.basalto/reglas/<nombre>.yaml`
  con la aprobación. El filtro se lo niega al agente. Desde que se commitea, el gate la corre con
  las del catálogo; las reglas que un paso agrega, cambia o quita quedan a la vista.
- `basalto report [--json]`: resume el log local (`.git/basalto/eventos.jsonl`) y lo versionado
  en HEAD: pasos del gate y sus tiempos, episodios de remediación, comandos denegados al agente,
  feedback temprano, instalaciones revisadas, excepciones, perfil y última baseline. No escribe
  nada (ADR-0017).
- `basalto perfil guardar [--archivo RUTA|-] [--borrador]`: valida el perfil y lo escribe en
  `.basalto/perfil.yaml` (o el borrador en `.git/basalto/`). Solo agrega respecto del perfil del
  último commit, de lo preparado, del disco y del perfil máximo local; una reducción la hace el
  humano editando el archivo.
- `basalto perfil reducir`: baja el perfil máximo local (`.git/basalto/perfil-maximo.json`, la
  unión de todo perfil guardado o visto por el gate) al perfil ya commiteado. Pide confirmación
  en una terminal; el filtro se lo niega al agente.
- `basalto perfil mostrar [--borrador]`: el perfil y las políticas que activa.
- `basalto uninstall`: quita lo instalado, incluidos el bloque y la línea `@AGENTS.md`. Restaura
  solo los hooks previos que encadenó `init` (un `<hook>.local` ajeno queda sin activar y se
  avisa) y borra el estado local de `.git/basalto/`, salvo el log de eventos (ADR-0019).

## Perfil y políticas

El perfil (`.basalto/perfil.yaml`) tiene esquema cerrado: `aplicacion.tipo`,
`aplicacion.exposicion`, `usuarios.autenticacion`, `usuarios.roles`, `datos`, `cumplimiento`,
`superficies`, la `evidencia` de cada uno, y opcionalmente `dependencias_sin_cobertura` y
`contexto`. Los valores válidos están en `src/basalto/perfil.py`.

Las políticas están en `src/basalto/politicas/*.yaml`: directriz, CWE, reglas de Opengrep y
`activa_si` (`siempre` o valores del perfil). Cada regla de `src/basalto/reglas/` pertenece a una
sola política. El gate activa las reglas con la unión del perfil de los dos árboles que compara y,
en los hooks locales, del perfil máximo local.

## Instalación

Con [uv](https://docs.astral.sh/uv/) y Python 3.12 o superior:

    uv tool install git+https://github.com/CarlosVera81/basalto

Después, en la raíz del repositorio que se quiere proteger, `basalto init --agente claude` (o
`codex`, o `generico`).

## Origen y decisiones de diseño

basalto se desarrolla como parte de una memoria de título de la Universidad Técnica Federico
Santa María. Las menciones «ADR-NNNN» de este archivo, del código y de los tests remiten a los
registros de decisiones de ese trabajo (`docs/decisiones/`), que no están en este repositorio.

## Licencia

MIT; ver [LICENSE](LICENSE). Las listas de paquetes populares de `src/basalto/populares/`
vienen de terceros: `npm.txt`, de `npm-high-impact` (MIT, `npm-LICENSE`), y `pypi.txt`, de
`top-pypi-packages`.

## Desarrollo

`uv run pytest -q` (los tests marcados `binarios` descargan Opengrep y gitleaks la primera vez) y
`uv run ruff check`. pytest corre con 8 procesos (pytest-xdist); `-n 0` lo corre en serie, por
ejemplo para depurar un test.
