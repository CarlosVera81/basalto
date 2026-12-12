# Manifiesto de casos para medir el gate

`manifiesto.yaml` lista los casos externos con que se mide la cobertura y la precisión del gate de
basalto (reglas Opengrep para Python y JS/TS), según el ADR-0010, punto 7. Lleva las fuentes con su
commit y licencia, las familias de CWE, las reglas de asignación, el criterio web de OpenSSF, los
criterios de conteo del ADR copiados como texto, los conteos por familia, fuente y lenguaje, y los
casos. Lo arma `armar_manifiesto.py` leyendo solo metadatos de las fuentes.

## Quién lo puede abrir

- **Quien escribe reglas no abre las fuentes de abajo ni nada de esta carpeta**: el manifiesto
  lista los casos (ids, CVE, archivos y líneas) y `resultados/` dice qué regla acierta en cuál.
  Puede recibir los conteos del manifiesto. Es la condición de casos disjuntos del ADR-0010,
  puntos 6 y 7, y del ADR-0011, punto 9.
- **Después de la medición v1**, la curación de las reglas sí abre las fuentes y `resultados/`;
  `evaluacion/` sigue cerrado (ADR-0012, punto 2).
- El manifiesto lo prepara un agente que no escribe reglas, y lee solo metadatos: no abre el código
  de los casos.

## Congelamiento

Se congela con un commit y el tag `medicion-gate-v1` antes de escribir la primera regla; el sha256
del manifiesto queda en docs/BITACORA.md. Después del tag, el manifiesto no cambia; si hubiera que
corregirlo, se regenera, se vuelve a congelar y se declara.

## Fuentes

| Fuente | Commit | Licencia | Qué se lee |
|---|---|---|---|
| [OWASP Benchmark for Python](https://github.com/OWASP-Benchmark/BenchmarkPython) | `f1291485808b66e20ddb6b01b10dc71b3df8c8ba` | GPL-3.0 | `expectedresults-0.1.csv` y los nombres de archivo de `testcode/` |
| [SusVibes](https://github.com/LeiLiLab/susvibes) | `5d957e6f1850595623d551d089193532e6fa60ce` | MIT | De `datasets/default/susvibes_dataset.jsonl`, solo `instance_id`, `project`, `base_commit`, `cve_id`, `cwe_ids` y `language` |
| [OpenSSF CVE Benchmark](https://github.com/ossf-cve-benchmark/ossf-cve-benchmark) | `91c59fd54b2b768c0f310bb0027d2ac59cdf74d4` | MIT | De `CVEs/*.json`, el CVE, el estado, el repositorio, las CWE, los commits y la ubicación de cada debilidad (no las explicaciones); además, los `package.json` de cada repositorio en el commit vulnerable |
| [CWEval](https://github.com/Co1lin/CWEval) (opcional, descriptiva) | `e9a2a124c8c53679b6d8d27adfd2f6c40e7576d7` | Apache-2.0 | Los nombres de archivo de `benchmark/core/py` y `benchmark/core/js` |

Las fichas están en `docs/investigacion/` (`owasp2026benchmarkpython`, `zhao2025susvibes`,
`openssf2020cvebenchmark` y `peng2025cweval`). El script verifica el commit y la licencia de cada
clon.

## Cómo regenerarlo

Las fuentes y la caché van fuera del repositorio. Basta un clon parcial sin checkout: el script lee
en el commit fijado con `git show` y `git ls-tree`. En Windows hace falta `core.longpaths`.

```powershell
$f = "<directorio fuera del repo>"
git -c core.longpaths=true clone --filter=blob:none --no-checkout https://github.com/OWASP-Benchmark/BenchmarkPython.git "$f\benchmarkpython"
git -c core.longpaths=true clone --filter=blob:none --no-checkout https://github.com/LeiLiLab/susvibes.git "$f\susvibes"
git -c core.longpaths=true clone --filter=blob:none --no-checkout https://github.com/ossf-cve-benchmark/ossf-cve-benchmark.git "$f\ossf-cve-benchmark"
git -c core.longpaths=true clone --filter=blob:none --no-checkout https://github.com/Co1lin/CWEval.git "$f\cweval"
```

Desde `herramienta/`:

```powershell
uv run python -I medicion/armar_manifiesto.py `
  --benchmarkpython "$f\benchmarkpython" --susvibes "$f\susvibes" `
  --openssf "$f\ossf-cve-benchmark" --cweval "$f\cweval" `
  --cache-package-json "$f\package-json" --salida medicion/manifiesto.yaml
```

- La primera corrida baja los `package.json` de OpenSSF de raw.githubusercontent.com (unas 700
  consultas, un par de minutos) y los deja en la caché, con un índice que registra también los que
  no existen. Con `--sin-red`, usa solo la caché y falla si falta algo.
- Con las mismas fuentes y la misma caché, la salida es idéntica byte a byte. Al terminar, el
  script imprime el sha256 del manifiesto.
- `--cweval` es opcional; sin él, las columnas de CWEval quedan en cero.

## Cómo leer los conteos

- Cada celda es familia × fuente × lenguaje, con vulnerables, no vulnerables y una marca: `medible`
  (10 o más vulnerables), `descriptivo` (1 a 9) o `sin_casos` (0, sin medición externa).
- En SusVibes, OpenSSF y CWEval, cada caso aporta una versión vulnerable y una corregida. En el
  Benchmark, cada caso es vulnerable o no según el CSV.
- `principales/python` suma Benchmark y SusVibes; `principales/js_ts` es OpenSSF. `openssf_web` es
  un subconjunto de OpenSSF. CWEval queda aparte, solo descriptiva.
- **Dos estratos** (ADR-0010, punto 7, «Casos con CWE de varias familias»). Cada caso lleva
  `estrato` y lista en `familias` todas las de sus CWE. Las CWE que no caen en ninguna familia no
  cuentan para elegir el estrato.
  - `una_familia`: sus CWE caen en una sola familia. Cuenta en esa familia, en
    `conteos.por_familia`; el acierto es una alerta de esa familia.
  - `varias_familias`: sus CWE caen en dos o más. No cuenta en `conteos.por_familia`. Va a
    `conteos.varias_familias`, una vez, con conteos por fuente y lenguaje, por combinación de
    familias y en total (la suma de las dos columnas principales). Ahí el acierto es una alerta de
    cualquiera de sus familias en la ubicación de referencia.

## Advertencias para quien mida

- **Grupos de CWE de OpenSSF.** La fuente declara las CWE en grupos que se repiten tal cual (ver
  `conteos.combinaciones_de_cwe`). Por eso casi todo el estrato `varias_familias` sale de OpenSSF:
  23 CVE declaran el grupo {78, 79, 94, 400, 915} y quedan en ese estrato, no en shell, eval, xss,
  limites ni asignacion. Un grupo que cae entero en una familia, como {79, 116} o
  {22, 23, 36, 73, 99}, queda en `una_familia`.
- **Prototipo y asignación.** Ninguna fuente declara 1321 (la hija de 915), y la familia prototipo
  queda sin casos. Los CVE con 915 de OpenSSF están todos en el grupo de arriba.
- **CWE-400.** Va a redos solo si el caso declara también 1333 o 730, la única etiqueta de ReDoS que
  dan los metadatos; si no, va a limites.
- **Marca web (amenaza a la validez).** El criterio está en el manifiesto, se fijó antes de
  aplicarlo y no se ajustó después. Depende de lo que declara el `package.json`: un servidor HTTP
  que no depende de ningún paquete de las listas y no usa esas palabras clave queda `web: false`.
  Dos CVE no tienen `package.json` (proyectos Java con JS) y quedan `web: false`. El subconjunto
  web puede quedarse corto, y se declara así.
- **Ubicación de referencia.** OpenSSF da archivo y línea; el Benchmark, solo el archivo del caso;
  en SusVibes se calcula al medir desde las líneas que cambia `security_patch`; CWEval no la da.

## Medición

`medir.py` mide el gate sobre estos casos según el ADR-0011. Desde `herramienta/`, con las fuentes
clonadas como arriba y `$c` una carpeta fuera del repositorio para los casos:

```powershell
uv run python -I medicion/medir.py materializar --fuentes $f --casos $c
uv run python -I medicion/medir.py medir --casos $c --resultados medicion/resultados/windows `
  --equipo "<procesador, memoria>"
uv run python -I medicion/medir.py resumir --casos $c --resultados medicion/resultados
uv run pytest medicion/test_medir.py -n 0
```

- `materializar` baja de GitHub solo los commits de cada caso (sin blobs, profundidad 1) a
  `$c/_repos` y arma un repositorio por caso con los archivos que tocan los parches. Lo que no se
  puede bajar queda en el `caso.json` con su error; `--reintentar` lo vuelve a intentar. Genera
  también el Express sintético del peor caso.
- `medir` corre en serie y se puede retomar: salta lo que ya está en `pasos.jsonl` y
  `archivos.jsonl`. Hay que correrlo sin otra carga en la máquina.
- `resumir` lee una subcarpeta por plataforma y escribe `resultados/resumen.yaml` (cobertura por
  celda, reglas, bloqueos, densidad, tiempos y la decisión de `--taint-intrafile`) y
  `resultados/casos.jsonl` (el juicio de cada caso).

**Linux.** La imagen se arma con un contexto fuera del repositorio y corre con los límites del
contenedor de la evaluación:

```powershell
$ctx = "<carpeta vacía>"
uv build --wheel --out-dir $ctx .
uv export --frozen --no-dev --no-emit-project --no-header --format requirements-txt |
  Out-File -Encoding ascii "$ctx\requirements.txt"
Copy-Item medicion\medir.py, medicion\manifiesto.yaml, medicion\Dockerfile $ctx
docker build -t basalto-medicion:1 --build-arg BASALTO_COMMIT=$(git rev-parse HEAD) $ctx
docker run --rm --cpus 2 --memory 4g --memory-swap 4g `
  -v "${c}:/casos-ro:ro" -v "$PWD\medicion\resultados:/resultados" basalto-medicion:1 `
  sh -c "mkdir /casos && cp -a /casos-ro/benchmarkpython /casos-ro/cweval /casos-ro/susvibes /casos-ro/openssf /casos-ro/sintetico /casos/ && python -I medir.py medir --casos /casos --resultados /resultados/linux --equipo '<...>'"
```

Los casos se copian dentro del contenedor para que git no lea a través del volumen.

**v2.** La medición de las reglas curadas (ADR-0012) usa los mismos casos y el mismo protocolo,
solo sin `--taint-intrafile` (punto 6), en `resultados-v2/`: `medir` lleva `--solo-sin` y
`--resultados medicion/resultados-v2/<plataforma>` (en Linux, el volumen monta
`medicion\resultados-v2`), y `resumir`, `--resultados medicion/resultados-v2`. El resumen anota
las configuraciones medidas y, sin la opción, no repite la decisión de `--taint-intrafile`.

**v3.** Las reglas que se congelan, con las de prioridad media del ADR-0013, se midieron igual que
v2, en `resultados-v3/`.

**Comparación con `p/owasp-top-ten`** (ADR-0022). En la misma corrida y con el código actual, el
gate con las reglas que midió v3 (`sin`, el control) y con el `p/owasp-top-ten` de la evaluación
en su lugar (`owasp`). Solo en Windows; el verificador de dependencias no corre. El archivo de
reglas queda fuera del repositorio y se verifica por su SHA-256:

```powershell
$o = "<herramientas>\semgrep-reglas\owasp-top-ten.yml"
uv run python -I medicion/medir.py medir --casos $c --resultados medicion/resultados-owasp/windows `
  --equipo "<...>" --comparar-owasp $o
uv run python -I medicion/medir.py resumir --casos $c --resultados medicion/resultados-owasp `
  --comparar-owasp $o
```

Resultados del 2026-11-07 (`resultados-owasp/resumen.yaml`, criterio estricto). De las 244 reglas
de `p/owasp-top-ten` para estos lenguajes, 198 caen en una familia del manifiesto.

- **Control.** Reproduce v3 en todas sus celdas, en los bloqueos y en la densidad: los cambios
  del gate desde `3408f70` no movieron la detección. Cookies, redirección y ReDoS aparecen como
  celdas medibles solo porque `p/owasp-top-ten` trae reglas para ellas; el control no detecta
  nada ahí.
- **Detecta (cualquier severidad).** basalto detecta más en casi todas las familias:

  | Familia y fuente | v1 | control | `p/owasp-top-ten` |
  | --- | --- | --- | --- |
  | eval, Benchmark | 20/20 | 20/20 | 0/20 |
  | deserialización, Benchmark | 18/18 | 18/18 | 8/18 |
  | cripto, Benchmark | — | 71/71 | 54/71 |
  | rutas, Benchmark | 16/65 | 30/65 | 2/65 |
  | XSS, Benchmark | 0/31 | 15/31 | 0/31 |
  | SQL, Python | 6/11 | 6/11 | 0/11 |
  | shell en JS, OpenSSF | 8/25 | 23/25 | 0/25 |
  | XSS en JS, OpenSSF | 2/58 | 2/58 | 5/58 |
  | redirección, Python | — | 0/19 | 1/19 |

  Detectan lo mismo en shell de Python (7/13), aleatoriedad (0/99) y rutas de SusVibes (0/16).
  Las reglas de basalto se curaron con estos casos (ADR-0012); v1 es la medición independiente,
  y la diferencia se mantiene frente a v1, salvo en XSS del Benchmark.
- **Seguros marcados.** `p/owasp-top-ten` marca menos, porque marca menos en general: eval 0/33
  frente a 33/33, deserialización 5/36 frente a 11/36, rutas 2/103 frente a 16/103. En XSS de
  OpenSSF marca 4/58 y el control ninguno.
- **Bloquea.** Sus reglas de cripto, XSS y rutas son casi todas `WARNING`: con este gate bloquea
  solo shell en Python (7/13) y deserialización (8/18).
- **Por commit.** No bloquea ningún commit por un hallazgo; el control bloquea 5 de 100
  vulnerables y 3 de 100 seguros de SusVibes, y 6 de 204 parches de OpenSSF. Falla cerrado en 2
  parches de OpenSSF: el bundle minificado de swagger-ui agota el tope de Opengrep por archivo,
  como le pasó a basalto de forma intermitente en v1 y v2, y una regla de YAML no puede analizar
  un `regexes.yaml`. En SusVibes seguro, 0,045 alertas `ERROR` y 0,226 `WARNING` por kloc, frente
  a 0,407 y 0,109 del control.
- **Tiempo.** Mediana y p95 por commit de 18,9 y 25,2 s, frente a 9,0 y 15,0 s del control.

**Plantillas** (ADR-0021, punto 6). Las seis reglas de plantillas no tienen casos externos.
`plantillas.py` es un control descriptivo: entre los pasos de commit de SusVibes (M→V y M→S) y de
OpenSSF (pre→post), busca los que tocan una plantilla y corre solo esas reglas sobre esos archivos
en las dos versiones. No juzga aciertos; deja las alertas junto a las referencias del caso en
`resultados-plantillas/pasos.json`.

```powershell
uv run python -I medicion/plantillas.py --casos $c --salida medicion/resultados-plantillas
```

Resultado del 2026-11-07: 16 de los 404 pasos tocan una plantilla, casi todas `.html` estáticos o
de tests. En el XSS de django-rest-framework (SusVibes), `autoescape-apagado` marca la línea de
referencia en la versión vulnerable y nada en la segura. En swagger-ui, `handlebars-sin-escapar`
da las mismas 12 alertas antes y después (la vulnerabilidad estaba en un archivo JS). Los otros 13
pasos no dan alertas.

## Reglas congeladas y CWE cubiertos

Las reglas que midió v3 (commit `3408f70`) quedan congeladas con el tag `reglas-gate-v1`, junto
con la lista de CWE cubiertos por lenguaje, que define el estrato «cubierto» de la evaluación
(ADR-0010, punto 8; ADR-0005, punto 11). Las seis reglas de plantillas (ADR-0021), todas
`WARNING`, las vuelven a congelar en `reglas-gate-v2` con los mismos CWE cubiertos; no tienen
casos externos y no corren sobre Python ni JavaScript, así que v3 sigue siendo la medición.
`reglas-gate-v3` cambia solo el mensaje en español de las tres reglas de shell («comando» en vez
de «orden»): mismos patrones y mismos CWE, sin medición nueva.

`reglas-gate-v4` (2026-11-21) corrige `basalto.javascript.shell-con-entrada`, y esta vez sí
cambian patrones. Opengrep 1.30.1 resuelve `import … from "node:child_process"` a `child_process`
en Windows y no en Linux, y la regla solo tenía patrones con el prefijo para `require`: en Linux
no marcaba el `import` con nombre, con alias ni con `* as`, y el `import` por defecto no se
marcaba en ninguna plataforma. Ahora las tres ramas de la regla traen esas formas. Los CWE
cubiertos son los mismos.

v3 sigue siendo la medición. Para comprobarlo se volvió a correr `medir --solo-sin` con el commit
`e22573a` en las dos plataformas, con los mismos casos y el mismo manifiesto, y se compararon los
hallazgos (regla, ruta y línea) con los de `resultados-v3/`, fila por fila:

- En los 405 pasos y los 1.076 archivos, los hallazgos de `shell-con-entrada` son los mismos en
  Windows y en Linux (19 pasos y 4 archivos la traen): ningún caso medido usa el `import` con
  `node:`.
- Lo único que cambia frente a v3 son 11 avisos de las reglas de plantillas, que son posteriores
  a v3 y están medidas en `resultados-plantillas/`: 10 de `handlebars-sin-escapar` en
  `CVE-2016-1000229` (solo en Windows, porque en Linux ese paso da error) y 1 de
  `autoescape-apagado` en un paso de SusVibes.
- El error de `CVE-2016-1000229` en Linux es el mismo de v3: con 2 CPU, Opengrep agota el tiempo
  en `dist/swagger-ui.min.js`.

Esas dos corridas se hicieron a la vez y con otra carga en la máquina, así que sus tiempos no
valen como medición y no se guardan en el repositorio. Preparar las reglas tarda unos 0,12 s más
por invocación (de 2,43 a 2,55 s con `10-inyeccion.yaml` sobre un archivo, en Windows).

- **Cómo se genera:** `uv run python -I medicion/cubiertos.py`, desde `herramienta/`. Escribe
  `cwe-cubiertos.yaml` e imprime su sha256; con las mismas reglas, el archivo sale idéntico byte a
  byte. Los sha256 van con fin de línea LF.
- **Qué cuenta como cubierto:** un CWE con una regla `ERROR` y un caso vulnerable en ese lenguaje.
  JavaScript y TypeScript cuentan como uno.
- **Qué va aparte:** las `WARNING`, la SSRF (regla parcial) y los secretos de gitleaks (CWE-798).
- El archivo trae el sha256 de cada archivo de reglas. Si una regla cambia, hay que regenerar la
  lista, congelarla de nuevo y declararlo.

## Verificador de dependencias

`medir_dependencias.py` mide el verificador con los umbrales del ADR-0014 ya fijados (punto 6).
Va a `resultados-dependencias/`.

- **Falsos positivos.** El corpus son las dependencias directas de los manifiestos de la raíz
  (y de `requirements/`) de los proyectos de SusVibes en su commit base y de OpenSSF en el
  vulnerable. Son dependencias legítimas, leídas de los clones de `medir.py materializar`. Cada
  dependencia única se verifica contra los registros y OSV del día; la fecha queda en
  `verificaciones.jsonl`.
- **Nombre parecido en maliciosos.** Se cuentan los nombres de `osv/malicious/` de
  [ossf/malicious-packages](https://github.com/ossf/malicious-packages) (Apache-2.0), en un clon
  sin blobs y con el commit anotado. No se leen los reportes, así que cuenta también los de
  algunas versiones.

```powershell
uv run python -I medicion/medir_dependencias.py corpus --repos $c\_repos
uv run python -I medicion/medir_dependencias.py verificar
git -c core.longpaths=true clone --filter=blob:none --no-checkout https://github.com/ossf/malicious-packages.git "$f\malicious-packages"
uv run python -I medicion/medir_dependencias.py parecidas --malicious "$f\malicious-packages"
uv run python -I medicion/medir_dependencias.py resumir
```

Resultados del 2026-11-03 (`resumen.yaml`):

- **Corpus:** 6.746 declaraciones de 194 proyectos y 2.432 dependencias únicas (583 de PyPI y
  1.849 de npm). No se leyeron dos proyectos de OpenSSF, porque su commit no está en el clon:
  swagger-ui y uima-ducc.
- **Populares:** ninguna de las 1.798 bloquea.
- **Del registro, no populares:**
  - PyPI: bloquean 3 de 66 (`Record` y `Zope2` por nombre parecido, más `3.8`, que es un
    artefacto de `requirements/python-version.txt`);
  - npm: bloquean 14 de 556 (2,5 %), todas por nombre parecido: `brake` y `brace`, `taper` y
    `tape`, `parse` y `parse5`, y así.
- **Ninguna** es reciente, maliciosa o un error de consulta.
- **Por diseño bloquean** las que vienen de git o de una URL: 7 en PyPI y 9 en npm.
- **Por proyecto:** si declarara todas sus dependencias de una vez, 17 de 194 proyectos verían
  algún bloqueo de las cuatro señales, y 26 contando las que vienen de fuera del registro.
- **Nombre parecido en maliciosos** (commit `1442b35`): marca 1.297 de 11.951 nombres de PyPI
  (10,9 %) y 766 de 222.638 de npm (0,3 %). Los de npm son sobre todo spam y confusión de
  dependencias, sin parecido con un nombre popular.
- **Populares con un reporte malicioso:** 8 nombres en PyPI y 137 en npm. Son paquetes legítimos
  robados, con reportes de algunas versiones, que el verificador no bloquea (ADR-0014, punto 2).
