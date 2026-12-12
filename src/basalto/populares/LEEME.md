# Listas de paquetes populares

El verificador de dependencias compara con estas listas los nombres nuevos, para la señal de nombre
parecido a uno popular (ADR-0014, punto 4). Se actualizan solo a mano, con commit y declaración.

- `pypi.txt`: los 15.000 paquetes más descargados de PyPI en 30 días, del archivo
  `top-pypi-packages-30-days.min.json` de https://github.com/hugovk/top-pypi-packages
  (actualización del 2026-11-01), con los nombres normalizados según PEP 503. El repositorio no
  declara licencia; se cita la fuente.
- `npm.txt`: la lista `top` de https://github.com/wooorm/npm-high-impact, versión 1.13.0, © Titus
  Wormer, con licencia MIT (`npm-LICENSE`). 17.338 nombres.
