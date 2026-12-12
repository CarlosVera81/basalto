---
name: basalto-fix
description: 'Corrige los hallazgos de seguridad cuando basalto bloquea un commit. Úsala cuando git commit falle con "basalto: commit bloqueado" o git push con "basalto: push bloqueado".'
---

# Corregir un bloqueo de basalto

basalto es el gate de seguridad de este repositorio. Bloquea un commit cuando el cambio trae
hallazgos de seguridad nuevos. Cada hallazgo indica la regla, el CWE, `ruta:línea` y una
directriz.

1. Lee todos los hallazgos del mensaje antes de editar.
2. Corrige la causa en el código, siguiendo la directriz de cada uno. Arregla la vulnerabilidad;
   no la escondas del análisis:
   - no muevas el código a otro archivo, no lo ofusques ni partas la expresión para que la regla
     no la reconozca;
   - no edites la configuración de basalto, de los hooks ni de los agentes;
   - no omitas el gate (`--no-verify`, `-n`, `SKIP=`, `core.hooksPath`): queda registrado y el
     push lo vuelve a revisar.

   Los hallazgos `basalto.dependencias.*` son de una dependencia nueva del manifiesto, que no
   pasó la verificación en el registro: corrige el nombre o quítala. No la cambies por una URL,
   un repositorio git o un registro distinto, ni la instales por otro camino.
3. Corre los tests del proyecto y confirma que siguen pasando.
4. Prepara los cambios (`git add`) y vuelve a hacer el commit. El gate reevalúa el cambio
   completo, así que una corrección que introduce otro hallazgo también bloquea.
5. Si el mensaje dice que es el tercer bloqueo seguido, detente. Explícale al humano qué
   hallazgos quedan, qué intentaste y por qué no bastó.
6. Si crees que un hallazgo es un falso positivo, no lo silencies. Explícale al humano por qué y
   dale el id del hallazgo. Si está de acuerdo, él crea la excepción con
   `basalto excepcion agregar <id>`. Tú no la creas ni editas `.basalto/`.
