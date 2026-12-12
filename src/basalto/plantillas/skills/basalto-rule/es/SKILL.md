---
name: basalto-rule
description: 'Propone una regla de basalto para el proyecto, con casos vulnerables y benignos, y la prueba. Úsala cuando el perfil de basalto liste dependencias_sin_cobertura, cuando basalto perfil guardar lo sugiera o cuando el humano pida una regla para un patrón que el catálogo no revisa.'
---

# Proponer una regla del proyecto

El catálogo de basalto revisa Python y JavaScript/TypeScript con las APIs más comunes. Para una
dependencia o un patrón propio del proyecto que no revisa, puedes proponer una regla de Opengrep.
El humano la aprueba y, desde entonces, corre en el gate en cada commit, como las del catálogo.

1. **Elige qué revisar.** Parte de `dependencias_sin_cobertura` en `.basalto/perfil.yaml`.
   - Para cada dependencia, busca un uso inseguro concreto que se reconozca en el código: por
     ejemplo, paramiko con `AutoAddPolicy`, que acepta la clave de cualquier servidor SSH.
   - Una regla revisa un solo patrón.
   - Si no hay un uso inseguro claro, o el catálogo ya lo revisa, no propongas una regla.
2. **Escribe la propuesta** en un archivo YAML fuera de `.basalto/`, por ejemplo
   `propuestas/ssh-servidor-sin-verificar.yaml`. No la commitees.

   ```yaml
   version: 1
   regla:
     id: proyecto.ssh-servidor-sin-verificar
     languages: [python]
     severity: ERROR
     message: paramiko acepta la clave de cualquier servidor.
     pattern: $CLIENTE.set_missing_host_key_policy(paramiko.AutoAddPolicy())
     metadata:
       cwe: CWE-322
       mensaje:
         es: paramiko con AutoAddPolicy acepta la clave de cualquier servidor SSH sin verificarla.
         en: paramiko with AutoAddPolicy accepts the key of any SSH server without verifying it.
       directriz:
         es: Carga las claves conocidas (load_system_host_keys) y rechaza las de servidores desconocidos con RejectPolicy.
         en: Load the known host keys (load_system_host_keys) and reject unknown servers with RejectPolicy.
   casos:
     vulnerables:
       - archivo: conexion.py
         codigo: |
           import paramiko

           def conectar(host):
               cliente = paramiko.SSHClient()
               cliente.set_missing_host_key_policy(paramiko.AutoAddPolicy())
               cliente.connect(host)
               return cliente
     benignos:
       - archivo: conexion_segura.py
         codigo: |
           import paramiko

           def conectar(host):
               cliente = paramiko.SSHClient()
               cliente.load_system_host_keys()
               cliente.set_missing_host_key_policy(paramiko.RejectPolicy())
               cliente.connect(host)
               return cliente
   ```

   - **`regla`:** la sintaxis de Opengrep (la de Semgrep): `pattern`, `patterns`,
     `pattern-either`, `pattern-not`, metavariables, o `mode: taint` con `pattern-sources` y
     `pattern-sinks`.
     - `id`: `proyecto.` y un nombre en minúsculas, dígitos y guiones.
     - `severity`: `ERROR` bloquea el commit; `WARNING` solo avisa. Usa `ERROR` solo si el patrón
       es inseguro siempre.
     - `metadata.cwe`: el CWE de la debilidad.
     - `mensaje` y `directriz`: una línea cada uno, en español y en inglés, sin `@`. Es lo que el
       gate le muestra a quien commitea.
   - **`casos`:** al menos un vulnerable y un benigno.
     - El benigno es el uso correcto más parecido al vulnerable: muestra que la regla no marca de
       más.
     - `archivo` es solo un nombre; su extensión dice el lenguaje.
3. **Pruébala:** `basalto regla probar <archivo>`.
   - Pasa si la regla marca cada caso vulnerable y ningún benigno.
   - Si falla, corrige la regla, no los casos, y vuelve a probar.
4. **Muéstrasela al humano** cuando pase: el archivo, qué revisa y por qué.
   - Él la aprueba en su terminal con `basalto regla aprobar <archivo>` y commitea
     `.basalto/reglas/`.
   - Tú no la apruebas ni escribes en `.basalto/`.
5. **Si una regla aprobada bloquea tu commit,** corrige el código como con cualquier hallazgo (la
   skill basalto-fix). Si crees que la regla está mal, explícaselo al humano; no la edites.
