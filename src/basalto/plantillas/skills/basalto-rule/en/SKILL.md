---
name: basalto-rule
description: 'Proposes a basalto rule for the project, with vulnerable and benign cases, and tests it. Use it when the basalto profile lists dependencias_sin_cobertura, when basalto perfil guardar suggests it or when the human asks for a rule for a pattern the catalog does not check.'
---

# Propose a project rule

The basalto catalog checks Python and JavaScript/TypeScript with the most common APIs. For a
dependency or a pattern specific to the project that it does not check, you can propose an
Opengrep rule. The human approves it and, from then on, it runs in the gate on every commit, like
the catalog's.

1. **Choose what to check.** Start from `dependencias_sin_cobertura` in `.basalto/perfil.yaml`.
   - For each dependency, look for a concrete insecure use that can be recognized in the code:
     for example, paramiko with `AutoAddPolicy`, which accepts the key of any SSH server.
   - One rule checks one pattern.
   - If there is no clear insecure use, or the catalog already checks it, do not propose a rule.
2. **Write the proposal** in a YAML file outside `.basalto/`, for example
   `propuestas/ssh-servidor-sin-verificar.yaml`. Do not commit it.

   ```yaml
   version: 1
   regla:
     id: proyecto.ssh-servidor-sin-verificar
     languages: [python]
     severity: ERROR
     message: paramiko accepts the key of any server.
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

   - **`regla`:** Opengrep syntax (Semgrep's): `pattern`, `patterns`, `pattern-either`,
     `pattern-not`, metavariables, or `mode: taint` with `pattern-sources` and `pattern-sinks`.
     - `id`: `proyecto.` and a name in lowercase letters, digits and hyphens.
     - `severity`: `ERROR` blocks the commit; `WARNING` only warns. Use `ERROR` only if the
       pattern is always insecure.
     - `metadata.cwe`: the CWE of the weakness.
     - `mensaje` and `directriz`: one line each, in Spanish and in English, without `@`. It is
       what the gate shows whoever commits.
   - **`casos`:** at least one vulnerable and one benign.
     - The benign one is the correct use closest to the vulnerable one: it shows that the rule
       does not flag too much.
     - `archivo` is only a name; its extension tells the language.
3. **Test it:** `basalto regla probar <file>`.
   - It passes if the rule flags every vulnerable case and no benign one.
   - If it fails, fix the rule, not the cases, and test again.
4. **Show it to the human** once it passes: the file, what it checks and why.
   - They approve it in their terminal with `basalto regla aprobar <file>` and commit
     `.basalto/reglas/`.
   - You do not approve it, and you do not write in `.basalto/`.
5. **If an approved rule blocks your commit,** fix the code as with any finding (the basalto-fix
   skill). If you think the rule is wrong, explain it to the human; do not edit it.
