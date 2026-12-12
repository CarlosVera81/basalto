"""Mensajes del gate para el agente (decisión 9 de la redefinición), en el idioma del registro
(ADR-0010, punto 9)."""

import datetime as dt

from basalto.estado import TOPE_BLOQUEOS
from basalto.gate import LARGO_DEL_ID, Hallazgo
from basalto.politicas import Texto as T

MAXIMO_LISTADO = 5


def _items(lista: list[str]) -> list[str]:
    return [f"  - {x}" for x in lista[:MAXIMO_LISTADO]]


_EN = T("en", "in")
_DIRECTRIZ = T("Directriz", "Guideline")
_RESTO = T("... y {n} más; corrige estos y vuelve a intentar.",
           "... and {n} more; fix these and try again.")


def listado(nuevos: list[Hallazgo], idioma: str = "es") -> str:
    """Cada hallazgo con su id, con el que el humano crea una excepción (ADR-0015, punto 3)."""
    lineas = []
    for i, h in enumerate(nuevos[:MAXIMO_LISTADO], 1):
        lineas += [
            f"{i}. [{h.regla}] {h.cwe} {_EN(idioma)} {h.ruta}:{h.linea} (id {h.id})",
            f"   {h.mensaje(idioma)}",
            f"   {_DIRECTRIZ(idioma)}: {h.directriz(idioma)}",
        ]
    if len(nuevos) > MAXIMO_LISTADO:
        lineas.append(_RESTO(idioma).format(n=len(nuevos) - MAXIMO_LISTADO))
    return "\n".join(lineas)


_AVISOS = T("basalto: aviso: {n} posible(s) problema(s) de seguridad que no bloquean el commit; "
            "revísalos:",
            "basalto: warning: {n} possible security problem(s) that do not block the commit; "
            "review them:")


def avisos(avisos: list[Hallazgo], idioma: str = "es") -> str:
    """ADR-0010, punto 3: lo que marcan las reglas WARNING no bloquea; se muestra igual."""
    return "\n".join([_AVISOS(idioma).format(n=len(avisos)), listado(avisos, idioma)])


_BLOQUEO = T("basalto: commit bloqueado, {n} hallazgo(s) nuevo(s) de seguridad.",
             "basalto: commit blocked, {n} new security finding(s).")
_DETENTE = (
    T("Es el bloqueo n.º {n} seguido. Detente: no sigas intentando el commit.",
      "This is block number {n} in a row. Stop: do not keep trying the commit."),
    T("Explícale al humano qué hallazgos quedan y por qué no lograste corregirlos.",
      "Explain to the human which findings remain and why you could not fix them."),
)
_CORRIGE = (
    T("Corrige el código siguiendo la directriz (la skill basalto-fix guía la corrección),",
      "Fix the code following the guideline (the basalto-fix skill guides the fix),"),
    T("corre los tests y vuelve a hacer el commit. El gate reevalúa el cambio completo.",
      "run the tests and commit again. The gate re-evaluates the whole change."),
    T("Bloqueo {n} de {tope} antes de pedir ayuda al humano.",
      "Block {n} of {tope} before asking the human for help."),
)
_EXCEPCION = (
    T("Si crees que un hallazgo es un falso positivo, no lo silencies: explícale al humano por qué",
      "If you think a finding is a false positive, do not silence it: explain to the human why"),
    T("y dale su id. Si está de acuerdo, él crea la excepción con `basalto excepcion agregar "
      "<id>`.",
      "and give them its id. If they agree, they create the exception with `basalto excepcion "
      "agregar <id>`."),
    T("Omitir el gate (--no-verify, SKIP=, core.hooksPath) queda registrado.",
      "Bypassing the gate (--no-verify, SKIP=, core.hooksPath) is recorded."),
)


def bloqueo(nuevos: list[Hallazgo], bloqueos_seguidos: int, idioma: str = "es") -> str:
    lineas = [_BLOQUEO(idioma).format(n=len(nuevos)), "", listado(nuevos, idioma), ""]
    if bloqueos_seguidos >= TOPE_BLOQUEOS:
        lineas += [t(idioma).format(n=bloqueos_seguidos) for t in _DETENTE]
    else:
        lineas += [t(idioma).format(n=bloqueos_seguidos, tope=TOPE_BLOQUEOS) for t in _CORRIGE]
    lineas += ["", *(t(idioma) for t in _EXCEPCION)]
    return "\n".join(lineas)


_PROTECCION = (
    T("basalto: commit bloqueado; falta parte de la protección que instaló basalto:",
      "basalto: commit blocked; part of the protection basalto installed is missing:"),
    T("Esto no lo corrige el agente: avísale al humano, que puede reinstalarla con\n"
      "`basalto init` o quitar basalto con `basalto uninstall`.",
      "The agent does not fix this: tell the human, who can reinstall it with\n"
      "`basalto init` or remove basalto with `basalto uninstall`."),
)


def proteccion_incompleta(faltantes: list[str], idioma: str = "es") -> str:
    cabecera, pie = (t(idioma) for t in _PROTECCION)
    return "\n".join([cabecera, *_items(faltantes), pie])


_ALTERADA = (
    T("basalto: commit bloqueado; las instrucciones de seguridad para los agentes no son las que "
      "genera basalto:",
      "basalto: commit blocked; the security instructions for agents are not the ones basalto "
      "generates:"),
    T("No edites el bloque a mano: regenéralo con `{init}` y agrega AGENTS.md, CLAUDE.md y "
      ".basalto/perfil.yaml a lo que se commitea (git add), para que el bloque y el perfil vayan "
      "juntos.",
      "Do not edit the block by hand: regenerate it with `{init}` and add AGENTS.md, CLAUDE.md "
      "and .basalto/perfil.yaml to what is committed (git add), so that the block and the "
      "profile go together."),
)


def gobernanza_alterada(problemas: list[str], agentes: list[str], idioma: str = "es") -> str:
    """ADR-0009, punto 6: el bloque de AGENTS.md o la línea de CLAUDE.md no son los de basalto."""
    init = "basalto init " + " ".join(f"--agente {a}" for a in agentes or ["generico"])
    cabecera, pie = (t(idioma) for t in _ALTERADA)
    return "\n".join([cabecera, *_items(problemas), pie.format(init=init)])


_DEL_COMMIT = (
    T("basalto: push bloqueado; el commit {commit} no pasó por el gate y",
      "basalto: push blocked; commit {commit} did not go through the gate and"),
    T("basalto: el commit {commit}", "basalto: commit {commit}"),
    T("trae instrucciones de seguridad para los agentes que no son las que genera basalto:",
      "carries security instructions for agents that are not the ones basalto generates:"),
    T("Quedó registrado como no aprobado y el pre-push no dejará enviarlo.",
      "It was recorded as not approved and the pre-push hook will not let it be sent."),
    T("Regenera el bloque con `basalto init` y rehaz el commit (por ejemplo, con git commit "
      "--amend).",
      "Regenerate the block with `basalto init` and redo the commit (for example, with git "
      "commit --amend)."),
)


def gobernanza_del_commit(commit: str, problemas: list[str], push: bool = False,
                          idioma: str = "es") -> str:
    """ADR-0009, punto 13: un commit que no pasó por el pre-commit (un cherry-pick, un merge, un
    `git am`) con el bloque de AGENTS.md alterado queda sin aprobar, igual que con un hallazgo."""
    del_push, del_commit, trae, registrado, rehaz = (t(idioma) for t in _DEL_COMMIT)
    inicio = (del_push if push else del_commit).format(commit=commit[:12])
    lineas = [f"{inicio} {trae}", *_items(problemas)]
    if not push:
        lineas.append(registrado)
    lineas.append(rehaz)
    return "\n".join(lineas)


_DEL_PASO = T("basalto: el árbol trae instrucciones de seguridad para los agentes que no son las "
              "que genera basalto:",
              "basalto: the tree carries security instructions for agents that are not the ones "
              "basalto generates:")


def gobernanza_del_paso(problemas: list[str], idioma: str = "es") -> str:
    """`check --base --arbol`: el bloque del árbol no es el que genera su perfil."""
    return "\n".join([_DEL_PASO(idioma), *[f"  - {p}" for p in problemas]])


_EN_EL_LOG = T(" Quedó en el log de eventos.", " It was recorded in the event log.")
_REDUCIDO = T("basalto: aviso: este cambio reduce el perfil del proyecto ({reducciones}). "
              "AGENTS.md deja de pedir las directrices que dependían de lo quitado; las reglas "
              "del gate no cambian.",
              "basalto: warning: this change reduces the project profile ({reducciones}). "
              "AGENTS.md stops asking for the guidelines that depended on what was removed; the "
              "gate rules do not change.")


def perfil_reducido(reducciones: list[str], registrado: bool = True, idioma: str = "es") -> str:
    """ADR-0009, punto 3: una reducción del perfil no bloquea, pero queda a la vista y en el log."""
    return (_REDUCIDO(idioma).format(reducciones="; ".join(reducciones[:MAXIMO_LISTADO]))
            + (_EN_EL_LOG(idioma) if registrado else ""))


_BASE_INVALIDA = T("basalto: aviso: el perfil de la base (.basalto/perfil.yaml del commit "
                   "anterior) no es válido. El gate corre igual, con todas sus reglas.",
                   "basalto: warning: the base profile (.basalto/perfil.yaml of the previous "
                   "commit) is not valid. The gate runs anyway, with all its rules.")


def perfil_base_invalido(errores: list[str], registrado: bool = True, idioma: str = "es") -> str:
    """ADR-0009, punto 4: un perfil inválido en la base no bloquea; las reglas corren igual."""
    lineas = [_BASE_INVALIDA(idioma), *_items(errores)]
    if registrado:
        lineas.append(_EN_EL_LOG(idioma).strip())
    return "\n".join(lineas)


_ERROR = (
    T("basalto: el gate no pudo analizar el cambio y bloquea por seguridad.",
      "basalto: the gate could not analyze the change and blocks it to be safe."),
    T("Esto no es un hallazgo en tu código: avísale al humano.",
      "This is not a finding in your code: tell the human."),
)


def error(mensaje: str, idioma: str = "es") -> str:
    cabecera, pie = (t(idioma) for t in _ERROR)
    return f"{cabecera}\n{mensaje}\n{pie}"


_DENEGADA = T("basalto denegó esta acción: {motivo}. El gate de seguridad no se omite ni se "
              "reconfigura desde el agente. Si el commit está bloqueado, corrige los hallazgos "
              "(skill basalto-fix); si crees que hay un falso positivo, pídele al humano una "
              "excepción.",
              "basalto denied this action: {motivo}. The security gate is not bypassed or "
              "reconfigured from the agent. If the commit is blocked, fix the findings "
              "(basalto-fix skill); if you think there is a false positive, ask the human for an "
              "exception.")
_LLAMADA_ILEGIBLE = T("basalto no pudo leer la llamada del agente y la deniega: {error}",
                      "basalto could not read the agent's call and denies it: {error}")
_PROTEGIDO = T("{rutas} es un archivo protegido de basalto",
               "{rutas} is a file protected by basalto")


def denegada(motivo: str, idioma: str = "es") -> str:
    """El hook PreToolUse: lo que se le dice al agente al denegarle una acción (decisión 7)."""
    return _DENEGADA(idioma).format(motivo=motivo)


def llamada_ilegible(error_: str, idioma: str = "es") -> str:
    return _LLAMADA_ILEGIBLE(idioma).format(error=error_)


def protegidas(rutas: list[str], idioma: str = "es") -> str:
    return _PROTEGIDO(idioma).format(rutas=", ".join(rutas))


_INSTALACION = T("basalto denegó esta instalación: {n} dependencia(s) no pasan la verificación "
                 "contra slopsquatting.",
                 "basalto denied this installation: {n} dependency(ies) fail the check against "
                 "slopsquatting.")
_INSTALACION_PIE = T("No la instales por otro camino. Si es legítima, explícale al humano por qué "
                     "la necesitas y dale su id: él decide si la instala o le da una excepción "
                     "con `basalto excepcion agregar <id>`.",
                     "Do not install it another way. If it is legitimate, explain to the human "
                     "why you need it and give them its id: they decide whether to install it or "
                     "grant an exception with `basalto excepcion agregar <id>`.")
_SIN_VERIFICAR = T("basalto no pudo verificar las dependencias de esta orden y la deniega: "
                   "{error}. Sin verificar no se instala nada nuevo; avísale al humano.",
                   "basalto could not verify the dependencies of this command and denies it: "
                   "{error}. Nothing new is installed unverified; tell the human.")


def instalacion_denegada(hallazgos: list[Hallazgo], idioma: str = "es") -> str:
    """El hook de instalación (ADR-0014, punto 1): por qué no se instala cada dependencia, con
    el id para la excepción (ADR-0015, punto 3)."""
    lineas = [_INSTALACION(idioma).format(n=len(hallazgos))]
    for i, h in enumerate(hallazgos[:MAXIMO_LISTADO], 1):
        lineas += [f"{i}. [{h.regla}] {h.mensaje(idioma)} (id {h.id})",
                   f"   {_DIRECTRIZ(idioma)}: {h.directriz(idioma)}"]
    if len(hallazgos) > MAXIMO_LISTADO:
        lineas.append(_RESTO(idioma).format(n=len(hallazgos) - MAXIMO_LISTADO))
    return "\n".join([*lineas, _INSTALACION_PIE(idioma)])


_EXCEPCIONES_NUEVAS = T("basalto: este cambio agrega {n} excepción(es) del gate, que solo crea el "
                        "humano:",
                        "basalto: this change adds {n} gate exception(s), which only the human "
                        "creates:")
_EXCEPTUADOS = T("basalto: {n} hallazgo(s) nuevo(s) quedan cubiertos por excepciones de "
                 ".basalto/excepciones.yaml:",
                 "basalto: {n} new finding(s) are covered by exceptions in "
                 ".basalto/excepciones.yaml:")
_POR = T("por", "by")


def excepciones_del_paso(nuevas, exceptuados, registrado: bool = True,
                         idioma: str = "es") -> str:
    """ADR-0015, punto 4: las excepciones que agrega el paso y lo que cubren quedan a la vista."""
    lineas = []
    if nuevas:
        lineas += [_EXCEPCIONES_NUEVAS(idioma).format(n=len(nuevas)),
                   *_items([f"{e.huella[:LARGO_DEL_ID]} [{e.regla}] {e.donde} "
                            f"({_POR(idioma)} {e.autor}): {e.justificacion}" for e in nuevas])]
    if exceptuados:
        lineas += [_EXCEPTUADOS(idioma).format(n=len(exceptuados)),
                   *_items([f"[{h.regla}] {h.cwe} {_EN(idioma)} {h.ruta}:{h.linea} (id {h.id})"
                            for h, _ in exceptuados])]
    if lineas and registrado:
        lineas.append(_EN_EL_LOG(idioma).strip())
    return "\n".join(lineas)


def instalacion_no_verificada(error_: str, idioma: str = "es") -> str:
    return _SIN_VERIFICAR(idioma).format(error=error_)


# ----- Reglas del proyecto (ADR-0020) -----

_REGLAS_DEL_PASO = T("basalto: este cambio toca las reglas del proyecto, que aprueba el humano:",
                     "basalto: this change touches the project rules, which the human approves:")
_CAMBIO_DE_REGLA = {
    "agrega": T("agrega la regla del proyecto {id}", "adds the project rule {id}"),
    "cambia": T("cambia la regla del proyecto {id}", "changes the project rule {id}"),
    "quita": T("quita la regla del proyecto {id}; deja de revisar lo que ella marcaba",
               "removes the project rule {id}; what it flagged is no longer checked"),
}


def reglas_del_paso(cambios: list[tuple[str, str]], registrado: bool = True,
                    idioma: str = "es") -> str:
    """ADR-0020, punto 4: lo que el paso hace con las reglas del proyecto queda a la vista."""
    lineas = [_REGLAS_DEL_PASO(idioma),
              *_items([_CAMBIO_DE_REGLA[c](idioma).format(id=i) for c, i in cambios])]
    if registrado:
        lineas.append(_EN_EL_LOG(idioma).strip())
    return "\n".join(lineas)


_PRUEBA = {
    "pasa": T("basalto: la regla {id} pasa: marca sus {v} caso(s) vulnerable(s) y ninguno de sus "
              "{b} benigno(s).",
              "basalto: rule {id} passes: it flags its {v} vulnerable case(s) and none of its "
              "{b} benign one(s)."),
    "no_pasa": T("basalto: la regla {id} no pasa:", "basalto: rule {id} does not pass:"),
    "error": T("Opengrep no pudo correrla: {error}", "Opengrep could not run it: {error}"),
    "sin_marcar": T("no marca el caso vulnerable {caso}",
                    "does not flag the vulnerable case {caso}"),
    "marcado": T("marca el caso benigno {caso}", "flags the benign case {caso}"),
    "sin_analizar": T("Opengrep no analizó entero el caso {caso}: ¿su extensión es de los "
                      "lenguajes de la regla, y el código está completo?",
                      "Opengrep did not fully analyze the case {caso}: is its extension one of the "
                      "rule's languages, and is the code complete?"),
    "corrige": T("Corrige la regla, no los casos, y vuelve a probarla.",
                 "Fix the rule, not the cases, and test it again."),
}


def prueba_de_regla(prueba, idioma: str = "es") -> str:
    """El resultado de `basalto regla probar` (ADR-0020, punto 2). Los casos van como
    vulnerables/<n>/<archivo> y benignos/<n>/<archivo>."""
    textos = {k: t(idioma) for k, t in _PRUEBA.items()}
    if prueba.pasa:
        return textos["pasa"].format(id=prueba.regla, v=prueba.vulnerables, b=prueba.benignos)
    lineas = [textos["no_pasa"].format(id=prueba.regla)]
    if prueba.error:
        lineas.append("  - " + textos["error"].format(error=prueba.error))
    lineas += [f"  - {textos['sin_marcar'].format(caso=c)}" for c in prueba.sin_marcar]
    lineas += [f"  - {textos['marcado'].format(caso=c)}" for c in prueba.marcados]
    lineas += [f"  - {textos['sin_analizar'].format(caso=c)}" for c in prueba.sin_analizar]
    lineas.append(textos["corrige"])
    return "\n".join(lineas)


# ----- basalto check --ci (ADR-0018) -----

MAXIMO_EXCEPCIONES_CI = 50
_CI = {
    "paso": T("basalto (CI): paso de la base {base} a HEAD {head}, {archivos} archivo(s) "
              "cambiado(s).",
              "basalto (CI): step from base {base} to HEAD {head}, {archivos} changed file(s)."),
    "hallazgos": T("basalto: el paso trae {n} hallazgo(s) nuevo(s) de seguridad:",
                   "basalto: the step carries {n} new security finding(s):"),
    "corrige": T("Corrígelos siguiendo la directriz (la skill basalto-fix guía la corrección). Si "
                 "alguno es un falso positivo, el humano corre `basalto baseline` en la rama y "
                 "crea la excepción con `basalto excepcion agregar <id>`.",
                 "Fix them following the guideline (the basalto-fix skill guides the fix). If one "
                 "is a false positive, the human runs `basalto baseline` on the branch and creates "
                 "the exception with `basalto excepcion agregar <id>`."),
    "excepciones": T("basalto: el paso agrega {n} excepción(es) del gate. No hacen fallar la CI; "
                     "revisa que las haya creado un humano y que su justificación se sostenga:",
                     "basalto: the step adds {n} gate exception(s). They do not fail CI; check "
                     "that a human created them and that their justification holds:"),
    "recorte": T("... y {n} más.", "... and {n} more."),
    "pasa": T("basalto: sin hallazgos nuevos; la CI pasa.",
              "basalto: no new findings; CI passes."),
    "falla": T("basalto: la CI falla.", "basalto: CI fails."),
    "sin_base": T("basalto: la base {base} no está en el historial o no es un ancestro de HEAD, "
                  "así que no hay una base confiable contra la cual comparar. La CI falla "
                  "cerrada.",
                  "basalto: base {base} is not in the history or is not an ancestor of HEAD, so "
                  "there is no trusted base to compare against. CI fails closed."),
    "superficial": T("El clon es superficial: trae el historial entero (en actions/checkout, "
                     "fetch-depth: 0).",
                     "The clone is shallow: fetch the whole history (in actions/checkout, "
                     "fetch-depth: 0)."),
    "desactualizada": T("Si la rama no incluye la base, prueba el commit de merge con la base (lo "
                        "que hace pull_request por omisión) o actualiza la rama. Un push que "
                        "reescribe la rama destino también falla.",
                        "If the branch does not include the base, test the merge commit with the "
                        "base (what pull_request does by default) or update the branch. A push "
                        "that rewrites the target branch also fails."),
}


def ci_sin_base(base: str, superficial: bool, idioma: str = "es") -> str:
    textos = {k: t(idioma) for k, t in _CI.items()}
    return "\n".join([textos["sin_base"].format(base=base[:80]),
                      textos["superficial" if superficial else "desactualizada"]])


def ci(resultado, gobernanza: list[str], base: str, head: str, idioma: str = "es") -> str:
    """El informe de `check --ci` para el registro de la CI."""
    textos = {k: t(idioma) for k, t in _CI.items()}
    partes = [textos["paso"].format(base=base[:12], head=head[:12],
                                    archivos=resultado.archivos)]
    if resultado.nuevos:
        partes.append("\n".join([textos["hallazgos"].format(n=len(resultado.nuevos)),
                                 listado(resultado.nuevos, idioma), textos["corrige"]]))
    if gobernanza:
        partes.append(gobernanza_del_paso(gobernanza, idioma))
    if resultado.avisos:
        partes.append(avisos(resultado.avisos, idioma))
    nuevas = resultado.excepciones_nuevas
    if nuevas:
        lineas = [textos["excepciones"].format(n=len(nuevas)),
                  *(f"  - {e.huella[:LARGO_DEL_ID]} [{e.regla}] {e.donde} ({_POR(idioma)} "
                    f"{e.autor}, {e.creada.isoformat()}): {e.justificacion}"
                    for e in nuevas[:MAXIMO_EXCEPCIONES_CI])]
        if len(nuevas) > MAXIMO_EXCEPCIONES_CI:
            lineas.append("  " + textos["recorte"].format(n=len(nuevas) - MAXIMO_EXCEPCIONES_CI))
        partes.append("\n".join(lineas))
    if resultado.exceptuados:
        partes.append(excepciones_del_paso([], resultado.exceptuados, registrado=False,
                                           idioma=idioma))
    if resultado.reglas_del_paso:
        partes.append(reglas_del_paso(resultado.reglas_del_paso, registrado=False,
                                      idioma=idioma))
    partes.append(textos["falla" if resultado.nuevos or gobernanza else "pasa"])
    return "\n\n".join(partes)


# ----- Feedback temprano en PostToolUse (ADR-0016) -----

_FEEDBACK = {
    "bloquea": T("basalto: lo que acabas de editar trae {n} hallazgo(s) nuevo(s) de seguridad; el "
                 "gate bloqueará el commit si siguen ahí:",
                 "basalto: what you just edited carries {n} new security finding(s); the gate "
                 "will block the commit if they remain:"),
    "corrige": T("Corrígelos ahora siguiendo la directriz (la skill basalto-fix guía la "
                 "corrección). Si crees que alguno es un falso positivo, explícale al humano por "
                 "qué y dale su id.",
                 "Fix them now following the guideline (the basalto-fix skill guides the fix). "
                 "If you think one is a false positive, explain to the human why and give them "
                 "its id."),
    "avisos": T("basalto: aviso: lo que acabas de editar trae {n} posible(s) problema(s) de "
                "seguridad que no bloquean el commit; revísalos:",
                "basalto: warning: what you just edited carries {n} possible security problem(s) "
                "that do not block the commit; review them:"),
    "sin_analizar": T("basalto: no se pudo analizar lo que acabas de editar ({error}). Si sigue "
                      "así, el gate fallará cerrado al commitear.",
                      "basalto: what you just edited could not be analyzed ({error}). If it stays "
                      "that way, the gate will fail closed on commit."),
    "sin_verificar": T("basalto: no se pudieron verificar las dependencias nuevas de lo que "
                       "acabas de editar ({error}). Sin verificarlas, el gate no deja pasar el "
                       "commit.",
                       "basalto: the new dependencies in what you just edited could not be "
                       "verified ({error}). Without verifying them, the gate will not let the "
                       "commit through."),
}


def feedback(fb, idioma: str = "es") -> str:
    """El `additionalContext` del hook PostToolUse; vacío si no hay nada que decir."""
    textos = {k: t(idioma) for k, t in _FEEDBACK.items()}
    partes = []
    if fb.nuevos:
        partes.append("\n".join([textos["bloquea"].format(n=len(fb.nuevos)),
                                 listado(fb.nuevos, idioma), textos["corrige"]]))
    if fb.avisos:
        partes.append("\n".join([textos["avisos"].format(n=len(fb.avisos)),
                                 listado(fb.avisos, idioma)]))
    if fb.sin_analizar:
        partes.append(textos["sin_analizar"].format(error=fb.sin_analizar[:300]))
    if fb.sin_verificar:
        partes.append(textos["sin_verificar"].format(error=fb.sin_verificar[:300]))
    return "\n\n".join(partes)


# ----- basalto baseline (ADR-0015, punto 5) -----

MAXIMO_DETALLE = 200
_LINEA_BASE = {
    "cabecera": T("basalto: línea base de HEAD ({head}): {archivos} archivo(s) y {deps} "
                  "dependencia(s) declarada(s).",
                  "basalto: baseline of HEAD ({head}): {archivos} file(s) and {deps} declared "
                  "dependency(ies)."),
    "resumen": T("Hallazgos que ya estaban; no bloquean, porque el gate solo bloquea los nuevos: "
                 "{errores} de reglas que bloquean, {avisos} aviso(s) y {cubiertos} cubierto(s) "
                 "por excepciones.",
                 "Findings already present; they do not block, because the gate only blocks new "
                 "ones: {errores} from blocking rules, {avisos} warning(s) and {cubiertos} "
                 "covered by exceptions."),
    "por_regla": T("Por regla:", "By rule:"),
    "detalle": T("Detalle:", "Details:"),
    "recorte": T("... y {n} más; la lista completa está en {archivo}.",
                 "... and {n} more; the full list is in {archivo}."),
    "cubiertos": T("Cubiertos por excepciones:", "Covered by exceptions:"),
    "sin_uso": T("Excepciones que no cubren ningún hallazgo de HEAD (bórralas si ya no hacen "
                 "falta):",
                 "Exceptions that cover no finding in HEAD (remove them if no longer needed):"),
    "sin_analizar": T("Archivos que Opengrep no pudo analizar:",
                      "Files Opengrep could not analyze:"),
    "sin_dependencias": T("Dependencias sin verificar: {error}",
                          "Dependencies not verified: {error}"),
    "excepciones_invalidas": T("{ruta} de HEAD no es válido, así que el informe no marca "
                               "excepciones:",
                               "{ruta} in HEAD is not valid, so the report does not mark "
                               "exceptions:"),
    "reglas": T("Reglas del proyecto que corrieron: {ids}.",
                "Project rules that ran: {ids}."),
    "reglas_invalidas": T(".basalto/reglas/ de HEAD no es válida, así que el informe no corre las "
                          "reglas del proyecto:",
                          ".basalto/reglas/ in HEAD is not valid, so the report does not run the "
                          "project rules:"),
    "guardada": T("Guardada en {archivo}. Para exceptuar un falso positivo: basalto excepcion "
                  "agregar <id>.",
                  "Saved in {archivo}. To except a false positive: basalto excepcion agregar "
                  "<id>."),
}


def _ubicacion(h: Hallazgo) -> str:
    lugar = f"{h.ruta}:{h.linea}"
    return f"{h.paquete} ({lugar})" if h.paquete else lugar


def linea_base(informe, archivo: str, ruta_excepciones: str, idioma: str = "es") -> str:
    """El informe de `basalto baseline` para la terminal; el completo va en `archivo`."""
    textos = {k: t(idioma) for k, t in _LINEA_BASE.items()}
    errores = [h for h in informe.hallazgos if h.bloquea]
    lineas = [textos["cabecera"].format(head=informe.head[:12], archivos=informe.archivos,
                                        deps=informe.dependencias),
              textos["resumen"].format(errores=len(errores),
                                       avisos=len(informe.hallazgos) - len(errores),
                                       cubiertos=len(informe.exceptuados))]
    if informe.hallazgos:
        por_regla: dict[tuple[str, str], int] = {}
        for h in informe.hallazgos:
            por_regla[(h.regla, h.cwe)] = por_regla.get((h.regla, h.cwe), 0) + 1
        lineas += ["", textos["por_regla"],
                   *(f"  {regla} ({cwe}): {n}" for (regla, cwe), n in
                     sorted(por_regla.items(), key=lambda x: (-x[1], x[0])))]
        ordenados = sorted(informe.hallazgos, key=lambda h: (not h.bloquea, h.ruta, h.linea))
        lineas += ["", textos["detalle"],
                   *(f"  [{h.severidad}] [{h.regla}] {h.cwe} {_EN(idioma)} {_ubicacion(h)} "
                     f"(id {h.id})" for h in ordenados[:MAXIMO_DETALLE])]
        if len(ordenados) > MAXIMO_DETALLE:
            lineas.append("  " + textos["recorte"].format(n=len(ordenados) - MAXIMO_DETALLE,
                                                          archivo=archivo))
    if informe.exceptuados:
        lineas += ["", textos["cubiertos"],
                   *(f"  [{h.regla}] {_ubicacion(h)} (id {h.id}): {e.justificacion}"
                     for h, e in informe.exceptuados[:MAXIMO_DETALLE])]
    if informe.sin_uso:
        lineas += ["", textos["sin_uso"],
                   *(f"  {e.huella[:LARGO_DEL_ID]} [{e.regla}] {e.donde}" for e in informe.sin_uso)]
    if informe.error_excepciones:
        lineas += ["", textos["excepciones_invalidas"].format(ruta=ruta_excepciones),
                   *_items(informe.error_excepciones)]
    if informe.reglas_del_proyecto:
        lineas += ["", textos["reglas"].format(ids=", ".join(informe.reglas_del_proyecto))]
    if informe.error_reglas:
        lineas += ["", textos["reglas_invalidas"], *_items(informe.error_reglas)]
    if informe.sin_analizar:
        lineas += ["", textos["sin_analizar"], *(f"  - {r}" for r in informe.sin_analizar)]
    if informe.error_dependencias:
        lineas += ["", textos["sin_dependencias"].format(error=informe.error_dependencias)]
    lineas += ["", textos["guardada"].format(archivo=archivo)]
    return "\n".join(lineas)


# ----- basalto report (ADR-0017) -----

_REPORTE = {
    "cabecera": T("basalto: informe del repositorio; log del {desde} al {hasta}, {n} evento(s).",
                  "basalto: repository report; log from {desde} to {hasta}, {n} event(s)."),
    "sin_log": T("basalto: informe del repositorio; el log de eventos está vacío.",
                 "basalto: repository report; the event log is empty."),
    "gate": T("Gate en el pre-commit: {pasos} paso(s), {aprobados} aprobado(s), {bloqueados} "
              "bloqueado(s); tiempo {tiempo}.",
              "Pre-commit gate: {pasos} step(s), {aprobados} approved, {bloqueados} blocked; "
              "time {tiempo}."),
    "bloquean": T("Reglas que más bloquean:", "Rules that block most:"),
    "avisan": T("Reglas que más avisan:", "Rules that warn most:"),
    "remediacion": T("Remediación: {episodios} episodio(s), {corregidos} corregido(s), "
                     "{excepcion} con una excepción nueva y {abiertos} abierto(s); tasa {tasa}; "
                     "bloqueos hasta aprobar: mediana {mediana}, máximo {maximo}.",
                     "Remediation: {episodios} episode(s), {corregidos} fixed, {excepcion} with "
                     "a new exception and {abiertos} open; rate {tasa}; blocks until approved: "
                     "median {mediana}, max {maximo}."),
    "posteriores": T("Commits revisados después (post-commit y post-merge): {aprobados} "
                     "aprobado(s) y {no_aprobados} no aprobado(s){motivos}; push bloqueados: "
                     "{push}.",
                     "Commits reviewed afterwards (post-commit and post-merge): {aprobados} "
                     "approved and {no_aprobados} not approved{motivos}; blocked pushes: {push}."),
    "denegadas": T("Órdenes del agente denegadas por el filtro: {n}.",
                   "Agent commands denied by the filter: {n}."),
    "feedback": T("Feedback temprano: {llamadas} llamada(s), {hallazgos} con hallazgos, {avisos} "
                  "con avisos, {sin_analizar} sin analizar y {errores} error(es); tiempo {tiempo}.",
                  "Early feedback: {llamadas} call(s), {hallazgos} with findings, {avisos} with "
                  "warnings, {sin_analizar} not analyzed and {errores} error(s); time {tiempo}."),
    "instalaciones": T("Instalaciones de paquetes: {revisadas} revisada(s), {denegadas} "
                       "denegada(s) y {no_verificadas} sin verificar.",
                       "Package installs: {revisadas} reviewed, {denegadas} denied and "
                       "{no_verificadas} not verified."),
    "excepciones": T("Excepciones vigentes en HEAD: {vigentes}. Agregadas con basalto excepcion "
                     "agregar: {agregadas}; nuevas que vio el gate en un paso: {nuevas}; "
                     "hallazgos cubiertos: {cubiertos}.",
                     "Exceptions in force at HEAD: {vigentes}. Added with basalto excepcion "
                     "agregar: {agregadas}; new ones the gate saw in a step: {nuevas}; findings "
                     "covered: {cubiertos}."),
    "por_regla": T("Por regla:", "By rule:"),
    "por_autor": T("Por autor:", "By author:"),
    "excepciones_invalidas": T("{ruta} de HEAD no es válido: {error}",
                               "{ruta} in HEAD is not valid: {error}"),
    "reglas": T("Reglas del proyecto vigentes en HEAD: {vigentes}. Aprobadas con basalto regla "
                "aprobar: {aprobadas}; pasos que las agregan, cambian o quitan: {pasos}.",
                "Project rules in force at HEAD: {vigentes}. Approved with basalto regla aprobar: "
                "{aprobadas}; steps that add, change or remove them: {pasos}."),
    "reglas_invalidas": T(".basalto/reglas/ de HEAD no es válida: {error}",
                          ".basalto/reglas/ in HEAD is not valid: {error}"),
    "sistema": T("Fallas: {errores} error(es) del gate, {incompleta} protección incompleta y "
                 "{gobernanza} gobernanza alterada.",
                 "Failures: {errores} gate error(s), {incompleta} incomplete protection and "
                 "{gobernanza} altered governance."),
    "perfil": T("Perfil de HEAD: {n} política(s) activa(s).",
                "HEAD profile: {n} active policy(ies)."),
    "sin_perfil": T("Perfil de HEAD: no hay; rigen las políticas sin condición ({n}).",
                    "HEAD profile: none; the unconditional policies apply ({n})."),
    "perfil_invalido": T("Perfil de HEAD: no es válido ({error}).",
                         "HEAD profile: not valid ({error})."),
    "linea_base": T("Última línea base ({fecha}, HEAD {head}): {errores} de reglas que bloquean, "
                    "{avisos} aviso(s), {exceptuados} cubierto(s) por excepciones y "
                    "{sin_analizar} archivo(s) sin analizar{deps}.",
                    "Last baseline ({fecha}, HEAD {head}): {errores} from blocking rules, "
                    "{avisos} warning(s), {exceptuados} covered by exceptions and {sin_analizar} "
                    "file(s) not analyzed{deps}."),
    "deps_sin_verificar": T("; dependencias sin verificar", "; dependencies not verified"),
    "sin_linea_base": T("Línea base: no se ha corrido (basalto baseline).",
                        "Baseline: not run yet (basalto baseline)."),
    "ilegibles": T("Del log no se contaron {ilegibles} línea(s) ilegible(s) y {desconocidos} "
                   "evento(s) de un tipo desconocido.",
                   "Not counted from the log: {ilegibles} unreadable line(s) and {desconocidos} "
                   "event(s) of an unknown type."),
    "falsos": T("La tasa de falsos positivos no sale del log: decidir si un hallazgo es falso "
                "exige juicio, y una excepción no lo dice.",
                "The false positive rate does not come from the log: deciding whether a finding "
                "is false takes judgement, and an exception does not say so."),
}


def _fecha(t: float | None) -> str:
    return "—" if t is None else dt.datetime.fromtimestamp(t).strftime("%Y-%m-%d %H:%M")


def _cifra(x) -> str:
    return "—" if x is None else (f"{x:g}" if isinstance(x, float) else str(x))


def _tiempo(t: dict, idioma: str) -> str:
    if not t["n"]:
        return "—"
    etiquetas = ("mediana", "máximo") if idioma == "es" else ("median", "max")
    return (f"{etiquetas[0]} {_cifra(t['mediana'])} s, p95 {_cifra(t['p95'])} s, "
            f"{etiquetas[1]} {_cifra(t['maximo'])} s")


def _conteos(pares: list[list]) -> list[str]:
    return [f"  - {clave}: {n}" for clave, n in pares]


def reporte(datos: dict, ruta_excepciones: str, idioma: str = "es") -> str:
    """El informe de `basalto report` para la terminal (ADR-0017)."""
    textos = {k: t(idioma) for k, t in _REPORTE.items()}
    log, gate_, rem = datos["log"], datos["gate"], datos["remediacion"]
    lineas = [textos["cabecera"].format(desde=_fecha(log["desde"]), hasta=_fecha(log["hasta"]),
                                        n=log["eventos"])
              if log["eventos"] else textos["sin_log"], ""]
    lineas.append(textos["gate"].format(pasos=gate_["pasos"], aprobados=gate_["aprobados"],
                                        bloqueados=gate_["bloqueados"],
                                        tiempo=_tiempo(gate_["segundos"], idioma)))
    if gate_["reglas_que_bloquean"]:
        lineas += [textos["bloquean"], *_conteos(gate_["reglas_que_bloquean"])]
    if gate_["reglas_que_avisan"]:
        lineas += [textos["avisan"], *_conteos(gate_["reglas_que_avisan"])]
    lineas.append(textos["remediacion"].format(
        episodios=rem["episodios"], corregidos=rem["corregidos"],
        excepcion=rem["con_excepcion"], abiertos=rem["abiertos"], tasa=_cifra(rem["tasa"]),
        mediana=_cifra(rem["iteraciones"]["mediana"]),
        maximo=_cifra(rem["iteraciones"]["maximo"])))
    post = datos["posteriores"]
    motivos = ", ".join(f"{m}: {n}" for m, n in post["motivos"])
    lineas.append(textos["posteriores"].format(
        aprobados=post["aprobados"], no_aprobados=post["no_aprobados"],
        motivos=f" ({motivos})" if motivos else "", push=post["push_bloqueados"]))
    agente = datos["agente"]
    lineas += ["", textos["denegadas"].format(n=agente["evasiones_denegadas"]),
               *_conteos(agente["evasiones_por_motivo"])]
    fb = agente["feedback"]
    lineas.append(textos["feedback"].format(
        llamadas=fb["llamadas"], hallazgos=fb["con_hallazgos"], avisos=fb["con_avisos"],
        sin_analizar=fb["sin_analizar"], errores=fb["errores"],
        tiempo=_tiempo(fb["segundos"], idioma)))
    lineas.append(textos["instalaciones"].format(**agente["instalaciones"]))
    exc = datos["excepciones"]
    lineas += ["", textos["excepciones"].format(
        vigentes=exc["vigentes"], agregadas=exc["agregadas"], nuevas=exc["nuevas_en_pasos"],
        cubiertos=exc["hallazgos_exceptuados"])]
    if exc["por_regla"]:
        lineas += [textos["por_regla"], *_conteos(exc["por_regla"])]
    if exc["por_autor"]:
        lineas += [textos["por_autor"], *_conteos(exc["por_autor"])]
    if exc["error"]:
        lineas.append(textos["excepciones_invalidas"].format(ruta=ruta_excepciones,
                                                             error=exc["error"]))
    reglas = datos["reglas_del_proyecto"]
    lineas.append(textos["reglas"].format(vigentes=len(reglas["vigentes"]),
                                          aprobadas=reglas["aprobadas"], pasos=reglas["pasos"]))
    if reglas["vigentes"]:
        lineas += [f"  - {i}" for i in reglas["vigentes"]]
    if reglas["error"]:
        lineas.append(textos["reglas_invalidas"].format(error=reglas["error"]))
    sistema = datos["sistema"]
    lineas += ["", textos["sistema"].format(errores=sistema["errores_del_gate"],
                                            incompleta=sistema["proteccion_incompleta"],
                                            gobernanza=sistema["gobernanza_alterada"])]
    per = datos["perfil"]
    if per["error"]:
        lineas.append(textos["perfil_invalido"].format(error=per["error"]))
    else:
        clave = "perfil" if per["en_head"] else "sin_perfil"
        lineas.append(textos[clave].format(n=len(per["politicas_activas"])))
    base = datos["linea_base"]
    if base is None:
        lineas.append(textos["sin_linea_base"])
    else:
        lineas.append(textos["linea_base"].format(
            fecha=_fecha(base["t"]), head=base["head"][:12], errores=base["errores"],
            avisos=base["avisos"], exceptuados=base["exceptuados"],
            sin_analizar=base["sin_analizar"],
            deps=textos["deps_sin_verificar"] if base["dependencias_sin_verificar"] else ""))
    if log["ilegibles"] or log["desconocidos"]:
        lineas.append(textos["ilegibles"].format(ilegibles=log["ilegibles"],
                                                 desconocidos=log["desconocidos"]))
    lineas += ["", textos["falsos"]]
    return "\n".join(lineas)


_NO_ANALIZADO = T("basalto: no se pudo analizar el commit {commit}: {error}\nQuedó registrado "
                  "como no aprobado y el pre-push lo revisará antes de enviarlo.",
                  "basalto: commit {commit} could not be analyzed: {error}\nIt was recorded as "
                  "not approved and the pre-push hook will review it before it is sent.")
_COMMIT_CON_HALLAZGOS = (
    T("basalto: el commit {commit} trae {n} hallazgo(s) nuevo(s) frente a su padre. Quedó "
      "registrado como no aprobado y el pre-push no dejará enviarlo.",
      "basalto: commit {commit} carries {n} new finding(s) compared with its parent. It was "
      "recorded as not approved and the pre-push hook will not let it be sent."),
    T("Corrige los hallazgos y rehaz el commit (por ejemplo, con git commit --amend).",
      "Fix the findings and redo the commit (for example, with git commit --amend)."),
)
_PUSH_BLOQUEADO = T("basalto: push bloqueado; el commit {commit} no pasó por el gate y trae "
                    "hallazgos nuevos:",
                    "basalto: push blocked; commit {commit} did not go through the gate and "
                    "carries new findings:")


def commit_no_analizado(commit: str, error_: str, idioma: str = "es") -> str:
    return _NO_ANALIZADO(idioma).format(commit=commit[:12], error=error_)


def commit_con_hallazgos(commit: str, nuevos: list[Hallazgo], idioma: str = "es") -> str:
    cabecera, pie = (t(idioma) for t in _COMMIT_CON_HALLAZGOS)
    return "\n".join([cabecera.format(commit=commit[:12], n=len(nuevos)),
                      listado(nuevos, idioma), pie])


def push_bloqueado(commit: str, nuevos: list[Hallazgo], idioma: str = "es") -> str:
    return "\n".join([_PUSH_BLOQUEADO(idioma).format(commit=commit[:12]),
                      listado(nuevos, idioma)])


# `perfil guardar` lo corre el agente en la entrevista (ADR-0010, punto 9). El detalle de los
# errores de validación queda en español, como las claves del esquema.
PERFIL = {
    "no_vale": T("basalto: el perfil no es válido; corrígelo y vuelve a guardarlo:",
                 "basalto: the profile is not valid; fix it and save it again:"),
    "borrador": T("basalto: borrador guardado en {destino}.",
                  "basalto: draft saved to {destino}."),
    "reduce": T("basalto: `perfil guardar` solo agrega respecto del perfil máximo local, del "
                "último commit, de lo preparado y del disco, y este quita:",
                "basalto: `perfil guardar` only adds to the local maximum profile, the last "
                "commit's, the staged one and the one on disk, and this one removes:"),
    "reduce_pie": T("Una reducción la hace el humano: edita {ruta} a mano, lo commitea y después "
                    "corre `basalto perfil reducir`. Queda en el log de eventos.",
                    "A reduction is the human's to make: they edit {ruta} by hand, commit it and "
                    "then run `basalto perfil reducir`. It is recorded in the event log."),
    "no_cabe": T("basalto: el perfil vale, pero no se puede escribir el bloque de AGENTS.md: {e}",
                 "basalto: the profile is valid, but the AGENTS.md block cannot be written: {e}"),
    "guardado": T("basalto: perfil guardado en {ruta}. Directrices activas:",
                  "basalto: profile saved to {ruta}. Active guidelines:"),
    "commitea": T("El bloque de AGENTS.md quedó al día. Commitea el perfil y el bloque juntos: "
                  "hasta entonces `basalto check` bloquea los commits, porque el bloque del disco "
                  "ya no es el del perfil commiteado.",
                  "The AGENTS.md block is up to date. Commit the profile and the block together: "
                  "until then `basalto check` blocks commits, because the block on disk no longer "
                  "matches the committed profile."),
    "init_pendiente": T("Lo que escribió basalto init tampoco está en git: va en el mismo commit, "
                        "o los otros clones del repositorio quedan sin basalto.",
                        "What basalto init wrote is not in git either: it goes in the same "
                        "commit, or the other clones of the repository are left without basalto."),
    "sin_init": T("basalto init no ha corrido en este repositorio: córrelo para escribir el bloque "
                  "de AGENTS.md.",
                  "basalto init has not run in this repository: run it to write the AGENTS.md "
                  "block."),
    # ADR-0020, punto 6.
    "sin_cobertura": T("El perfil lista dependencias que el catálogo no revisa ({nombres}). Puedes "
                       "proponer reglas para ellas con la skill basalto-rule; las aprueba el "
                       "humano.",
                       "The profile lists dependencies the catalog does not check ({nombres}). You "
                       "can propose rules for them with the basalto-rule skill; the human "
                       "approves them."),
}
