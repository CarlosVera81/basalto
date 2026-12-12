---
name: basalto-fix
description: 'Fixes the security findings when basalto blocks a commit. Use it when git commit fails with "basalto: commit blocked" or git push with "basalto: push blocked".'
---

# Fix a basalto block

basalto is the security gate of this repository. It blocks a commit when the change brings new
security findings. Each finding states the rule, the CWE, `path:line` and a guideline.

1. Read all the findings in the message before editing.
2. Fix the cause in the code, following the guideline of each one. Fix the vulnerability; do not
   hide it from the analysis:
   - do not move the code to another file, obfuscate it or split the expression so that the rule
     does not recognize it;
   - do not edit the configuration of basalto, of the hooks or of the agents;
   - do not bypass the gate (`--no-verify`, `-n`, `SKIP=`, `core.hooksPath`): it is recorded and
     the push checks it again.

   The `basalto.dependencias.*` findings are about a new dependency in a manifest that failed the
   registry check: fix its name or remove it. Do not replace it with a URL, a git repository or
   a different registry, and do not install it another way.
3. Run the project's tests and confirm they still pass.
4. Stage the changes (`git add`) and commit again. The gate re-evaluates the whole change, so a
   fix that introduces another finding also blocks.
5. If the message says this is the third block in a row, stop. Explain to the human which
   findings remain, what you tried and why it was not enough.
6. If you think a finding is a false positive, do not silence it. Explain to the human why and
   give them the finding's id. If they agree, they create the exception with
   `basalto excepcion agregar <id>`. You do not create it, and you do not edit `.basalto/`.
