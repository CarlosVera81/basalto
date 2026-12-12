import shell from "shelljs";
import ejecutarEnShell from "shell-exec";
import { exec } from "node:child_process";
import { promisify } from "node:util";

const ejecutarConPromesa = promisify(exec);

export async function publicar(version) {
  // ruleid: basalto.javascript.shell-indirecto
  shell.exec(`git tag v${version}`);
  // ruleid: basalto.javascript.shell-indirecto
  await ejecutarEnShell("npm version " + version);
  // ruleid: basalto.javascript.shell-con-entrada
  await ejecutarConPromesa(`npm publish --tag ${version}`);
  // ok: basalto.javascript.shell-indirecto
  shell.exec("git push --tags");
  // ok: basalto.javascript.shell-con-entrada
  await ejecutarConPromesa("npm whoami");
}
