import cp from "node:child_process";
import * as procesos from "node:child_process";
import { exec as correr, spawn, spawnSync as lanzar, execFile } from "node:child_process";
import { promisify } from "node:util";

const correrConPromesa = promisify(correr);

export async function empaquetar(nombre) {
  // ruleid: basalto.javascript.shell-con-entrada
  cp.execSync("tar czf salida.tgz " + nombre);
  // ruleid: basalto.javascript.shell-con-entrada
  procesos.exec(`du -sh ${nombre}`);
  // ruleid: basalto.javascript.shell-con-entrada
  correr("ls -l " + nombre);
  // ruleid: basalto.javascript.shell-con-entrada
  await correrConPromesa(`wc -c ${nombre}`);
  // ruleid: basalto.javascript.shell-con-entrada
  spawn("gzip " + nombre, { shell: true });
  // ruleid: basalto.javascript.shell-con-entrada
  lanzar("gzip", ["-k", nombre], { shell: true });
  // ruleid: basalto.javascript.shell-con-entrada
  cp.spawnSync("gzip", ["-k", nombre], { shell: true });
  // ok: basalto.javascript.shell-con-entrada
  execFile("tar", ["tzf", "--", nombre]);
  // ok: basalto.javascript.shell-con-entrada
  cp.execSync("tar --version");
  // ok: basalto.javascript.shell-con-entrada
  procesos.spawn("gzip", ["-k", "--", nombre]);
}
