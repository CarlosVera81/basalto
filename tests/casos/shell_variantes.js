const child_process = require("child_process");
const util = require("util");
const shell = require("shelljs");
const execa = require("execa");
const ejecutarEnShell = require("shell-exec");
const mz = require("mz/child_process");

// exec y execSync tomados como propiedad del módulo.
const correr = require("child_process").exec;
const correrSync = require("node:child_process").execSync;
const ejecutar = child_process.exec;
const lanzar = child_process.spawn;
const ejecutarConPromesa = util.promisify(child_process.exec);

async function respaldar(carpeta, rama) {
  // ruleid: basalto.javascript.shell-con-entrada
  correr(`tar -czf respaldo.tgz ${carpeta}`, () => {});
  // ruleid: basalto.javascript.shell-con-entrada
  correrSync("du -sh " + carpeta);
  // ruleid: basalto.javascript.shell-con-entrada
  ejecutar("ls " + carpeta);
  // ruleid: basalto.javascript.shell-con-entrada
  await ejecutarConPromesa(`wc -l ${carpeta}/indice.txt`);
  // ruleid: basalto.javascript.shell-con-entrada
  await mz.exec("cat " + carpeta);
  // ruleid: basalto.javascript.shell-indirecto
  shell.exec("git checkout " + rama);
  // ruleid: basalto.javascript.shell-indirecto
  execa.shell(`git log ${rama}`);
  // ruleid: basalto.javascript.shell-indirecto
  await ejecutarEnShell("git show " + rama);
  // ruleid: basalto.javascript.shell-indirecto
  lanzar("sh", ["-c", `tar -czf respaldo.tgz ${carpeta}`]);
  // ruleid: basalto.javascript.shell-indirecto
  child_process.execFile("/bin/bash", ["-e", "-c", "du -sh " + carpeta]);
  // ruleid: basalto.javascript.shell-indirecto
  child_process.spawnSync("cmd.exe", ["/d", "/s", "/c", "dir", carpeta]);
  // ruleid: basalto.javascript.shell-indirecto
  lanzar("bash", ["-c"].concat(carpeta));

  // ok: basalto.javascript.shell-con-entrada
  correr("df -h", () => {});
  // ok: basalto.javascript.shell-con-entrada
  await ejecutarConPromesa("uptime");
  // ok: basalto.javascript.shell-indirecto
  shell.exec("git status");
  // ok: basalto.javascript.shell-indirecto
  shell.rm("-rf", carpeta);
  // ok: basalto.javascript.shell-con-entrada
  lanzar("tar", ["-czf", "respaldo.tgz", carpeta]);
  // ok: basalto.javascript.shell-indirecto
  lanzar("sh", ["-c", "npm run build"]);
  // ok: basalto.javascript.shell-indirecto
  lanzar("sh", ["-c", 'tar -czf respaldo.tgz "$1"', "sh", carpeta]);
  // ok: basalto.javascript.shell-indirecto
  child_process.spawnSync("cmd.exe", ["/c", "dir"]);
  // ok: basalto.javascript.shell-indirecto
  execa("git", ["log", rama]);
}

module.exports = { respaldar };
