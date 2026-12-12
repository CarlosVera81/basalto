const child_process = require("child_process");
const { exec, execSync, execFile } = require("child_process");
const cp = require("node:child_process");

const LIMPIAR = "rm -rf /tmp/cache";

function comprimir(archivo) {
  // ruleid: basalto.javascript.shell-con-entrada
  exec("gzip " + archivo);
  // ruleid: basalto.javascript.shell-con-entrada
  execSync(`tar -czf out.tgz ${archivo}`);
  // ruleid: basalto.javascript.shell-con-entrada
  child_process.exec("rm " + archivo, () => {});
  // ruleid: basalto.javascript.shell-con-entrada
  require("child_process").execSync(archivo);
  // ruleid: basalto.javascript.shell-con-entrada
  cp.exec(`wc -l ${archivo}`);
  // ruleid: basalto.javascript.shell-con-entrada
  require("node:child_process").exec(archivo);
  // ruleid: basalto.javascript.shell-con-entrada
  cp.spawnSync(`file ${archivo}`, { shell: true });
  // ruleid: basalto.javascript.shell-con-entrada
  child_process.execFileSync("file", [archivo], { shell: "/bin/bash" });
  // ok: basalto.javascript.shell-con-entrada
  execFile("gzip", [archivo]);
  // ok: basalto.javascript.shell-con-entrada
  exec("ls -la");
  // ok: basalto.javascript.shell-con-entrada
  execSync(`git status`);
  // ok: basalto.javascript.shell-con-entrada
  child_process.spawn("gzip", [archivo]);
  // ok: basalto.javascript.shell-con-entrada
  exec(LIMPIAR);
  // ok: basalto.javascript.shell-con-entrada
  cp.spawn("npm", ["run", "build"], { shell: true });
  // ok: basalto.javascript.shell-con-entrada
  cp.spawnSync("file", [archivo], { shell: false });
}

module.exports = { comprimir };
