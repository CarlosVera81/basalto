import { execSync, spawnSync } from "node:child_process";
import * as http from "node:http";

http.createServer((req, res) => {
  const url = new URL(req.url ?? "/", "http://localhost");
  const rama = url.searchParams.get("rama") ?? "main";
  // ruleid: basalto.javascript.shell-con-entrada
  const log = execSync("git log --oneline " + rama).toString();
  // ok: basalto.javascript.shell-con-entrada
  const log2 = spawnSync("git", ["log", "--oneline", "--", rama]).stdout.toString();
  // ruleid: basalto.javascript.shell-con-entrada
  const r = spawnSync(`git log ${rama}`, { shell: true });
  // ok: basalto.javascript.shell-con-entrada
  const estado = execSync(`git status --short`).toString();
  res.end(String([log, log2, r.status, estado].length));
}).listen(3000);
