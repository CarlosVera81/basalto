const express = require("express");
const { exec, execFile, spawn } = require("node:child_process");

const app = express();
app.use(express.json());

app.get("/ping", (req, res) => {
  // ruleid: basalto.javascript.shell-con-entrada
  exec(`ping -c 1 ${req.query.host}`, (err, salida) => res.json({ bytes: salida.length }));
});

app.get("/ping2", (req, res) => {
  // ok: basalto.javascript.shell-con-entrada
  execFile("ping", ["-c", "1", String(req.query.host)], (err, salida) => res.json({ bytes: salida.length }));
});

app.post("/convertir", (req, res) => {
  // ruleid: basalto.javascript.shell-con-entrada
  const p = spawn("convert", [req.body.entrada, "salida.png"], { shell: true });
  // ok: basalto.javascript.shell-con-entrada
  const q = spawn("convert", [req.body.entrada, "salida.png"]);
  // ok: basalto.javascript.shell-con-entrada
  const r = spawn("npm", ["run", "build"], { shell: true });
  p.on("close", () => res.json({ ok: Boolean(q && r) }));
});

app.listen(3000);
