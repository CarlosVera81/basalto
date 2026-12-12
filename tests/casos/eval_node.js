const http = require("http");
const motor = require("node:vm");

http.createServer((req, res) => {
  const url = new URL(req.url, "http://localhost");
  const codigo = url.searchParams.get("codigo") || "";
  // ruleid: basalto.javascript.eval-de-entrada
  const script = new motor.Script(codigo);
  // ruleid: basalto.javascript.eval-de-entrada
  const doble = new Function("x", "return x * " + codigo);
  // ok: basalto.javascript.eval-de-entrada
  const triple = new Function("x", "return x * 3");
  // ruleid: basalto.javascript.eval-de-entrada
  setInterval(`tick(${codigo})`, 1000);
  // ruleid: basalto.javascript.eval-de-entrada
  const ctx = motor.runInContext(codigo, motor.createContext({}));
  // ok: basalto.javascript.eval-de-entrada
  const otro = motor.runInContext("1 + 1", motor.createContext({}));
  res.end(String([script, doble, triple, ctx, otro].length));
}).listen(3000);
