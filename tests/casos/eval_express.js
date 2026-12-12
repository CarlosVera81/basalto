const express = require("express");
const vm = require("node:vm");

const app = express();
app.use(express.json());

function procesar(id) {
  return id;
}

app.post("/calcular", (req, res) => {
  // ruleid: basalto.javascript.eval-de-entrada
  const resultado = eval(req.body.expresion);
  // ruleid: basalto.javascript.eval-de-entrada
  const salida = vm.runInNewContext(req.body.codigo, { Math });
  // ok: basalto.javascript.eval-de-entrada
  const fijo = vm.runInNewContext("1 + 1");
  // ok: basalto.javascript.eval-de-entrada
  const datos = JSON.parse(req.body.json);
  // ruleid: basalto.javascript.eval-de-entrada
  setTimeout("procesar('" + req.body.id + "')", 100);
  // ok: basalto.javascript.eval-de-entrada
  setTimeout(() => procesar(req.body.id), 100);
  res.json({ ok: [resultado, salida, fijo, datos].length });
});

app.listen(3000);
