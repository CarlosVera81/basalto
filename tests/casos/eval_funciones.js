const vm = require("vm");

function calcular(expresion, cuerpo, tarea) {
  // ruleid: basalto.javascript.eval-de-entrada
  const a = eval(expresion);
  // ruleid: basalto.javascript.eval-de-entrada
  const f = new Function("x", cuerpo);
  // ruleid: basalto.javascript.eval-de-entrada
  const g = vm.runInThisContext(cuerpo);
  // ok: basalto.javascript.eval-de-entrada
  const b = JSON.parse(expresion);
  // ok: basalto.javascript.eval-de-entrada
  const c = eval("1 + 1");
  // ok: basalto.javascript.eval-de-entrada
  const h = new Function("x", `return x * 2`);
  // ok: basalto.javascript.eval-de-entrada
  setTimeout(tarea, 100);
  return [a, f, g, b, c, h];
}

module.exports = { calcular };
