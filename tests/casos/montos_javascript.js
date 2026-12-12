function leerPrecio(texto) {
  // ruleid: basalto.javascript.monto-en-coma-flotante
  const precio = parseFloat(texto);
  return precio;
}

function sumarLineas(lineas) {
  let total = 0;
  for (const linea of lineas) {
    // ruleid: basalto.javascript.monto-en-coma-flotante
    total += parseFloat(linea.price);
  }
  return total;
}

function cerrar(pedido, datos) {
  // ruleid: basalto.javascript.monto-en-coma-flotante
  pedido.amount = Number.parseFloat(datos.amount) * 1.19;
}

function respuesta(valor) {
  // ruleid: basalto.javascript.monto-en-coma-flotante
  return { subtotal: parseFloat(valor), moneda: "CLP" };
}

function aCentavos(texto) {
  // ok: basalto.javascript.monto-en-coma-flotante
  const amountCents = Math.round(parseFloat(texto) * 100);
  return amountCents;
}

function medir(ms) {
  // ok: basalto.javascript.monto-en-coma-flotante
  const totalTime = parseFloat(ms);
  return totalTime;
}

function pesar(texto) {
  // ok: basalto.javascript.monto-en-coma-flotante
  const peso = parseFloat(texto);
  return peso;
}

module.exports = { leerPrecio, sumarLineas, cerrar, respuesta, aCentavos, medir, pesar };
