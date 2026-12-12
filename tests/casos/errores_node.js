const http = require("node:http");

const { guardar, procesar, validar } = require("./servicios");

async function manejarPedido(req, res) {
  try {
    const datos = await procesar(req);
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify(datos));
  } catch (err) {
    res.statusCode = 500;
    // ruleid: basalto.javascript.traza-en-respuesta
    res.end(err.stack);
  }
}

async function manejarGuardado(req, res) {
  try {
    await guardar(req);
    res.end("ok");
  } catch (error) {
    res.writeHead(500, { "Content-Type": "text/plain" });
    // ruleid: basalto.javascript.excepcion-en-respuesta
    res.end(`No se pudo guardar: ${error}`);
  }
}

async function manejarValidacion(req, res) {
  try {
    await validar(req);
    res.end("ok");
  } catch (error) {
    res.statusCode = 400;
    // ok: basalto.javascript.excepcion-en-respuesta
    res.end(error.message);
  }
}

async function manejarPedidoSeguro(req, res) {
  try {
    const datos = await procesar(req);
    res.end(JSON.stringify(datos));
  } catch (err) {
    console.error(err.stack);
    res.statusCode = 500;
    // ok: basalto.javascript.traza-en-respuesta
    res.end("Error interno");
  }
}

http
  .createServer((req, res) => {
    if (req.url === "/pedido") return manejarPedido(req, res);
    if (req.url === "/pedido-seguro") return manejarPedidoSeguro(req, res);
    if (req.url === "/guardar") return manejarGuardado(req, res);
    return manejarValidacion(req, res);
  })
  .listen(3000);
