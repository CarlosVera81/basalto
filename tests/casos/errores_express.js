const express = require("express");
const util = require("node:util");

const Pedido = require("./modelos/pedido");
const { cobrar, crearUsuario } = require("./servicios");

const app = express();
app.use(express.json());

app.get("/pedidos/:id", async (req, res) => {
  try {
    res.json(await Pedido.findById(req.params.id));
  } catch (err) {
    // ruleid: basalto.javascript.traza-en-respuesta
    res.status(500).json({ error: "Error interno", detalle: err.stack });
  }
});

app.post("/pagos", (req, res) => {
  cobrar(req.body)
    .then((recibo) => res.json(recibo))
    // ruleid: basalto.javascript.excepcion-en-respuesta
    .catch((error) => res.status(500).send(error.message));
});

app.get("/informe", async (req, res) => {
  try {
    res.json({ total: await Pedido.countDocuments() });
  } catch (e) {
    // ruleid: basalto.javascript.traza-en-respuesta
    res.status(500).send(util.inspect(e));
  }
});

app.post("/usuarios", async (req, res) => {
  try {
    res.status(201).json(await crearUsuario(req.body));
  } catch (err) {
    // ok: basalto.javascript.excepcion-en-respuesta
    res.status(400).json({ error: err.message });
  }
});

app.get("/pedidos-v2/:id", async (req, res) => {
  try {
    res.json(await Pedido.findById(req.params.id));
  } catch (err) {
    console.error(err.stack);
    // ok: basalto.javascript.traza-en-respuesta
    res.status(500).json({ error: "Error interno" });
  }
});

// Manejador de errores de Express: cuatro parámetros.
app.use((err, req, res, next) => {
  console.error(err);
  if (res.headersSent) return next(err);
  // ok: basalto.javascript.traza-en-respuesta
  const detalle = process.env.NODE_ENV === "production" ? undefined : err.stack;
  // ruleid: basalto.javascript.excepcion-en-respuesta
  res.status(err.status || 500).json({ mensaje: err.message, detalle });
});

module.exports = app;
