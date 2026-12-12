const path = require("path");

const express = require("express");
const escapeHtml = require("escape-html");
const he = require("he");
const validator = require("validator");
const DOMPurify = require("isomorphic-dompurify");

const Producto = require("./modelos/producto");

const app = express();
app.use(express.urlencoded({ extended: false }));
app.use(express.json());

const tareas = new Map();

app.get("/saludo", (req, res) => {
  const nombre = req.query.nombre || "mundo";
  // ruleid: basalto.javascript.xss-respuesta
  res.send(`<h1>Hola ${nombre}</h1>`);
});

app.get("/usuarios/:id", (req, res) => {
  // ruleid: basalto.javascript.xss-respuesta
  res.status(404).send("No existe el usuario " + req.params.id);
});

app.post("/comentarios", (req, res) => {
  const { texto } = req.body;
  // ruleid: basalto.javascript.xss-respuesta
  res.send(texto.trim());
});

app.get("/idioma", function (req, res) {
  const idioma = req.get("Accept-Language");
  // ruleid: basalto.javascript.xss-respuesta
  res.write("<p>Idioma: " + idioma + "</p>");
  res.end();
});

app.get("/buscar", (req, res) => {
  const q = String(req.query["q"]);
  // ruleid: basalto.javascript.xss-respuesta
  res.send(q.toUpperCase());
});

app.get("/archivos/*", (req, res) => {
  const pedido = path.join("publico", req.params[0]);
  // ruleid: basalto.javascript.xss-respuesta
  res.status(404).send(`<p>No existe ${pedido}</p>`);
});

app.get("/archivos-seguro/*", (req, res) => {
  const pedido = path.join("publico", req.params[0]);
  // ok: basalto.javascript.xss-respuesta
  res.status(404).send(`<p>No existe ${escapeHtml(pedido)}</p>`);
});

app.get("/saludo-seguro", (req, res) => {
  const nombre = req.query.nombre || "mundo";
  // ok: basalto.javascript.xss-respuesta
  res.send(`<h1>Hola ${escapeHtml(nombre)}</h1>`);
});

app.get("/saludo-plantilla", (req, res) => {
  // ok: basalto.javascript.xss-respuesta
  res.render("saludo", { nombre: req.query.nombre });
});

app.post("/bio", (req, res) => {
  // ok: basalto.javascript.xss-respuesta
  res.send(`<div>${DOMPurify.sanitize(req.body.bio)}</div>`);
});

app.get("/eco", (req, res) => {
  // ok: basalto.javascript.xss-respuesta
  res.send(he.encode(req.query.texto) + validator.escape(req.query.extra));
});

app.get("/api/saludo", (req, res) => {
  const nombre = req.query.nombre;
  // ok: basalto.javascript.xss-respuesta
  res.send({ saludo: `Hola ${nombre}` });
});

app.get("/productos/:id", async (req, res) => {
  const producto = await Producto.findById(req.params.id);
  // ok: basalto.javascript.xss-respuesta
  res.send(producto);
});

app.get("/tareas/:id", (req, res) => {
  const tarea = tareas.get(req.params.id);
  // ok: basalto.javascript.xss-respuesta
  res.send(tarea);
});

app.get("/texto", (req, res) => {
  res.type("text/plain");
  // ok: basalto.javascript.xss-respuesta
  res.send(`Buscaste <${req.query.q}>`);
});

app.get("/estado", (req, res) => {
  // ok: basalto.javascript.xss-respuesta
  res.send(`<p>Tareas pendientes: ${tareas.size}</p>`);
});

app.get("/contar", (req, res) => {
  // ok: basalto.javascript.xss-respuesta
  res.send(`<p>${req.query.texto.length} letras, página ${parseInt(req.query.n, 10)}</p>`);
});

module.exports = app;
