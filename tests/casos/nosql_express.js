const express = require("express");
const mongoose = require("mongoose");

const app = express();
app.use(express.json());
const Usuario = mongoose.model("Usuario", new mongoose.Schema({ email: String, clave: String }));
const Producto = mongoose.model("Producto", new mongoose.Schema({ nombre: String, precio: Number }));

app.post("/login", async (req, res) => {
  // ruleid: basalto.javascript.nosql-filtro-de-peticion
  const usuario = await Usuario.findOne({ email: req.body.email, clave: req.body.clave });
  // ok: basalto.javascript.nosql-filtro-de-peticion
  const otro = await Usuario.findOne({ email: String(req.body.email), clave: String(req.body.clave) });
  res.json({ ok: Boolean(usuario || otro) });
});

app.get("/productos/:categoria", async (req, res) => {
  // ruleid: basalto.javascript.nosql-filtro-de-peticion
  const lista = await Producto.find(req.query);
  // ok: basalto.javascript.nosql-filtro-de-peticion
  const porCategoria = await Producto.find({ categoria: req.params.categoria });
  // ok: basalto.javascript.nosql-filtro-de-peticion
  const primero = lista.find((p) => p.nombre === req.query.nombre);
  const minimo = String(req.query.minimo);
  // ruleid: basalto.javascript.nosql-where
  const caros = await Producto.find({ $where: "this.precio > " + minimo });
  // ok: basalto.javascript.nosql-where
  const conStock = await Producto.find({ $where: "this.stock > 0" });
  // ok: basalto.javascript.nosql-where
  const conStock2 = await Producto.find().$where(function () { return this.stock > 0; });
  // ruleid: basalto.javascript.nosql-where
  const otros = await Producto.find().$where(`this.nombre == '${minimo}'`);
  res.json({ n: lista.length + porCategoria.length + caros.length + conStock.length + conStock2.length + otros.length, primero: Boolean(primero) });
});

app.listen(3000);
