const fs = require("fs");

const ejs = require("ejs");
const express = require("express");
const Handlebars = require("handlebars");
const _ = require("lodash");
const pug = require("pug");

const app = express();
app.use(express.json());

app.get("/hola", (req, res) => {
  // ruleid: basalto.javascript.plantilla-de-texto
  const html = ejs.render("<h1>Hola " + req.query.nombre + "</h1>");
  // ok: basalto.javascript.plantilla-de-texto
  const html2 = ejs.render("<h1>Hola <%= nombre %></h1>", { nombre: req.query.nombre });
  res.json({ largo: html.length + html2.length });
});

app.post("/plantilla", (req, res) => {
  // ruleid: basalto.javascript.plantilla-de-texto
  const plantilla = Handlebars.compile(req.body.plantilla);
  const fuente = fs.readFileSync("vistas/correo.hbs", "utf8");
  // ok: basalto.javascript.plantilla-de-texto
  const correo = Handlebars.compile(fuente);
  // ruleid: basalto.javascript.plantilla-de-texto
  const resumen = _.template(`Hola ${req.body.nombre}, tu total es <%= total %>`);
  // ok: basalto.javascript.plantilla-de-texto
  const resumen2 = _.template("Hola <%= nombre %>");
  // ruleid: basalto.javascript.plantilla-de-texto
  const vista = pug.render(req.body.vista);
  // ok: basalto.javascript.plantilla-de-texto
  const vista2 = pug.compile(`p Hola #{nombre}`);
  res.json({ n: [plantilla, correo, resumen, resumen2, vista, vista2].length });
});

app.listen(3000);
