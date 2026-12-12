const express = require("express");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { readFileSync } = require("fs");

const app = express();
const BASE = path.join(__dirname, "publico");
const SUBIDAS = "/srv/subidas";

app.get("/archivos/:nombre", (req, res) => {
  // ruleid: basalto.javascript.ruta-de-la-peticion
  res.sendFile(path.join(BASE, req.params.nombre));
});

app.get("/leer", (req, res) => {
  // ruleid: basalto.javascript.ruta-de-la-peticion
  fs.readFile(path.join(BASE, req.query.archivo), "utf8", (err, datos) => {
    res.json({ largo: err ? 0 : datos.length });
  });
});

app.get("/flujo", (req, res) => {
  // ruleid: basalto.javascript.ruta-de-la-peticion
  fs.createReadStream(req.query.ruta).pipe(res);
});

app.get("/bajar", (req, res) => {
  // ruleid: basalto.javascript.ruta-de-la-peticion
  res.download(path.join(BASE, req.query.archivo));
});

app.post("/notas", express.json(), async (req, res) => {
  const destino = path.join(SUBIDAS, req.body.titulo);
  // ruleid: basalto.javascript.ruta-de-la-peticion
  await fs.promises.writeFile(destino, req.body.texto);
  res.json({ ok: true });
});

app.delete("/archivos/:nombre", (req, res) => {
  // ruleid: basalto.javascript.ruta-de-la-peticion
  fs.unlinkSync(`${SUBIDAS}/${req.params.nombre}`);
  res.json({ ok: true });
});

app.get("/desestructurado", (req, res) => {
  const { archivo } = req.query;
  // ruleid: basalto.javascript.ruta-de-la-peticion
  const datos = readFileSync(path.resolve(BASE, archivo), "utf8");
  res.json({ largo: datos.length });
});

app.post("/subida", (req, res) => {
  const destino = path.join(SUBIDAS, req.file.originalname);
  // ruleid: basalto.javascript.ruta-de-la-peticion
  fs.renameSync("/tmp/subida-temporal", destino);
  res.json({ ok: true });
});

app.get("/listar", (req, res) => {
  const carpeta = path.join(BASE, req.query.carpeta);
  // ruleid: basalto.javascript.ruta-de-la-peticion
  fs.readdir(carpeta, (err, nombres) => res.json(err ? [] : nombres));
});

app.get("/seguro/listar", (req, res) => {
  const carpeta = path.join(BASE, req.query.carpeta);
  const relativa = path.relative(BASE, carpeta);
  if (relativa.startsWith("..") || path.isAbsolute(relativa)) {
    return res.status(403).end();
  }
  // ok: basalto.javascript.ruta-de-la-peticion
  fs.readdir(carpeta, (err, nombres) => res.json(err ? [] : nombres));
});

app.get("/seguro/listar-else", (req, res) => {
  const carpeta = path.join(BASE, req.query.carpeta);
  const relativa = path.relative(BASE, carpeta);
  if (relativa.startsWith("..")) {
    res.status(403).end();
  } else {
    // ok: basalto.javascript.ruta-de-la-peticion
    fs.readdir(carpeta, (err, nombres) => res.json(err ? [] : nombres));
  }
});

app.get("/seguro/indexof", (req, res) => {
  const ruta = path.resolve(BASE, req.query.archivo);
  if (ruta.indexOf(BASE + path.sep) !== 0) {
    return res.status(404).end();
  }
  // ok: basalto.javascript.ruta-de-la-peticion
  fs.createReadStream(ruta).pipe(res);
});

app.get("/inseguro/contiene", (req, res) => {
  const ruta = path.resolve(BASE, req.query.archivo);
  if (ruta.indexOf(BASE) === -1) {
    return res.status(404).end();
  }
  // ruleid: basalto.javascript.ruta-de-la-peticion
  fs.createReadStream(ruta).pipe(res);
});

app.get("/seguro/resuelta", (req, res) => {
  const ruta = path.join(BASE, req.query.archivo);
  const absoluta = path.resolve(ruta);
  if (!absoluta.startsWith(BASE + path.sep)) {
    return res.status(403).end();
  }
  // ok: basalto.javascript.ruta-de-la-peticion
  fs.createReadStream(ruta).pipe(res);
});

app.get("/seguro/resuelta-indexof", (req, res) => {
  const ruta = path.join(BASE, req.query.carpeta);
  const absoluta = path.resolve(ruta);
  if (absoluta.indexOf(BASE + path.sep) !== 0) {
    return res.status(403).end();
  }
  // ok: basalto.javascript.ruta-de-la-peticion
  fs.readdir(ruta, (err, nombres) => res.json(err ? [] : nombres));
});

app.get("/inseguro/resuelta-sin-comprobar", (req, res) => {
  const ruta = path.join(BASE, req.query.archivo);
  const absoluta = path.resolve(ruta);
  console.log("pedido", absoluta);
  // ruleid: basalto.javascript.ruta-de-la-peticion
  fs.createReadStream(ruta).pipe(res);
});

app.get("/seguro/archivos/:nombre", (req, res) => {
  // ok: basalto.javascript.ruta-de-la-peticion
  res.sendFile(req.params.nombre, { root: BASE });
});

app.get("/seguro/bajar", (req, res) => {
  // ok: basalto.javascript.ruta-de-la-peticion
  res.download(req.query.archivo, "informe.pdf", { root: BASE });
});

app.get("/seguro/basename", (req, res) => {
  const nombre = path.basename(req.query.archivo);
  // ok: basalto.javascript.ruta-de-la-peticion
  fs.readFile(path.join(BASE, nombre), "utf8", (err, datos) => {
    res.json({ largo: err ? 0 : datos.length });
  });
});

app.get("/seguro/prefijo", (req, res) => {
  const ruta = path.resolve(BASE, req.query.archivo);
  if (!ruta.startsWith(BASE + path.sep)) {
    return res.status(404).end();
  }
  // ok: basalto.javascript.ruta-de-la-peticion
  fs.createReadStream(ruta).pipe(res);
});

app.post("/seguro/notas", express.json(), async (req, res) => {
  const destino = path.join(SUBIDAS, `${crypto.randomUUID()}.txt`);
  // ok: basalto.javascript.ruta-de-la-peticion
  await fs.promises.writeFile(destino, req.body.texto);
  res.json({ ok: true });
});

app.get("/seguro/terminos", (req, res) => {
  // ok: basalto.javascript.ruta-de-la-peticion
  res.sendFile(path.join(BASE, "terminos.html"));
});

module.exports = app;
