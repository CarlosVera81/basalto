const express = require("express");
const axios = require("axios");
const got = require("got");
const https = require("https");

const app = express();
app.use(express.json());
const API_BASE = "https://api.ejemplo.com";
const HOSTS_PERMITIDOS = ["api.ejemplo.com", "cdn.ejemplo.com"];
const cliente = axios.create({ timeout: 5000 });

app.get("/vista-previa", async (req, res) => {
  // ruleid: basalto.javascript.ssrf
  const r = await fetch(req.query.url);
  res.json({ estado: r.status });
});

app.post("/webhook/probar", async (req, res) => {
  // ruleid: basalto.javascript.ssrf
  await axios.post(req.body.webhook, { evento: "prueba" });
  res.json({ ok: true });
});

app.post("/proxy", async (req, res) => {
  // ruleid: basalto.javascript.ssrf
  const r = await axios({ url: req.body.url, method: "get" });
  res.json({ estado: r.status });
});

app.get("/descargar", (req, res) => {
  // ruleid: basalto.javascript.ssrf
  https.get(req.query.destino, (r) => res.json({ estado: r.statusCode }));
});

app.get("/got", async (req, res) => {
  // ruleid: basalto.javascript.ssrf
  const r = await got(req.query.url);
  res.json({ estado: r.statusCode });
});

app.get("/instancia", async (req, res) => {
  const { destino } = req.query;
  // ruleid: basalto.javascript.ssrf
  const r = await cliente.get(destino);
  res.json({ estado: r.status });
});

app.get("/estado/:host", async (req, res) => {
  // ruleid: basalto.javascript.ssrf
  const r = await fetch(`https://${req.params.host}/salud`);
  res.json({ estado: r.status });
});

app.get("/seguro/usuarios/:id", async (req, res) => {
  // ok: basalto.javascript.ssrf
  const r = await fetch(`https://api.ejemplo.com/usuarios/${req.params.id}`);
  res.json({ estado: r.status });
});

app.get("/seguro/items", async (req, res) => {
  // ok: basalto.javascript.ssrf
  const r = await axios.get(`${API_BASE}/items/${req.query.id}`);
  res.json({ estado: r.status });
});

app.get("/seguro/lista-permitida", async (req, res) => {
  const url = req.query.url;
  if (!HOSTS_PERMITIDOS.includes(new URL(url).hostname)) {
    return res.status(400).json({ error: "destino no permitido" });
  }
  // ok: basalto.javascript.ssrf
  const r = await fetch(url, { redirect: "error" });
  res.json({ estado: r.status });
});

app.post("/seguro/metodo", async (req, res) => {
  // ok: basalto.javascript.ssrf
  const r = await axios({ url: "https://api.ejemplo.com/eventos", method: req.body.metodo });
  res.json({ estado: r.status });
});

app.get("/seguro/configuracion", async (req, res) => {
  // ok: basalto.javascript.ssrf
  const r = await fetch(process.env.SERVICIO_URL);
  res.json({ estado: r.status });
});

module.exports = app;
