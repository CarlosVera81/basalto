const fs = require("fs");
const https = require("https");
const axios = require("axios");
const fetch = require("node-fetch");
const express = require("express");

const app = express();
const API = "https://api.ejemplo.com/v1/stock";

if (process.env.MODO === "pruebas") {
  // ruleid: basalto.javascript.tls-sin-verificar-en-proceso
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = 0;
}

// ruleid: basalto.javascript.tls-sin-verificar
const agenteInseguro = new https.Agent({ rejectUnauthorized: false });

app.get("/stock", async (req, res) => {
  const r = await axios.get(API, { httpsAgent: agenteInseguro, timeout: 5000 });
  res.json({ estado: r.status });
});

const clienteStock = axios.create({
  baseURL: API,
  // ruleid: basalto.javascript.tls-sin-verificar
  httpsAgent: new https.Agent({ keepAlive: true, rejectUnauthorized: false }),
});

app.get("/stock-axios", async (req, res) => {
  const r = await clienteStock.get("/");
  res.json({ estado: r.status });
});

app.get("/stock-fetch", async (req, res) => {
  // ruleid: basalto.javascript.tls-sin-verificar
  const opciones = {
    keepAlive: true,
    "rejectUnauthorized": false,
  };
  const r = await fetch(API, { agent: new https.Agent(opciones) });
  res.json({ estado: r.status });
});

app.get("/stock-agente-mutado", async (req, res) => {
  const agente = new https.Agent();
  // ruleid: basalto.javascript.tls-sin-verificar
  agente.options.rejectUnauthorized = false;
  const r = await fetch(API, { agent: agente });
  res.json({ estado: r.status });
});

app.get("/stock-seguro", async (req, res) => {
  // ok: basalto.javascript.tls-sin-verificar
  const agente = new https.Agent({ ca: fs.readFileSync("/etc/ssl/ca-interno.pem") });
  const r = await axios.get(API, { httpsAgent: agente, timeout: 5000 });
  res.json({ estado: r.status });
});

app.get("/stock-explicito", async (req, res) => {
  // ok: basalto.javascript.tls-sin-verificar
  const r = await fetch(API, { agent: new https.Agent({ rejectUnauthorized: true }) });
  res.json({ estado: r.status });
});

module.exports = app;
