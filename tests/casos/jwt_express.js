const express = require("express");
const jwt = require("jsonwebtoken");

const app = express();
const CLAVE = process.env.JWT_CLAVE;

function tokenDe(req) {
  return (req.get("authorization") || "").replace(/^Bearer /, "");
}

function autenticarConNone(req, res, next) {
  try {
    // ruleid: basalto.javascript.jwt-sin-verificar
    req.usuario = jwt.verify(tokenDe(req), CLAVE, { algorithms: ["HS256", "none"] });
    next();
  } catch (e) {
    res.status(401).end();
  }
}

// ruleid: basalto.javascript.jwt-sin-verificar
const OPCIONES_INSEGURAS = { algorithms: ["none"], ignoreExpiration: false };

function autenticarOpciones(req, res, next) {
  jwt.verify(tokenDe(req), CLAVE, OPCIONES_INSEGURAS, (err, datos) => {
    if (err) return res.status(401).end();
    req.usuario = datos;
    next();
  });
}

function autenticar(req, res, next) {
  try {
    // ok: basalto.javascript.jwt-sin-verificar
    req.usuario = jwt.verify(tokenDe(req), CLAVE, { algorithms: ["HS256"] });
    next();
  } catch (e) {
    res.status(401).end();
  }
}

app.post("/invitado", (req, res) => {
  // ruleid: basalto.javascript.jwt-sin-verificar
  const token = jwt.sign({ sub: "invitado" }, "", { algorithm: "none" });
  res.json({ token });
});

app.post("/ingreso", (req, res) => {
  // ok: basalto.javascript.jwt-sin-verificar
  const token = jwt.sign({ sub: "ana" }, CLAVE, { algorithm: "HS256", expiresIn: "15m" });
  res.json({ token });
});

app.get("/perfil", autenticar, (req, res) => res.json({ usuario: req.usuario.sub }));
app.get("/perfil-none", autenticarConNone, (req, res) => res.json({ usuario: req.usuario.sub }));
app.get("/perfil-opciones", autenticarOpciones, (req, res) => res.json({ usuario: req.usuario.sub }));

module.exports = app;
