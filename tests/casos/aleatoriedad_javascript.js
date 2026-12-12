const crypto = require("crypto");

function crearTokenDeSesion() {
  // ruleid: basalto.javascript.aleatoriedad-insegura
  const token = Math.random().toString(36).slice(2);
  return token;
}

function generarCodigo() {
  // ruleid: basalto.javascript.aleatoriedad-insegura
  return String(Math.floor(Math.random() * 1000000)).padStart(6, "0");
}

const generateResetToken = () =>
  // ruleid: basalto.javascript.aleatoriedad-insegura
  Math.random().toString(16).substring(2);

function restablecer(usuario) {
  // ruleid: basalto.javascript.aleatoriedad-insegura
  usuario.resetToken = Date.now().toString(36) + Math.random().toString(36);
}

function respuestaDeIngreso() {
  // ruleid: basalto.javascript.aleatoriedad-insegura
  return { usuario: "ana", csrfToken: Math.random().toString(36).slice(2) };
}

function armarPin() {
  let pin = "";
  for (let i = 0; i < 4; i++) {
    // ruleid: basalto.javascript.aleatoriedad-insegura
    pin += Math.floor(Math.random() * 10);
  }
  return pin;
}

function iniciarOauth(req) {
  const estado = Math.random().toString(36).slice(2);
  // ruleid: basalto.javascript.aleatoriedad-insegura
  req.session.oauthState = estado;
  return estado;
}

function guardarVerificacion(req) {
  const numero = Math.floor(Math.random() * 10000);
  // ruleid: basalto.javascript.aleatoriedad-insegura
  req.session["verificacion"] = numero;
}

function iniciarOauthSeguro(req) {
  const estado = crypto.randomBytes(16).toString("hex");
  // ok: basalto.javascript.aleatoriedad-insegura
  req.session.oauthState = estado;
  return estado;
}

function recordarTema(req) {
  // ok: basalto.javascript.aleatoriedad-insegura
  req.session.tema = "oscuro";
}

function crearTokenSeguro() {
  // ok: basalto.javascript.aleatoriedad-insegura
  const token = crypto.randomBytes(32).toString("hex");
  return token;
}

function generarCodigoSeguro() {
  // ok: basalto.javascript.aleatoriedad-insegura
  const codigo = String(crypto.randomInt(0, 1000000)).padStart(6, "0");
  return codigo;
}

function idDeSesion() {
  // ok: basalto.javascript.aleatoriedad-insegura
  const sessionId = crypto.randomUUID();
  return sessionId;
}

function barajar(preguntas) {
  // ok: basalto.javascript.aleatoriedad-insegura
  const orden = preguntas.map((p) => ({ p, peso: Math.random() }));
  return orden.sort((a, b) => a.peso - b.peso).map((x) => x.p);
}

function esperaConJitter(intento) {
  // ok: basalto.javascript.aleatoriedad-insegura
  const retryDelay = 2 ** intento * 1000 + Math.random() * 250;
  return retryDelay;
}

function largoDelToken() {
  // ok: basalto.javascript.aleatoriedad-insegura
  const tokenLength = 16 + Math.floor(Math.random() * 16);
  return tokenLength;
}

module.exports = { crearTokenDeSesion, generarCodigo, generateResetToken, restablecer };
