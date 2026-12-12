const crypto = require("crypto");
const { createHash, pbkdf2Sync } = require("crypto");
const bcrypt = require("bcrypt");
const argon2 = require("argon2");

function hashMd5(password) {
  // ruleid: basalto.javascript.hash-rapido-de-contrasena
  // ruleid: basalto.javascript.hash-debil
  return crypto.createHash("md5").update(password).digest("hex");
}

function hashConSal(contrasena, sal) {
  const h = crypto.createHash("sha256");
  // ruleid: basalto.javascript.hash-rapido-de-contrasena
  h.update(sal + contrasena);
  return h.digest("hex");
}

function hashDesestructurado(usuario) {
  // ruleid: basalto.javascript.hash-rapido-de-contrasena
  // ruleid: basalto.javascript.hash-debil
  return createHash("sha1").update(usuario.password, "utf8").digest("hex");
}

function pbkdf2Debil(password, sal) {
  // ruleid: basalto.javascript.hash-rapido-de-contrasena
  return pbkdf2Sync(password, sal, 1000, 64, "sha512");
}

async function conBcrypt(password) {
  // ok: basalto.javascript.hash-rapido-de-contrasena
  return bcrypt.hash(password, 12);
}

async function conArgon2(password) {
  // ok: basalto.javascript.hash-rapido-de-contrasena
  return argon2.hash(password);
}

function conScrypt(password, sal) {
  // ok: basalto.javascript.hash-rapido-de-contrasena
  return crypto.scryptSync(password, sal, 64);
}

function pbkdf2Fuerte(password, sal) {
  // ok: basalto.javascript.hash-rapido-de-contrasena
  return crypto.pbkdf2Sync(password, sal, 600000, 64, "sha512");
}

function sumaDeArchivo(contenido) {
  // ok: basalto.javascript.hash-rapido-de-contrasena
  return crypto.createHash("sha256").update(contenido).digest("hex");
}

function huellaDeToken(resetPasswordToken) {
  // ok: basalto.javascript.hash-rapido-de-contrasena
  return crypto.createHash("sha256").update(resetPasswordToken).digest("hex");
}

module.exports = { hashMd5, hashConSal, hashDesestructurado, pbkdf2Debil };
