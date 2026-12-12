const crypto = require("crypto");
const { createCipheriv, createDecipheriv, createHash } = require("crypto");
const express = require("express");

const app = express();
app.use(express.json());
const CLAVE = Buffer.from(process.env.CLAVE_DATOS, "base64");

app.post("/notas", (req, res) => {
  // ruleid: basalto.javascript.cifrado-debil
  const cifrador = crypto.createCipher("aes-256-cbc", process.env.CLAVE_DATOS);
  const dato = cifrador.update(req.body.texto, "utf8", "hex") + cifrador.final("hex");
  res.json({ dato });
});

app.post("/notas/descifrar", (req, res) => {
  // ruleid: basalto.javascript.cifrado-debil
  const descifrador = crypto.createDecipher("aes-256-cbc", process.env.CLAVE_DATOS);
  const texto = descifrador.update(req.body.dato, "hex", "utf8") + descifrador.final("utf8");
  res.json({ largo: texto.length });
});

app.post("/legado", (req, res) => {
  const iv = crypto.randomBytes(8);
  // ruleid: basalto.javascript.cifrado-debil
  const cifrador = createCipheriv("des-ede3-cbc", CLAVE.subarray(0, 24), iv);
  res.json({ iv: iv.toString("hex"), dato: cifrador.update(req.body.texto, "utf8", "hex") + cifrador.final("hex") });
});

function cifrarBloques(datos) {
  // ruleid: basalto.javascript.cifrado-debil
  const cifrador = crypto.createCipheriv("aes-256-ecb", CLAVE, null);
  return Buffer.concat([cifrador.update(datos), cifrador.final()]);
}

function descifrarFlujo(datos) {
  // ruleid: basalto.javascript.cifrado-debil
  const descifrador = createDecipheriv("rc4", CLAVE.subarray(0, 16), "");
  return Buffer.concat([descifrador.update(datos), descifrador.final()]);
}

app.post("/notas/v2", (req, res) => {
  const iv = crypto.randomBytes(12);
  // ok: basalto.javascript.cifrado-debil
  const cifrador = crypto.createCipheriv("aes-256-gcm", CLAVE, iv);
  const dato = Buffer.concat([cifrador.update(req.body.texto, "utf8"), cifrador.final()]);
  res.json({ iv: iv.toString("hex"), dato: dato.toString("hex"), tag: cifrador.getAuthTag().toString("hex") });
});

function descifrarGcm(iv, dato, tag) {
  // ok: basalto.javascript.cifrado-debil
  const descifrador = createDecipheriv("chacha20-poly1305", CLAVE, iv, { authTagLength: 16 });
  descifrador.setAuthTag(tag);
  return Buffer.concat([descifrador.update(dato), descifrador.final()]);
}

app.post("/archivos", (req, res) => {
  // ruleid: basalto.javascript.hash-debil
  const huella = crypto.createHash("md5").update(req.body.contenido).digest("hex");
  res.json({ huella });
});

app.post("/firmas", (req, res) => {
  // ruleid: basalto.javascript.hash-debil
  const resumen = createHash("SHA1");
  resumen.update(JSON.stringify(req.body));
  res.json({ resumen: resumen.digest("hex") });
});

function huellaRapida(datos) {
  // ruleid: basalto.javascript.hash-debil
  return crypto.hash("sha1", datos);
}

app.post("/integridad", (req, res) => {
  // ok: basalto.javascript.hash-debil
  const huella = crypto.createHash("sha256").update(req.body.contenido).digest("hex");
  res.json({ huella });
});

app.post("/webhook", (req, res) => {
  // ok: basalto.javascript.hash-debil
  const firma = crypto.createHmac("sha1", process.env.CLAVE_WEBHOOK).update(JSON.stringify(req.body)).digest("hex");
  res.json({ valida: firma === req.get("x-firma") });
});

app.listen(3000);
