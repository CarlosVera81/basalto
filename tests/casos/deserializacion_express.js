const cookieParser = require("cookie-parser");
const express = require("express");
const serialize = require("node-serialize");

const app = express();
app.use(cookieParser());

app.get("/perfil", (req, res) => {
  const cookie = Buffer.from(req.cookies.perfil || "", "base64").toString();
  // ruleid: basalto.javascript.deserializacion-insegura
  const perfil = serialize.unserialize(cookie);
  // ok: basalto.javascript.deserializacion-insegura
  const perfil2 = JSON.parse(cookie);
  // ok: basalto.javascript.deserializacion-insegura
  const texto = serialize.serialize({ visto: true });
  res.json({ ok: Boolean(perfil && perfil2 && texto) });
});

app.listen(3000);
